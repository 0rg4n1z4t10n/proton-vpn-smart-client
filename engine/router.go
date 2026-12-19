package engine

import (
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

// pathSink is where the router sends packets for one domain set: a WireGuard
// session in production, a fake in tests.
type pathSink interface {
	push(pkt []byte)
}

// Router splits the packets the system reads from its tunnel between
// WireGuard sessions. DNS queries go out through the session of the domain
// set the name belongs to, and the addresses in the answer are pinned to
// that set, so later connections to them take the same path. Everything
// else takes the default path.
type Router struct {
	write     func(pkt []byte) // back to the system tunnel
	allowIPv6 bool

	mu      sync.RWMutex
	matcher *domainMatcher
	rules   []prefixRule        // address rules, longest prefix first
	paths   map[string]pathSink // set ID ("" is the default) → sink
	pinned  map[netip.Addr]*pin
	queries map[queryKey]string

	// direct marks the sets (and "" for the default) that skip the VPN.
	// An address pinned to a set whose direct-ness differs from the
	// default's needs a host route: outside the tunnel when the default
	// goes through the VPN, into the tunnel when it doesn't.
	direct    map[string]bool
	routed    map[netip.Addr]bool
	routeHook RouteHook
	hookMu    sync.Mutex

	// natpmp receives NAT-PMP answers instead of the system.
	natpmp chan []byte

	now func() time.Time
}

// RouteHook changes the host's routes for single addresses. Hosts know
// from the engine's Plan whether the routes lead into the tunnel or around
// it. It is called before the DNS answer that needs the routes reaches
// the system, so the first connection already takes the right path.
type RouteHook func(add, remove []netip.Addr) error

type pin struct {
	set      string
	expires  time.Time
	lastUsed time.Time
}

type queryKey struct {
	port uint16
	id   uint16
}

// pinIdle is how long an address stays pinned after its DNS TTL ran out,
// counted from its last packet, so long-lived connections keep their path.
const pinIdle = 10 * time.Minute

func newRouter(write func([]byte), allowIPv6 bool) *Router {
	return &Router{
		write:     write,
		allowIPv6: allowIPv6,
		matcher:   newDomainMatcher(nil),
		paths:     map[string]pathSink{},
		pinned:    map[netip.Addr]*pin{},
		queries:   map[queryKey]string{},
		direct:    map[string]bool{},
		routed:    map[netip.Addr]bool{},
		now:       time.Now,
	}
}

// setDomainSets replaces the domain rules. Pins for sets that no longer
// exist are dropped.
func (r *Router) setDomainSets(sets []DomainSet) {
	m := newDomainMatcher(sets)
	var rules []prefixRule
	for _, s := range sets {
		if !s.Enabled {
			continue
		}
		ps, _ := s.prefixes()
		for _, p := range ps {
			rules = append(rules, prefixRule{p, s.ID})
		}
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].prefix.Bits() > rules[j].prefix.Bits() })
	live := map[string]bool{"": true}
	for _, s := range sets {
		if s.Enabled {
			live[s.ID] = true
		}
	}
	r.mu.Lock()
	r.matcher = m
	r.rules = rules
	var remove []netip.Addr
	for a, p := range r.pinned {
		if !live[p.set] {
			delete(r.pinned, a)
			if r.routed[a] {
				delete(r.routed, a)
				remove = append(remove, a)
			}
		}
	}
	r.mu.Unlock()
	r.applyRoutes(nil, remove)
}

// setDirect marks whether a set skips the VPN and fixes the routes of the
// addresses already pinned to it.
func (r *Router) setDirect(set string, direct bool) {
	r.mu.Lock()
	if r.direct[set] == direct {
		r.mu.Unlock()
		return
	}
	r.direct[set] = direct
	var add, remove []netip.Addr
	for a, p := range r.pinned {
		need := r.needsRoute(p.set)
		switch {
		case need && !r.routed[a]:
			r.routed[a] = true
			add = append(add, a)
		case !need && r.routed[a]:
			delete(r.routed, a)
			remove = append(remove, a)
		}
	}
	r.mu.Unlock()
	r.applyRoutes(add, remove)
}

func (r *Router) needsRoute(set string) bool { return r.direct[set] != r.direct[""] }

// applyRoutes calls the route hook, one change at a time and in order.
func (r *Router) applyRoutes(add, remove []netip.Addr) {
	if r.routeHook == nil || (len(add) == 0 && len(remove) == 0) {
		return
	}
	r.hookMu.Lock()
	defer r.hookMu.Unlock()
	_ = r.routeHook(add, remove)
}

// routedAddrs lists the addresses that have host routes.
func (r *Router) routedAddrs() []netip.Addr {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]netip.Addr, 0, len(r.routed))
	for a := range r.routed {
		out = append(out, a)
	}
	return out
}

// setPath points a domain set at a sink. A nil sink removes it, and the
// set's traffic falls back to the default path.
func (r *Router) setPath(set string, s pathSink) {
	r.mu.Lock()
	if s == nil {
		delete(r.paths, set)
	} else {
		r.paths[set] = s
	}
	r.mu.Unlock()
}

func (r *Router) sinkFor(set string) pathSink {
	if s, ok := r.paths[set]; ok {
		return s
	}
	return r.paths[""]
}

// Outbound handles one packet the system sent into the tunnel.
func (r *Router) Outbound(pkt []byte) {
	ip, ok := parseIP(pkt)
	if !ok {
		return
	}
	if ip.version == 6 && !r.allowIPv6 {
		return
	}
	set := ""
	if ip.proto == protoUDP && isTunnelDNS(ip.dst) {
		if sp, dp, data, ok := udpPorts(ip.payload); ok && dp == 53 {
			if name, id, ok := dnsQuestion(data); ok {
				r.mu.Lock()
				set = r.matcher.match(name)
				r.queries[queryKey{sp, id}] = set
				if len(r.queries) > 4096 {
					r.queries = map[queryKey]string{queryKey{sp, id}: set}
				}
				s := r.sinkFor(set)
				r.mu.Unlock()
				if s != nil {
					s.push(pkt)
				}
				return
			}
		}
	}
	r.mu.Lock()
	if rs, ok := r.ruleFor(ip.dst); ok {
		set = rs
	} else if p, ok := r.pinned[ip.dst]; ok {
		p.lastUsed = r.now()
		set = p.set
	}
	s := r.sinkFor(set)
	r.mu.Unlock()
	if s != nil {
		s.push(pkt)
	}
}

type prefixRule struct {
	prefix netip.Prefix
	set    string
}

// ruleFor returns the set of the longest address rule that covers a. The
// caller holds r.mu.
func (r *Router) ruleFor(a netip.Addr) (string, bool) {
	for _, rule := range r.rules {
		if rule.prefix.Contains(a) {
			return rule.set, true
		}
	}
	return "", false
}

// Inbound handles one packet a session decrypted.
func (r *Router) Inbound(pkt []byte) {
	ip, ok := parseIP(pkt)
	if ok && r.natpmp != nil {
		if data, yes := isNATPMPReply(ip); yes {
			select {
			case r.natpmp <- append([]byte(nil), data...):
			default:
			}
			return
		}
	}
	if ok && ip.proto == protoUDP && isTunnelDNS(ip.src) {
		if sp, dp, data, ok := udpPorts(ip.payload); ok && sp == 53 {
			add, remove := r.learn(dp, data)
			r.applyRoutes(add, remove)
		}
	}
	r.write(pkt)
}

// learn pins the addresses in a DNS answer to the set that asked, and
// returns the host routes to add and remove for them.
func (r *Router) learn(port uint16, msg []byte) (add, remove []netip.Addr) {
	_, id, ok := dnsQuestion(msg)
	if !ok {
		return nil, nil
	}
	_, answers, ok := dnsAnswers(msg)
	if !ok {
		return nil, nil
	}
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	set, known := r.queries[queryKey{port, id}]
	if !known {
		return nil, nil
	}
	delete(r.queries, queryKey{port, id})
	need := r.needsRoute(set)
	for _, a := range answers {
		if set == "" {
			// The latest answer wins: an address a default name resolved to
			// stops following a domain set.
			delete(r.pinned, a.addr)
		} else {
			ttl := time.Duration(a.ttl) * time.Second
			if ttl < time.Minute {
				ttl = time.Minute
			}
			r.pinned[a.addr] = &pin{set: set, expires: now.Add(ttl), lastUsed: now}
		}
		switch {
		case need && !r.routed[a.addr]:
			r.routed[a.addr] = true
			add = append(add, a.addr)
		case !need && r.routed[a.addr]:
			delete(r.routed, a.addr)
			remove = append(remove, a.addr)
		}
	}
	return add, remove
}

// force pins addresses to a set whatever their names (a proxy's Via), for
// a few minutes, and returns the host routes to change.
func (r *Router) force(addrs []netip.Addr, set string) (add, remove []netip.Addr) {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	need := r.needsRoute(set)
	for _, a := range addrs {
		r.pinned[a] = &pin{set: set, expires: now.Add(5 * time.Minute), lastUsed: now}
		switch {
		case need && !r.routed[a]:
			r.routed[a] = true
			add = append(add, a)
		case !need && r.routed[a]:
			delete(r.routed, a)
			remove = append(remove, a)
		}
	}
	return add, remove
}

// expire drops pins whose TTL ran out and that have been idle for pinIdle.
func (r *Router) expire() {
	now := r.now()
	var remove []netip.Addr
	r.mu.Lock()
	for a, p := range r.pinned {
		if now.After(p.expires) && now.Sub(p.lastUsed) > pinIdle {
			delete(r.pinned, a)
			if r.routed[a] {
				delete(r.routed, a)
				remove = append(remove, a)
			}
		}
	}
	r.mu.Unlock()
	r.applyRoutes(nil, remove)
}

// pinnedCount reports how many addresses follow each set.
func (r *Router) pinnedCount() map[string]int {
	out := map[string]int{}
	r.mu.RLock()
	for _, p := range r.pinned {
		out[p.set]++
	}
	r.mu.RUnlock()
	return out
}

func isTunnelDNS(a netip.Addr) bool { return a == tunnel.DNSv4 || a == tunnel.DNSv6 }
