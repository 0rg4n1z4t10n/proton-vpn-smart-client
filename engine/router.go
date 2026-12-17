package engine

import (
	"net/netip"
	"sync"
	"time"

	"github.com/t0rr3sp3dr0/proton-vpn-smart-client/tunnel"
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
	paths   map[string]pathSink // set ID ("" is the default) → sink
	pinned  map[netip.Addr]*pin
	queries map[queryKey]string

	now func() time.Time
}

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
		now:       time.Now,
	}
}

// setDomainSets replaces the domain rules. Pins for sets that no longer
// exist are dropped.
func (r *Router) setDomainSets(sets []DomainSet) {
	m := newDomainMatcher(sets)
	live := map[string]bool{"": true}
	for _, s := range sets {
		if s.Enabled {
			live[s.ID] = true
		}
	}
	r.mu.Lock()
	r.matcher = m
	for a, p := range r.pinned {
		if !live[p.set] {
			delete(r.pinned, a)
		}
	}
	r.mu.Unlock()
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
	if p, ok := r.pinned[ip.dst]; ok {
		p.lastUsed = r.now()
		set = p.set
	}
	s := r.sinkFor(set)
	r.mu.Unlock()
	if s != nil {
		s.push(pkt)
	}
}

// Inbound handles one packet a session decrypted.
func (r *Router) Inbound(pkt []byte) {
	ip, ok := parseIP(pkt)
	if ok && ip.proto == protoUDP && isTunnelDNS(ip.src) {
		if sp, dp, data, ok := udpPorts(ip.payload); ok && sp == 53 {
			r.learn(dp, data)
		}
	}
	r.write(pkt)
}

func (r *Router) learn(port uint16, msg []byte) {
	_, id, ok := dnsQuestion(msg)
	if !ok {
		return
	}
	_, answers, ok := dnsAnswers(msg)
	if !ok {
		return
	}
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	set, known := r.queries[queryKey{port, id}]
	if !known {
		return
	}
	delete(r.queries, queryKey{port, id})
	for _, a := range answers {
		if set == "" {
			// The latest answer wins: an address a default name resolved to
			// stops following a domain set.
			delete(r.pinned, a.addr)
			continue
		}
		ttl := time.Duration(a.ttl) * time.Second
		if ttl < time.Minute {
			ttl = time.Minute
		}
		r.pinned[a.addr] = &pin{set: set, expires: now.Add(ttl), lastUsed: now}
	}
}

// expire drops pins whose TTL ran out and that have been idle for pinIdle.
func (r *Router) expire() {
	now := r.now()
	r.mu.Lock()
	for a, p := range r.pinned {
		if now.After(p.expires) && now.Sub(p.lastUsed) > pinIdle {
			delete(r.pinned, a)
		}
	}
	r.mu.Unlock()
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
