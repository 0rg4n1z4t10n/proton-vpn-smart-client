package probe

import (
	"math"
	"math/rand/v2"
	"slices"
	"sort"
	"strings"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
)

var featureBits = map[string]int{
	"secure-core": proton.FeatureSecureCore,
	"securecore":  proton.FeatureSecureCore,
	"tor":         proton.FeatureTor,
	"p2p":         proton.FeatureP2P,
	"streaming":   proton.FeatureStreaming,
	"ipv6":        proton.FeatureIPv6,
}

// FeatureNames lists the feature names filters accept.
func FeatureNames() []string { return []string{"secure-core", "tor", "p2p", "streaming", "ipv6"} }

func featureMask(names []string) int {
	m := 0
	for _, n := range names {
		m |= featureBits[strings.ToLower(strings.TrimSpace(n))]
	}
	return m
}

// Match returns the online servers that pass the filter, sorted by name.
func Match(servers []proton.LogicalServer, f Filter) []proton.LogicalServer {
	req := featureMask(f.Require)
	exc := featureMask(f.Exclude)
	// Secure Core and Tor change the route; leave them out unless asked for.
	exc |= (proton.FeatureSecureCore | proton.FeatureTor) &^ req
	proto, _ := ProtocolKey(f.Protocol)
	var out []proton.LogicalServer
	for _, s := range servers {
		if !s.Online() {
			continue
		}
		if proto != "" && !slices.ContainsFunc(s.Servers, func(p proton.PhysicalServer) bool { return probeable(p, proto) }) {
			continue
		}
		if len(f.Servers) > 0 && !slices.ContainsFunc(f.Servers, func(n string) bool { return strings.EqualFold(n, s.Name) }) {
			continue
		}
		if len(f.Countries) > 0 && !slices.ContainsFunc(f.Countries, func(c string) bool { return strings.EqualFold(c, s.ExitCountry) }) {
			continue
		}
		if len(f.Cities) > 0 && !slices.ContainsFunc(f.Cities, func(c string) bool { return strings.EqualFold(c, s.City) }) {
			continue
		}
		if f.MaxTier != nil && s.Tier > *f.MaxTier {
			continue
		}
		if s.Features&req != req || s.Features&exc != 0 {
			continue
		}
		if f.MaxLoad > 0 && s.Load > f.MaxLoad {
			continue
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return lessName(out[i].Name, out[j].Name) })
	return out
}

// lessName sorts "CH#2" before "CH#10".
func lessName(a, b string) bool {
	ap, an, aok := strings.Cut(a, "#")
	bp, bn, bok := strings.Cut(b, "#")
	if aok && bok && ap == bp {
		ai, aerr := atoi(an)
		bi, berr := atoi(bn)
		if aerr && berr {
			return ai < bi
		}
	}
	return a < b
}

func atoi(s string) (int, bool) {
	n := 0
	if s == "" {
		return 0, false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, false
		}
		n = n*10 + int(r-'0')
	}
	return n, true
}

// SampleSize is how many of n servers a sample tries (at least one).
func SampleSize(n int, s Sample) int {
	if n == 0 {
		return 0
	}
	k := s.Count
	if k <= 0 {
		pct := s.Percent
		if pct == 0 {
			pct = 50
		}
		k = int(math.Ceil(float64(n) * pct / 100))
	}
	return max(1, min(k, n))
}

// SampleServers picks the servers to try from the pool.
func SampleServers(pool []proton.LogicalServer, s Sample, rng *rand.Rand) []proton.LogicalServer {
	k := SampleSize(len(pool), s)
	c := slices.Clone(pool)
	switch s.Strategy {
	case "score":
		sort.SliceStable(c, func(i, j int) bool { return c[i].Score < c[j].Score })
	case "load":
		sort.SliceStable(c, func(i, j int) bool { return c[i].Load < c[j].Load })
	default:
		rng.Shuffle(len(c), func(i, j int) { c[i], c[j] = c[j], c[i] })
	}
	return c[:k]
}

// probeable reports whether a machine is online, can be probed over
// WireGuard and, when proto is set, takes connections over that protocol.
func probeable(p proton.PhysicalServer, proto string) bool {
	if p.Status != 1 || p.EntryIP == "" || p.X25519PublicKey == "" {
		return false
	}
	if proto == "" {
		return true
	}
	_, _, ok := p.EntryFor(proto)
	return ok
}
