package engine

import (
	"encoding/binary"
	"net/netip"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	protoUDP = 17
)

type ipInfo struct {
	version  int
	src, dst netip.Addr
	proto    int
	payload  []byte // transport header + data
}

func parseIP(pkt []byte) (ipInfo, bool) {
	if len(pkt) < 1 {
		return ipInfo{}, false
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return ipInfo{}, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(pkt[2:4]))
		if ihl < 20 || total < ihl || total > len(pkt) {
			return ipInfo{}, false
		}
		return ipInfo{
			version: 4,
			src:     netip.AddrFrom4([4]byte(pkt[12:16])),
			dst:     netip.AddrFrom4([4]byte(pkt[16:20])),
			proto:   int(pkt[9]),
			payload: pkt[ihl:total],
		}, true
	case 6:
		if len(pkt) < 40 {
			return ipInfo{}, false
		}
		plen := int(binary.BigEndian.Uint16(pkt[4:6]))
		if 40+plen > len(pkt) {
			return ipInfo{}, false
		}
		return ipInfo{
			version: 6,
			src:     netip.AddrFrom16([16]byte(pkt[8:24])),
			dst:     netip.AddrFrom16([16]byte(pkt[24:40])),
			proto:   int(pkt[6]),
			payload: pkt[40 : 40+plen],
		}, true
	}
	return ipInfo{}, false
}

// udpPorts returns source and destination ports and the UDP payload.
func udpPorts(p []byte) (src, dst uint16, data []byte, ok bool) {
	if len(p) < 8 {
		return 0, 0, nil, false
	}
	return binary.BigEndian.Uint16(p[0:2]), binary.BigEndian.Uint16(p[2:4]), p[8:], true
}

// dnsQuestion returns the first question name of a DNS message.
func dnsQuestion(msg []byte) (name string, id uint16, ok bool) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return "", 0, false
	}
	q, err := p.Question()
	if err != nil {
		return "", 0, false
	}
	return q.Name.String(), h.ID, true
}

type dnsAnswer struct {
	addr netip.Addr
	ttl  uint32
}

// dnsAnswers returns the A/AAAA records and the question name of a response.
func dnsAnswers(msg []byte) (name string, out []dnsAnswer, ok bool) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || !h.Response {
		return "", nil, false
	}
	q, err := p.Question()
	if err != nil {
		return "", nil, false
	}
	if err := p.SkipAllQuestions(); err != nil {
		return "", nil, false
	}
	for {
		ah, err := p.AnswerHeader()
		if err != nil {
			break
		}
		switch ah.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return q.Name.String(), out, true
			}
			out = append(out, dnsAnswer{netip.AddrFrom4(r.A), ah.TTL})
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return q.Name.String(), out, true
			}
			out = append(out, dnsAnswer{netip.AddrFrom16(r.AAAA), ah.TTL})
		default:
			if err := p.SkipAnswer(); err != nil {
				return q.Name.String(), out, true
			}
		}
	}
	return q.Name.String(), out, true
}
