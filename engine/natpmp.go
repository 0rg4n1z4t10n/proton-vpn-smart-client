package engine

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

// NAT-PMP (RFC 6886) asks the server's gateway for a forwarded port. Proton
// maps a public port to the same port on the client address (10.2.0.2)
// when asked for internal port 0, and drops the mapping unless it is
// renewed within its 60-second lifetime.
const (
	natpmpServerPort = 5351
	natpmpLocalPort  = 53531 // our source port inside the tunnel
	natpmpLifetime   = 60
	natpmpRenew      = 45 * time.Second
)

// natpmpRequest builds a mapping request: op 1 is UDP, 2 is TCP.
func natpmpRequest(op byte, internal, external uint16, lifetime uint32) []byte {
	b := make([]byte, 12)
	b[0], b[1] = 0, op
	binary.BigEndian.PutUint16(b[4:], internal)
	binary.BigEndian.PutUint16(b[6:], external)
	binary.BigEndian.PutUint32(b[8:], lifetime)
	return b
}

// natpmpResponse parses a mapping response for op.
func natpmpResponse(op byte, b []byte) (external uint16, lifetime uint32, err error) {
	if len(b) < 16 || b[0] != 0 || b[1] != op+128 {
		return 0, 0, fmt.Errorf("not a NAT-PMP answer")
	}
	if rc := binary.BigEndian.Uint16(b[2:]); rc != 0 {
		return 0, 0, fmt.Errorf("NAT-PMP refused the mapping (result %d)", rc)
	}
	return binary.BigEndian.Uint16(b[10:]), binary.BigEndian.Uint32(b[12:]), nil
}

// isNATPMPReply reports whether a packet from a session is a NAT-PMP answer
// meant for the engine rather than the system.
func isNATPMPReply(ip ipInfo) ([]byte, bool) {
	if ip.proto != protoUDP || ip.src != tunnel.DNSv4 {
		return nil, false
	}
	sp, dp, data, ok := udpPorts(ip.payload)
	if !ok || sp != natpmpServerPort || dp != natpmpLocalPort {
		return nil, false
	}
	return data, true
}

// portForwarder keeps a forwarded port open while the default route is up.
func (e *Engine) portForwarder(r *running) {
	defer r.wg.Done()
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-t.C:
		}
		port, err := e.mapPort(r)
		e.mu.Lock()
		if err != nil {
			r.fwdErr = err.Error()
		} else {
			if r.fwdPort != port {
				e.logf("forwarded port %d", port)
			}
			r.fwdPort, r.fwdErr = port, ""
		}
		e.mu.Unlock()
		next := natpmpRenew
		if err != nil {
			next = 10 * time.Second
		}
		t.Reset(next)
	}
}

// mapPort asks for UDP and TCP mappings and returns the public port.
func (e *Engine) mapPort(r *running) (uint16, error) {
	sink := r.router.sinkFor("")
	if sink == nil {
		return 0, fmt.Errorf("the default route isn't up")
	}
	if _, direct := sink.(*directSink); direct {
		return 0, fmt.Errorf("the default route doesn't use the VPN")
	}
	var port uint16
	for _, op := range []byte{1, 2} {
		var got uint16
		var err error
		for try := 0; try < 3; try++ {
			got, err = e.natpmpOnce(r, sink, op, port)
			if err == nil {
				break
			}
		}
		if err != nil {
			return 0, err
		}
		port = got
	}
	return port, nil
}

func (e *Engine) natpmpOnce(r *running, sink pathSink, op byte, want uint16) (uint16, error) {
	// Drain stale answers.
	for {
		select {
		case <-r.natpmp:
			continue
		default:
		}
		break
	}
	ext := want
	if ext == 0 {
		ext = 1
	}
	src := netip.AddrPortFrom(tunnel.ClientIPv4, natpmpLocalPort)
	dst := netip.AddrPortFrom(tunnel.DNSv4, natpmpServerPort)
	sink.push(udp4Packet(src, dst, natpmpRequest(op, 0, ext, natpmpLifetime)))
	timeout := time.NewTimer(3 * time.Second)
	defer timeout.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return 0, r.ctx.Err()
		case <-timeout.C:
			return 0, fmt.Errorf("no NAT-PMP answer from the server; it may not be a P2P server or the plan may not include port forwarding")
		case b := <-r.natpmp:
			port, _, err := natpmpResponse(op, b)
			if err != nil {
				if err.Error() == "not a NAT-PMP answer" {
					continue
				}
				return 0, err
			}
			return port, nil
		}
	}
}
