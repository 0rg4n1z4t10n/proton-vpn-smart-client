package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/engine"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

// tunOffset is the headroom wireguard-go's utun driver needs per packet.
const tunOffset = 16

// system changes the Mac's network configuration: the utun interface, the
// routes that send traffic into it, and DNS. Every tunnel socket is pinned
// to the physical interface with IP_BOUND_IF so it never loops into utun.
type system struct {
	logf func(string, ...any)

	physIdx  atomic.Int32
	mu       sync.Mutex
	physName string
	dev      tun.Device
	name     string
	ipv6     bool
	plan     engine.NetworkPlan
	// The physical network's gateways, read before the tunnel's routes go
	// in; direct domain sets' host routes lead to them.
	gw4, gw6 string
	// bypass are the address-rule routes around the tunnel, removed on down.
	bypass []string
}

func newSystem(logf func(string, ...any)) *system {
	s := &system{logf: logf}
	if _, err := s.refreshPhysical(); err != nil {
		logf("no default route yet: %v", err)
	}
	return s
}

func (s *system) tunName() string { s.mu.Lock(); defer s.mu.Unlock(); return s.name }
func (s *system) physicalName() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.physName
}

var ifaceRE = regexp.MustCompile(`(?m)^\s*interface:\s*(\S+)`)

// refreshPhysical finds the interface of the default route and reports
// whether it changed.
func (s *system) refreshPhysical() (bool, error) {
	out, err := exec.Command("/sbin/route", "-n", "get", "-inet", "default").Output()
	if err != nil {
		return false, err
	}
	m := ifaceRE.FindSubmatch(out)
	if m == nil {
		return false, fmt.Errorf("default route has no interface")
	}
	name := string(m[1])
	if strings.HasPrefix(name, "utun") {
		// While connected, the system's default route is the tunnel's
		// service; the physical one stays as a scoped default route.
		name = scopedDefault()
		if name == "" {
			return false, nil
		}
	}
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	changed := s.physName != "" && s.physName != name
	s.physName = name
	s.mu.Unlock()
	s.physIdx.Store(int32(ifi.Index))
	return changed, nil
}

// scopedDefault finds the first default route that isn't a tunnel's.
func scopedDefault() string {
	out, err := exec.Command("/usr/sbin/netstat", "-rn", "-f", "inet").Output()
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 4 && f[0] == "default" && !strings.HasPrefix(f[3], "utun") {
			return f[3]
		}
	}
	return ""
}

// protect pins a socket to the physical interface.
func (s *system) protect(fd int) int {
	idx := int(s.physIdx.Load())
	if idx == 0 {
		return 0
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, idx); err != nil {
		// IPv6-only sockets take the IPv6 option instead.
		if err6 := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, idx); err6 != nil {
			return -1
		}
	}
	return 0
}

// apiClient makes Proton API calls leave through the physical interface,
// so they work while the tunnel is down or being rebuilt.
func (s *system) apiClient() *proton.Client {
	c := proton.NewClient()
	d := &net.Dialer{Timeout: 15 * time.Second, Control: func(_, _ string, rc syscall.RawConn) error {
		if *noProtect {
			return nil
		}
		var st int
		if err := rc.Control(func(fd uintptr) { st = s.protect(int(fd)) }); err != nil {
			return err
		}
		if st != 0 {
			return fmt.Errorf("could not pin socket to the network interface")
		}
		return nil
	}}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = d.DialContext
	tr.Proxy = nil
	c.HTTP = &http.Client{Timeout: 30 * time.Second, Transport: tr}
	return c
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return nil
}

// up creates the utun interface and gives it the tunnel addresses.
func (s *system) up(allowIPv6 bool, tr tunnel.Transport, plan engine.NetworkPlan) (tun.Device, error) {
	if _, err := s.refreshPhysical(); err != nil {
		return nil, fmt.Errorf("no network: %w", err)
	}
	mtu := tunnel.DefaultMTU
	if tr == tunnel.TCP || tr == tunnel.TLS {
		mtu = 1380
	}
	dev, err := tun.CreateTUN("utun", mtu)
	if err != nil {
		return nil, fmt.Errorf("create utun: %w", err)
	}
	name, _ := dev.Name()
	if err := run("/sbin/ifconfig", name, "inet", tunnel.ClientIPv4.String(), tunnel.DNSv4.String(), "netmask", "255.255.255.255", "mtu", fmt.Sprint(mtu), "up"); err != nil {
		dev.Close()
		return nil, err
	}
	// IPv6 always enters the tunnel: it is carried when allowed and
	// dropped otherwise, so it cannot leak around it.
	v6 := "fd00:5650:4e::2"
	if allowIPv6 {
		v6 = tunnel.ClientIPv6.String()
	}
	if err := run("/sbin/ifconfig", name, "inet6", v6, "prefixlen", "128"); err != nil {
		s.logf("ipv6 address: %v", err)
	}
	gw4, gw6 := defaultGateway("-inet"), defaultGateway("-inet6")
	s.mu.Lock()
	s.dev, s.name, s.ipv6, s.plan, s.gw4, s.gw6 = dev, name, allowIPv6, plan, gw4, gw6
	s.mu.Unlock()
	s.logf("created %s (mtu %d) over %s", name, mtu, s.physicalName())
	return dev, nil
}

var gatewayRE = regexp.MustCompile(`(?m)^\s*gateway:\s*(\S+)`)

// defaultGateway returns the gateway of the default route for a family
// ("-inet" or "-inet6"), with the interface scope for link-local IPv6.
func defaultGateway(family string) string {
	out, err := exec.Command("/sbin/route", "-n", "get", family, "default").Output()
	if err != nil {
		return ""
	}
	m := gatewayRE.FindSubmatch(out)
	if m == nil {
		return ""
	}
	gw := string(m[1])
	if family == "-inet6" && strings.HasPrefix(gw, "fe80:") && !strings.Contains(gw, "%") {
		if i := ifaceRE.FindSubmatch(out); i != nil {
			gw += "%" + string(i[1])
		}
	}
	if strings.HasPrefix(gw, "link#") {
		return ""
	}
	return gw
}

// routeAndDNS points routes and DNS at the tunnel. With a full tunnel,
// everything goes in; otherwise only the tunnel's DNS address and the
// host routes the engine adds for domain sets.
func (s *system) routeAndDNS() error {
	s.mu.Lock()
	name, plan := s.name, s.plan
	s.mu.Unlock()
	if plan.FullTunnel {
		for _, n := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
			if err := run("/sbin/route", "-q", "-n", "add", "-inet", n, "-interface", name); err != nil {
				return err
			}
		}
		for _, n := range []string{"::/1", "8000::/1"} {
			if err := run("/sbin/route", "-q", "-n", "add", "-inet6", n, "-interface", name); err != nil {
				s.logf("ipv6 route: %v", err)
			}
		}
	}
	s.ruleRoutes(plan, name)
	return s.setDNS()
}

// ruleRoutes adds the routes for domain sets' address rules: around the
// tunnel with a full tunnel, into it otherwise. They go with the
// interface, except the ones around it, which down removes.
func (s *system) ruleRoutes(plan engine.NetworkPlan, name string) {
	s.mu.Lock()
	gw4, gw6 := s.gw4, s.gw6
	s.mu.Unlock()
	cidrs := plan.TunnelRoutes
	if plan.FullTunnel {
		cidrs = plan.BypassRoutes
	}
	for _, c := range cidrs {
		fam, gw := "-inet", gw4
		if strings.Contains(c, ":") {
			fam, gw = "-inet6", gw6
		}
		args := []string{"-q", "-n", "add", fam, "-net", c}
		switch {
		case !plan.FullTunnel:
			args = append(args, "-interface", name)
		case gw != "":
			args = append(args, gw)
		default:
			s.logf("address rule %s: no %s gateway", c, fam)
			continue
		}
		if err := run("/sbin/route", args...); err != nil && !strings.Contains(err.Error(), "File exists") {
			s.logf("address rule %s: %v", c, err)
		}
	}
	s.mu.Lock()
	if plan.FullTunnel {
		s.bypass = append([]string(nil), cidrs...)
	}
	s.mu.Unlock()
}

// routes adds and removes host routes for single addresses: around the
// tunnel to the physical gateway with a full tunnel (domain sets that skip
// the VPN), into it otherwise (domain sets that use it).
func (s *system) routes(add, remove []netip.Addr) error {
	s.mu.Lock()
	name, full, gw4, gw6 := s.name, s.plan.FullTunnel, s.gw4, s.gw6
	s.mu.Unlock()
	if name == "" {
		return nil
	}
	var errs []error
	for _, a := range remove {
		fam := "-inet"
		if a.Is6() {
			fam = "-inet6"
		}
		_ = run("/sbin/route", "-q", "-n", "delete", fam, "-host", a.String())
	}
	for _, a := range add {
		fam, gw := "-inet", gw4
		if a.Is6() {
			fam, gw = "-inet6", gw6
		}
		args := []string{"-q", "-n", "add", fam, "-host", a.String()}
		switch {
		case !full:
			args = append(args, "-interface", name)
		case gw != "":
			args = append(args, gw)
		default:
			errs = append(errs, fmt.Errorf("no %s gateway for %s", fam, a))
			continue
		}
		if err := run("/sbin/route", args...); err != nil && !strings.Contains(err.Error(), "File exists") {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// down removes DNS and the interface. Routes go with the interface.
func (s *system) down() {
	s.restoreDNS()
	s.mu.Lock()
	bypass := s.bypass
	s.bypass = nil
	s.mu.Unlock()
	for _, c := range bypass {
		fam := "-inet"
		if strings.Contains(c, ":") {
			fam = "-inet6"
		}
		_ = run("/sbin/route", "-q", "-n", "delete", fam, "-net", c)
	}
	s.mu.Lock()
	dev := s.dev
	s.dev, s.name = nil, ""
	s.mu.Unlock()
	if dev != nil {
		dev.Close()
	}
}

func scutil(script string) (string, error) {
	cmd := exec.Command("/usr/sbin/scutil")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// vpnServiceKey is a network service of the helper's own in the dynamic
// store. Its DNS entry carries the tunnel's interface, so mDNSResponder
// sends lookups into the tunnel (DNS set on the Wi-Fi service is scoped to
// Wi-Fi and reads as unreachable). OverridePrimary makes it the primary
// service, which Network Extension VPNs also become. Removing the keys puts
// everything back, also after a crash.
const vpnServiceKey = "State:/Network/Service/dev.smartvpn.daemon"

// setDNS points the system's DNS at the tunnel: for every name with a
// full tunnel, or as a supplemental resolver for the domain sets' names
// when only they use the VPN.
func (s *system) setDNS() error {
	s.mu.Lock()
	name, plan := s.name, s.plan
	s.mu.Unlock()
	var script string
	if plan.FullTunnel {
		script = fmt.Sprintf("d.init\nd.add Addresses * %s\nd.add SubnetMasks * 255.255.255.255\nd.add DestAddresses * %s\nd.add InterfaceName %s\nd.add Router %s\nd.add OverridePrimary # 1\nset %s/IPv4\n",
			tunnel.ClientIPv4, tunnel.DNSv4, name, tunnel.DNSv4, vpnServiceKey)
		script += fmt.Sprintf("d.init\nd.add ServerAddresses * %s\nd.add SupplementalMatchDomains * \"\"\nd.add InterfaceName %s\nset %s/DNS\n",
			tunnel.DNSv4, name, vpnServiceKey)
	} else {
		if len(plan.TunnelDomains) == 0 {
			return nil
		}
		script = fmt.Sprintf("d.init\nd.add Addresses * %s\nd.add SubnetMasks * 255.255.255.255\nd.add DestAddresses * %s\nd.add InterfaceName %s\nset %s/IPv4\n",
			tunnel.ClientIPv4, tunnel.DNSv4, name, vpnServiceKey)
		script += fmt.Sprintf("d.init\nd.add ServerAddresses * %s\nd.add SupplementalMatchDomains * %s\nd.add SupplementalMatchDomainsNoSearch # 1\nd.add InterfaceName %s\nset %s/DNS\n",
			tunnel.DNSv4, strings.Join(plan.TunnelDomains, " "), name, vpnServiceKey)
	}
	if out, err := scutil(script); err != nil {
		return fmt.Errorf("set DNS: %v: %s", err, out)
	}
	flushDNS()
	return nil
}

// restoreDNS removes the helper's service.
func (s *system) restoreDNS() {
	if _, err := scutil("remove " + vpnServiceKey + "/DNS\nremove " + vpnServiceKey + "/IPv4\n"); err != nil {
		s.logf("restore DNS: %v", err)
	}
	flushDNS()
}

// recover undoes DNS changes left by a crash.
func (s *system) recover() { s.restoreDNS() }

func flushDNS() {
	_ = exec.Command("/usr/bin/dscacheutil", "-flushcache").Run()
	_ = exec.Command("/usr/bin/killall", "-HUP", "mDNSResponder").Run()
}
