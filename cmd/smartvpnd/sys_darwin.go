package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/t0rr3sp3dr0/proton-vpn-smart-client/proton"
	"github.com/t0rr3sp3dr0/proton-vpn-smart-client/tunnel"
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
	dnsSvc   string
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
		return false, nil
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
	// Resolve the API's name outside the tunnel as well.
	tr.Proxy = nil
	c.HTTP = &http.Client{Timeout: 30 * time.Second, Transport: tr}
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		return d.DialContext(ctx, network, address)
	}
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
func (s *system) up(allowIPv6 bool, tr tunnel.Transport) (tun.Device, error) {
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
	s.mu.Lock()
	s.dev, s.name, s.ipv6 = dev, name, allowIPv6
	s.mu.Unlock()
	s.logf("created %s (mtu %d) over %s", name, mtu, s.physicalName())
	return dev, nil
}

// routeAndDNS sends all traffic into the tunnel and points DNS at it.
func (s *system) routeAndDNS() error {
	s.mu.Lock()
	name := s.name
	s.mu.Unlock()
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
	return s.setDNS()
}

// down removes DNS and the interface. Routes go with the interface.
func (s *system) down() {
	s.restoreDNS()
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

var primaryRE = regexp.MustCompile(`PrimaryService\s*:\s*(\S+)`)

const oldDNSKey = "State:/Network/SmartVPN/OldDNS"

// setDNS points the primary network service's DNS at the tunnel, keeping
// the old value under State:/Network/SmartVPN so it can be put back, even
// after a crash.
func (s *system) setDNS() error {
	out, err := scutil("show State:/Network/Global/IPv4\n")
	if err != nil {
		return fmt.Errorf("read primary service: %v", err)
	}
	m := primaryRE.FindStringSubmatch(out)
	if m == nil {
		return fmt.Errorf("no primary network service")
	}
	svc := m[1]
	key := "State:/Network/Service/" + svc + "/DNS"
	cur, _ := scutil("show " + key + "\n")
	script := ""
	if strings.Contains(cur, "No such key") {
		script += "d.init\nd.add ServiceID " + svc + "\nd.add Missing 1\nset " + oldDNSKey + "\n"
	} else {
		script += "get " + key + "\nd.add ServiceID " + svc + "\nset " + oldDNSKey + "\n"
	}
	script += "d.init\nd.add ServerAddresses * " + tunnel.DNSv4.String() + "\nd.add SupplementalMatchDomains * \"\"\nset " + key + "\n"
	if _, err := scutil(script); err != nil {
		return fmt.Errorf("set DNS: %v", err)
	}
	s.mu.Lock()
	s.dnsSvc = svc
	s.mu.Unlock()
	flushDNS()
	if setup, _ := scutil("show Setup:/Network/Service/" + svc + "/DNS\n"); strings.Contains(setup, "ServerAddresses") {
		s.logf("this network has DNS servers set by hand in System Settings; they may take precedence over the tunnel's DNS, so domain sets may not apply")
	}
	return nil
}

// restoreDNS puts back what setDNS replaced.
func (s *system) restoreDNS() {
	out, _ := scutil("show " + oldDNSKey + "\n")
	if strings.Contains(out, "No such key") || out == "" {
		return
	}
	var svc string
	missing := false
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if v, ok := strings.CutPrefix(l, "ServiceID : "); ok {
			svc = v
		}
		if strings.HasPrefix(l, "Missing : ") {
			missing = true
		}
	}
	if svc == "" {
		scutil("remove " + oldDNSKey + "\n")
		return
	}
	key := "State:/Network/Service/" + svc + "/DNS"
	script := ""
	if missing {
		script = "remove " + key + "\n"
	} else {
		script = "get " + oldDNSKey + "\nd.remove ServiceID\nset " + key + "\n"
	}
	script += "remove " + oldDNSKey + "\n"
	if _, err := scutil(script); err != nil {
		s.logf("restore DNS: %v", err)
	}
	flushDNS()
	s.mu.Lock()
	s.dnsSvc = ""
	s.mu.Unlock()
}

// recover undoes DNS changes left by a crash.
func (s *system) recover() { s.restoreDNS() }

func flushDNS() {
	_ = exec.Command("/usr/bin/dscacheutil", "-flushcache").Run()
	_ = exec.Command("/usr/bin/killall", "-HUP", "mDNSResponder").Run()
}
