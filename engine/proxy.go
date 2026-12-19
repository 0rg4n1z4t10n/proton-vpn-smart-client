package engine

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

// Proxy is a local proxy server that other clients (for example a
// rule-based proxy client) can send traffic through. Its connections follow
// SmartVPN's rules: a name is resolved through the tunnel's DNS, so it takes
// its domain set's server, and an address takes its address rule's. Via
// sends everything from this proxy through one domain set instead.
type Proxy struct {
	ID string `json:"id"`
	// Type is "socks5" or "http" (HTTP CONNECT and plain HTTP requests).
	Type string `json:"type"`
	// Listen is the address to listen on, "127.0.0.1:1080" by default for
	// SOCKS5 and "127.0.0.1:8080" for HTTP. Listening beyond this Mac needs
	// a username and password.
	Listen   string `json:"listen,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// Via is a domain set ID whose server every connection uses, or
	// "default" for the default route; empty follows the rules.
	Via     string `json:"via,omitempty"`
	Enabled bool   `json:"enabled"`
}

func (p Proxy) addr() string {
	if p.Listen != "" {
		return p.Listen
	}
	if p.Type == "http" {
		return "127.0.0.1:8080"
	}
	return "127.0.0.1:1080"
}

// Validate checks a proxy.
func (p Proxy) Validate(sets []DomainSet) error {
	if p.Type != "socks5" && p.Type != "http" {
		return fmt.Errorf("proxy %q: type must be socks5 or http", p.ID)
	}
	host, port, err := net.SplitHostPort(p.addr())
	if err != nil {
		return fmt.Errorf("proxy %q: listen address: %w", p.ID, err)
	}
	if n, err := strconv.Atoi(port); err != nil || n <= 0 || n > 65535 {
		return fmt.Errorf("proxy %q: bad port %q", p.ID, port)
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("proxy %q: listen on an IP address, not %q", p.ID, host)
	}
	if !a.IsLoopback() && (p.Username == "" || p.Password == "") {
		return fmt.Errorf("proxy %q listens beyond this device, so it needs a username and password", p.ID)
	}
	if p.Via != "" && p.Via != "default" {
		ok := false
		for _, d := range sets {
			ok = ok || d.ID == p.Via
		}
		if !ok {
			return fmt.Errorf("proxy %q: no domain set %q", p.ID, p.Via)
		}
	}
	return nil
}

// ProxyStatus is a running proxy.
type ProxyStatus struct {
	ID          string `json:"id"`
	Listen      string `json:"listen"`
	Connections int    `json:"connections"`
	Error       string `json:"error,omitempty"`
}

// proxies runs the enabled proxies while the engine is connected.
type proxies struct {
	e      *Engine
	r      *running
	mu     sync.Mutex
	open   map[string]int
	errs   map[string]string
	lns    []net.Listener
	listen []Proxy
}

func (e *Engine) startProxies(r *running, list []Proxy) *proxies {
	ps := &proxies{e: e, r: r, open: map[string]int{}, errs: map[string]string{}}
	for _, p := range list {
		if !p.Enabled {
			continue
		}
		ps.listen = append(ps.listen, p)
		ln, err := net.Listen("tcp", p.addr())
		if err != nil {
			ps.errs[p.ID] = err.Error()
			e.logf("proxy %s: %v", p.ID, err)
			continue
		}
		e.logf("proxy %s (%s) on %s", p.ID, p.Type, ln.Addr())
		ps.lns = append(ps.lns, ln)
		go ps.serve(ln, p)
	}
	go func() {
		<-r.ctx.Done()
		for _, ln := range ps.lns {
			ln.Close()
		}
	}()
	return ps
}

func (ps *proxies) status() []ProxyStatus {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	var out []ProxyStatus
	for _, p := range ps.listen {
		out = append(out, ProxyStatus{ID: p.ID, Listen: p.addr(), Connections: ps.open[p.ID], Error: ps.errs[p.ID]})
	}
	return out
}

func (ps *proxies) serve(ln net.Listener, p Proxy) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			ps.mu.Lock()
			ps.open[p.ID]++
			ps.mu.Unlock()
			defer func() {
				ps.mu.Lock()
				ps.open[p.ID]--
				ps.mu.Unlock()
			}()
			defer c.Close()
			var err error
			if p.Type == "http" {
				err = ps.serveHTTP(c, p)
			} else {
				err = ps.serveSOCKS(c, p)
			}
			if err != nil && !errors.Is(err, io.EOF) {
				ps.e.logf("proxy %s: %v", p.ID, err)
			}
		}()
	}
}

// dial opens a connection to host:port that follows the rules (or Via).
func (ps *proxies) dial(ctx context.Context, p Proxy, host string, port int) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		addrs = []netip.Addr{a.Unmap()}
	} else {
		// Lookups go to the tunnel's DNS address, which the router answers
		// through the name's domain set and pins the answer to it.
		res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return ps.e.proxyDial(ctx, network, netip.AddrPortFrom(tunnel.DNSv4, 53).String())
		}}
		ips, err := res.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", host, err)
		}
		for _, a := range ips {
			a = a.Unmap()
			if a.Is6() && !ps.e.Settings().AllowIPv6 {
				continue
			}
			addrs = append(addrs, a)
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("resolve %s: no usable address", host)
		}
	}
	if p.Via != "" {
		set := p.Via
		if set == "default" {
			set = ""
		}
		add, remove := ps.r.router.force(addrs, set)
		ps.r.router.applyRoutes(add, remove)
	}
	var last error
	for _, a := range addrs {
		c, err := ps.e.proxyDial(ctx, "tcp", netip.AddrPortFrom(a, uint16(port)).String())
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

// proxyDial dials through the system, whose routes lead into the tunnel.
func (e *Engine) proxyDial(ctx context.Context, network, addr string) (net.Conn, error) {
	if e.opts.ProxyDial != nil {
		return e.opts.ProxyDial(ctx, network, addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if t, ok := dst.(interface{ CloseWrite() error }); ok {
			t.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
}

// SOCKS5 (RFC 1928) with optional username and password (RFC 1929). Only
// CONNECT is served.
func (ps *proxies) serveSOCKS(c net.Conn, p Proxy) error {
	c.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(c)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return err
	}
	if hdr[0] != 5 {
		return fmt.Errorf("not SOCKS5")
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return err
	}
	want := byte(0)
	if p.Username != "" {
		want = 2
	}
	if !strings.Contains(string(methods), string([]byte{want})) {
		c.Write([]byte{5, 0xff})
		return fmt.Errorf("client offered no usable authentication")
	}
	c.Write([]byte{5, want})
	if want == 2 {
		v := make([]byte, 2)
		if _, err := io.ReadFull(br, v); err != nil {
			return err
		}
		user := make([]byte, v[1])
		io.ReadFull(br, user)
		l := make([]byte, 1)
		io.ReadFull(br, l)
		pass := make([]byte, l[0])
		if _, err := io.ReadFull(br, pass); err != nil {
			return err
		}
		if string(user) != p.Username || string(pass) != p.Password {
			c.Write([]byte{1, 1})
			return fmt.Errorf("wrong username or password")
		}
		c.Write([]byte{1, 0})
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return err
	}
	reply := func(code byte) { c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }
	if req[1] != 1 {
		reply(7)
		return fmt.Errorf("only CONNECT is supported")
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		io.ReadFull(br, b)
		host = netip.AddrFrom4([4]byte(b)).String()
	case 4:
		b := make([]byte, 16)
		io.ReadFull(br, b)
		host = netip.AddrFrom16([16]byte(b)).String()
	case 3:
		l := make([]byte, 1)
		io.ReadFull(br, l)
		b := make([]byte, l[0])
		io.ReadFull(br, b)
		host = string(b)
	default:
		reply(8)
		return fmt.Errorf("unknown address type")
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return err
	}
	port := int(binary.BigEndian.Uint16(pb))
	up, err := ps.dial(ps.r.ctx, p, host, port)
	if err != nil {
		reply(5)
		return err
	}
	defer up.Close()
	reply(0)
	c.SetDeadline(time.Time{})
	if n := br.Buffered(); n > 0 {
		b, _ := br.Peek(n)
		up.Write(b)
	}
	pipe(c, up)
	return nil
}

// HTTP proxy: CONNECT tunnels, and plain requests with absolute URLs (one
// request per connection).
func (ps *proxies) serveHTTP(c net.Conn, p Proxy) error {
	c.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return err
	}
	if p.Username != "" {
		u, pw, ok := proxyAuth(req)
		if !ok || u != p.Username || pw != p.Password {
			io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"SmartVPN\"\r\nContent-Length: 0\r\n\r\n")
			return fmt.Errorf("wrong or missing proxy credentials")
		}
	}
	target := req.Host
	if req.Method != http.MethodConnect {
		if req.URL.Host == "" {
			io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
			return fmt.Errorf("request without an absolute URL")
		}
		target = req.URL.Host
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		host, portStr = target, "80"
		if req.Method == http.MethodConnect {
			portStr = "443"
		}
	}
	port, _ := strconv.Atoi(portStr)
	up, err := ps.dial(ps.r.ctx, p, host, port)
	if err != nil {
		io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return err
	}
	defer up.Close()
	c.SetDeadline(time.Time{})
	if req.Method == http.MethodConnect {
		io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		if n := br.Buffered(); n > 0 {
			b, _ := br.Peek(n)
			up.Write(b)
		}
		pipe(c, up)
		return nil
	}
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	req.Header.Set("Connection", "close")
	req.RequestURI = ""
	req.Close = true
	if err := req.Write(up); err != nil {
		return err
	}
	_, err = io.Copy(c, up)
	return err
}

func proxyAuth(r *http.Request) (user, pass string, ok bool) {
	h := r.Header.Get("Proxy-Authorization")
	if h == "" {
		return "", "", false
	}
	fake := &http.Request{Header: http.Header{"Authorization": {h}}}
	return fake.BasicAuth()
}
