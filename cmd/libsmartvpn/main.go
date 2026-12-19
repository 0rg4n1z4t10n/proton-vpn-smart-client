// Command libsmartvpn builds the VPN engine as a C library (go build
// -buildmode=c-archive) for the Swift app and its packet tunnel extension.
// Every call takes and returns JSON or plain strings; returned strings are
// allocated with malloc and must be released with SmartVPNFree.
package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/engine"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

// A write to stdout or stderr that hits a closed pipe (the simulator's log
// relay, Xcode detaching) makes the Go runtime kill the whole process with
// SIGPIPE unless Go itself was told to ignore it: the host's
// signal(SIGPIPE, SIG_IGN) isn't enough, because the runtime checks its own
// list and then resets the handler before raising the signal. The write then
// just fails with EPIPE.
func init() { signal.Ignore(syscall.SIGPIPE) }

var (
	mu   sync.Mutex
	eng  *engine.Engine
	logs = engine.NewLogRing(2000, nil)
	dev  tun.Device
)

// The offset wireguard-go's utun driver needs in front of each packet.
const tunOffset = 16

func cstr(s string) *C.char { return C.CString(s) }

func errStr(err error) *C.char {
	if err == nil {
		return nil
	}
	return cstr(err.Error())
}

//export SmartVPNInit
func SmartVPNInit(stateDir *C.char, inExtension C.int) *C.char {
	mu.Lock()
	defer mu.Unlock()
	if eng != nil {
		return nil
	}
	if runtime.GOOS == "ios" && inExtension != 0 {
		// Tunnel extensions on iOS are killed above about 50 MB.
		debug.SetMemoryLimit(30 << 20)
		debug.SetGCPercent(50)
	}
	opts := engine.Options{StateDir: C.GoString(stateDir), Logf: logs.Logf, Logs: logs}
	if inExtension != 0 {
		opts.Routes = callRoutes
		opts.SystemResolvers = systemResolvers
	}
	e, err := engine.New(opts)
	if err != nil {
		return errStr(err)
	}
	eng = e
	return nil
}

//export SmartVPNHandle
func SmartVPNHandle(req *C.char) *C.char {
	mu.Lock()
	e := eng
	mu.Unlock()
	if e == nil {
		return cstr(`{"error":"engine not initialised"}`)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	return cstr(string(e.HandleJSON(ctx, []byte(C.GoString(req)))))
}

// SmartVPNPrepare signs the key and loads servers. The extension calls it
// before applying tunnel network settings, while DNS still works normally.
//
//export SmartVPNPrepare
func SmartVPNPrepare() *C.char {
	mu.Lock()
	e := eng
	mu.Unlock()
	if e == nil {
		return cstr("engine not initialised")
	}
	if err := e.Reload(); err != nil {
		logs.Logf("reload state: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return errStr(e.Prepare(ctx))
}

// SmartVPNConnect starts routing on the tunnel's file descriptor. A
// negative fd makes the library find the utun socket the system gave the
// extension. mtu must match the network settings the extension applied.
//
//export SmartVPNConnect
func SmartVPNConnect(fd C.int, mtu C.int) *C.char {
	mu.Lock()
	defer mu.Unlock()
	if eng == nil {
		return cstr("engine not initialised")
	}
	if dev != nil {
		return nil
	}
	f := int(fd)
	if f < 0 {
		var err error
		if f, err = findTunFD(); err != nil {
			return errStr(err)
		}
	}
	d, err := tun.CreateTUNFromFile(os.NewFile(uintptr(f), "/dev/tun"), int(mtu))
	if err != nil {
		return errStr(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := eng.Connect(ctx, d, tunOffset); err != nil {
		d.Close()
		return errStr(err)
	}
	dev = d
	return nil
}

//export SmartVPNDisconnect
func SmartVPNDisconnect() {
	mu.Lock()
	defer mu.Unlock()
	if eng != nil {
		eng.Disconnect()
	}
	if dev != nil {
		dev.Close()
		dev = nil
	}
}

// SmartVPNTunnelMTU returns the MTU the current settings need.
//
//export SmartVPNTunnelMTU
func SmartVPNTunnelMTU() C.int {
	mu.Lock()
	defer mu.Unlock()
	if eng == nil {
		return C.int(tunnel.DefaultMTU)
	}
	s := eng.Settings()
	if s.Transport == tunnel.TCP || s.Transport == tunnel.TLS {
		return 1380
	}
	return C.int(tunnel.DefaultMTU)
}

// SmartVPNSettings returns the saved settings as JSON.
//
//export SmartVPNSettings
func SmartVPNSettings() *C.char {
	mu.Lock()
	defer mu.Unlock()
	if eng == nil {
		return cstr("{}")
	}
	b, _ := json.Marshal(eng.Settings())
	return cstr(string(b))
}

//export SmartVPNFree
func SmartVPNFree(p *C.char) { C.free(unsafe.Pointer(p)) }

func main() {}
