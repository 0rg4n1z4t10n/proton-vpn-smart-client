package main

/*
#include <stdlib.h>

// The host's route callback: it receives {"add":[...],"remove":[...]} and
// returns 0 once the routes are in place.
typedef int (*SmartVPNRoutesFunc)(const char *json);

static int smartvpn_call_routes(SmartVPNRoutesFunc f, const char *json) {
	return f ? f(json) : -1;
}
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sync"
	"unsafe"
)

var (
	hookMu   sync.Mutex
	routesFn C.SmartVPNRoutesFunc
)

// SmartVPNSetRoutesCallback registers the function that changes the
// tunnel's routes for single addresses (see engine.RouteHook). Call it
// before SmartVPNConnect.
//
//export SmartVPNSetRoutesCallback
func SmartVPNSetRoutesCallback(f C.SmartVPNRoutesFunc) {
	hookMu.Lock()
	routesFn = f
	hookMu.Unlock()
}

func callRoutes(add, remove []netip.Addr) error {
	hookMu.Lock()
	f := routesFn
	hookMu.Unlock()
	if f == nil {
		return fmt.Errorf("the host has no route callback")
	}
	b, _ := json.Marshal(struct {
		Add    []netip.Addr `json:"add"`
		Remove []netip.Addr `json:"remove"`
	}{nonNil(add), nonNil(remove)})
	cs := C.CString(string(b))
	defer C.free(unsafe.Pointer(cs))
	if rc := C.smartvpn_call_routes(f, cs); rc != 0 {
		return fmt.Errorf("route callback failed (%d)", int(rc))
	}
	return nil
}

func nonNil(a []netip.Addr) []netip.Addr {
	if a == nil {
		return []netip.Addr{}
	}
	return a
}

// SmartVPNPlan returns how the tunnel's routes and DNS should be set up
// for the saved settings (engine.NetworkPlan as JSON).
//
//export SmartVPNPlan
func SmartVPNPlan() *C.char {
	mu.Lock()
	defer mu.Unlock()
	if eng == nil {
		return cstr(`{"fullTunnel":true}`)
	}
	b, _ := json.Marshal(eng.Plan())
	return cstr(string(b))
}
