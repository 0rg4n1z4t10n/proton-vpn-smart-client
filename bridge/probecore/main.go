// Command probecore is the C interface to the probe engine. It is built as a
// static library (go build -buildmode=c-archive) for macOS and iOS and
// wrapped by the ProbeKit Swift package, so both apps run the same Go code.
//
// Every call takes and returns JSON strings. Strings returned by the library
// must be released with ProbeCoreFree.
package main

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"sync"
	"unsafe"
)

// Version is set at build time.
var Version = "dev"

var (
	mu      sync.Mutex
	running = map[int64]context.CancelFunc{}
)

func reply(a answer) *C.char { return C.CString(string(a.JSON())) }

// ProbeCoreVersion returns the library version. Free the result.
//
//export ProbeCoreVersion
func ProbeCoreVersion() *C.char { return C.CString(Version) }

// ProbeCoreFree releases a string returned by the library.
//
//export ProbeCoreFree
func ProbeCoreFree(p *C.char) { C.free(unsafe.Pointer(p)) }

// ProbeCoreRun probes servers and blocks until done. id lets another thread
// cancel the run with ProbeCoreCancel. specJSON is a probe.Spec, serversJSON
// the server list (an array, or the API's {"LogicalServers": [...]}),
// privateKey the base64 WireGuard key registered for probing (not the live
// connection's key). Returns {"result": probe.Result} or {"error": "..."}.
//
//export ProbeCoreRun
func ProbeCoreRun(id C.int64_t, specJSON, serversJSON, privateKey *C.char) *C.char {
	ctx, cancel := context.WithCancel(context.Background())
	mu.Lock()
	running[int64(id)] = cancel
	mu.Unlock()
	defer func() {
		mu.Lock()
		delete(running, int64(id))
		mu.Unlock()
		cancel()
	}()
	return reply(run(ctx, C.GoString(specJSON), C.GoString(serversJSON), C.GoString(privateKey)))
}

// ProbeCoreCancel stops the run started with the same id.
//
//export ProbeCoreCancel
func ProbeCoreCancel(id C.int64_t) {
	mu.Lock()
	cancel := running[int64(id)]
	mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// ProbeCoreMatch returns the servers a spec's filter keeps and how many the
// sample would probe: {"result": {"servers": [...], "sample": n}}.
//
//export ProbeCoreMatch
func ProbeCoreMatch(specJSON, serversJSON *C.char) *C.char {
	return reply(match(C.GoString(specJSON), C.GoString(serversJSON)))
}

// ProbeCoreRoute returns the name of the domain set a host belongs to in a
// domain-set config, or "" when no set takes it: {"result": "name"}.
//
//export ProbeCoreRoute
func ProbeCoreRoute(configJSON, host *C.char) *C.char {
	return reply(route(C.GoString(configJSON), C.GoString(host)))
}

func main() {}
