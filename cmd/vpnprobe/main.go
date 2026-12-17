// Command vpnprobe signs in to Proton VPN, samples a country's servers, sends
// an HTTP probe through each one over a user space WireGuard tunnel (no root,
// no system VPN) and ranks them by what the probe measured.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/t0rr3sp3dr0/proton-vpn-smart-client/account"
	"github.com/t0rr3sp3dr0/proton-vpn-smart-client/proton"
	"github.com/t0rr3sp3dr0/proton-vpn-smart-client/store"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

type globals struct {
	api        string
	appVersion string
	home       string
	storeKind  string
	verbose    bool
}

func usage() {
	fmt.Fprint(os.Stderr, `vpnprobe finds the best Proton VPN server for you by probing it.

Usage:
  vpnprobe [global flags] <command> [flags]

Commands:
  login      sign in (you type your password in this terminal; it is not stored)
  logout     sign out and forget the saved session and key
  status     show who is signed in and where the session is kept
  servers    list servers, optionally for some countries
  probe      probe a share of a country's servers and rank them
  watch      keep probing domain sets from a config file and report switches
  route      show which domain set a host name belongs to
  version    print the version

Global flags:
`)
	flag.PrintDefaults()
	fmt.Fprint(os.Stderr, `
Run "vpnprobe <command> -h" for the flags of a command.
`)
}

func main() {
	var g globals
	flag.StringVar(&g.api, "api", proton.DefaultBaseURL, "Proton API base URL")
	flag.StringVar(&g.appVersion, "app-version", "", "value of the x-pm-appversion header (default "+proton.DefaultAppVersion+", Proton's value for third-party clients)")
	flag.StringVar(&g.home, "home", store.DefaultDir(), "directory for the server list cache (and the session when -store=file)")
	flag.StringVar(&g.storeKind, "store", "auto", "where to keep the session: auto, keychain (macOS) or file")
	flag.BoolVar(&g.verbose, "v", false, "verbose logging")
	flag.Usage = usage
	flag.Parse()
	if flag.NArg() == 0 {
		usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmd, args := flag.Arg(0), flag.Args()[1:]
	var err error
	switch cmd {
	case "login":
		err = cmdLogin(ctx, &g, args)
	case "logout":
		err = cmdLogout(ctx, &g, args)
	case "status":
		err = cmdStatus(ctx, &g, args)
	case "servers":
		err = cmdServers(ctx, &g, args)
	case "probe":
		err = cmdProbe(ctx, &g, args)
	case "watch":
		err = cmdWatch(ctx, &g, args)
	case "route":
		err = cmdRoute(args)
	case "version", "-version", "--version":
		fmt.Println("vpnprobe", version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "vpnprobe: unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(2)
		}
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "vpnprobe: stopped")
			os.Exit(130)
		}
		fmt.Fprintln(os.Stderr, "vpnprobe:", err)
		var api *proton.APIError
		if errors.As(err, &api) && api.Code == proton.CodeAppVersionUnsupported {
			fmt.Fprintln(os.Stderr, "hint: Proton refused the app version header; try -app-version with another value.")
		}
		os.Exit(1)
	}
}

// open returns the account with its saved state.
func (g *globals) open() (*account.Account, error) {
	api := proton.NewClient()
	api.BaseURL = g.api
	if g.appVersion != "" {
		api.AppVersion = g.appVersion
	}
	api.UserAgent = "vpnprobe/" + strings.TrimPrefix(version, "v") + " (third-party WireGuard client)"
	st, err := store.Open(g.home, g.storeKind)
	if err != nil {
		return nil, err
	}
	a, err := account.Open(api, st)
	if err != nil {
		return nil, fmt.Errorf("reading the saved session from %s: %w", st.Where(), err)
	}
	if g.appVersion != "" {
		api.AppVersion = g.appVersion
	}
	a.CacheDir = filepath.Join(g.home, "cache")
	return a, nil
}

func (g *globals) logf(format string, args ...any) {
	if g.verbose {
		fmt.Fprintf(os.Stderr, format+"\n", args...)
	}
}

// listFlag collects a repeatable flag; commas also separate values.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

// rawListFlag collects a repeatable flag without splitting on commas.
type rawListFlag []string

func (l *rawListFlag) String() string     { return strings.Join(*l, "; ") }
func (l *rawListFlag) Set(v string) error { *l = append(*l, v); return nil }
