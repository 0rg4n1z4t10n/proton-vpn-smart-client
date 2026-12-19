package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/account"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
)

// terminal is where prompts are read; /dev/tty so piping output still works.
func terminal() (*os.File, func(), error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		if term.IsTerminal(int(os.Stdin.Fd())) {
			return os.Stdin, func() {}, nil
		}
		return nil, nil, errors.New("login needs a terminal to type the password in")
	}
	return f, func() { f.Close() }, nil
}

func cmdLogin(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	user := fs.String("username", "", "Proton user name or email (asked for when empty)")
	hvToken := fs.String("hv-token", "", "token from a solved human verification page, when a previous login asked for one")
	if err := fs.Parse(args); err != nil {
		return err
	}
	a, err := g.open()
	if err != nil {
		return err
	}
	tty, closeTTY, err := terminal()
	if err != nil {
		return err
	}
	defer closeTTY()
	in := bufio.NewReader(tty)

	name := strings.TrimSpace(*user)
	if name == "" {
		fmt.Fprint(tty, "Proton user name or email: ")
		line, err := in.ReadString('\n')
		if err != nil {
			return err
		}
		name = strings.TrimSpace(line)
	}
	if name == "" {
		return errors.New("no user name")
	}
	fmt.Fprint(tty, "Password (not shown, not saved): ")
	pw, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	if err != nil {
		return err
	}
	defer clear(pw)

	twoFactor := func(ctx context.Context) (string, error) {
		fmt.Fprint(tty, "Two-factor code from your authenticator app: ")
		line, err := in.ReadString('\n')
		return strings.TrimSpace(line), err
	}
	lctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	err = a.Login(lctx, name, pw, twoFactor, proton.LoginOptions{HumanVerificationToken: *hvToken})
	var hv *proton.HumanVerificationError
	if errors.As(err, &hv) {
		return fmt.Errorf("Proton wants a human check before this sign-in.\n"+
			"Open this page in a browser and complete it:\n  %s\n"+
			"then run: vpnprobe login -hv-token %s", hv.Challenge.VerificationPageURL(), hv.Challenge.Token)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Signed in as %s. Session saved in %s.\n", name, a.Store.Where())

	// Register the WireGuard key now so the first probe starts faster.
	if _, err := a.ReadyKey(ctx, account.KeyProbe); err != nil {
		fmt.Fprintln(os.Stderr, "warning:", err)
	} else if c := a.Certificate(account.KeyProbe); c != nil {
		fmt.Fprintf(os.Stderr, "WireGuard key registered until %s.\n", account.CertificateExpires(c).Local().Format(time.DateTime))
	}
	if tier, err := a.MaxTier(ctx); err == nil {
		fmt.Fprintf(os.Stderr, "Plan allows server tier %d (%s).\n", tier, tierName(tier))
	}
	return nil
}

func tierName(t int) string {
	if t <= 0 {
		return "free servers only"
	}
	return "all servers"
}

func cmdLogout(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("logout", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	a, err := g.open()
	if err != nil {
		return err
	}
	if err := a.Logout(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "note: Proton did not confirm the sign-out:", err)
	}
	fmt.Fprintln(os.Stderr, "Signed out; saved session and key removed.")
	return nil
}

func cmdStatus(ctx context.Context, g *globals, args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	a, err := g.open()
	if err != nil {
		return err
	}
	fmt.Println("version:   ", version)
	fmt.Println("session in:", a.Store.Where())
	if !a.SignedIn() {
		fmt.Println("signed in:  no (run `vpnprobe login`)")
		return nil
	}
	fmt.Println("signed in: ", a.Username())
	if c := a.Certificate(account.KeyProbe); c != nil {
		fmt.Println("key valid: ", "until", account.CertificateExpires(c).Local().Format(time.DateTime))
	}
	if tier, err := a.MaxTier(ctx); err == nil {
		fmt.Printf("plan:       tier %d (%s)\n", tier, tierName(tier))
	} else {
		fmt.Println("plan:       unknown:", err)
	}
	return nil
}
