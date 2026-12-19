//go:build !darwin

package main

import (
	"errors"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/engine"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

const tunOffset = 16

var errUnsupported = errors.New("smartvpnd runs on macOS only")

type system struct{}

func newSystem(func(string, ...any)) *system     { return &system{} }
func (s *system) tunName() string                { return "" }
func (s *system) physicalName() string           { return "" }
func (s *system) refreshPhysical() (bool, error) { return false, errUnsupported }
func (s *system) protect(int) int                { return 0 }
func (s *system) apiClient() *proton.Client      { return proton.NewClient() }
func (s *system) up(bool, tunnel.Transport, engine.NetworkPlan) (tun.Device, error) {
	return nil, errUnsupported
}
func (s *system) routes(add, remove []netip.Addr) error { return errUnsupported }
func (s *system) routeAndDNS() error                    { return errUnsupported }
func (s *system) down()                                 {}
func (s *system) recover()                              {}
