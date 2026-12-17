//go:build !darwin && !ios

package main

func findTunFD() (int, error) { return -1, errNoTun }
