package main

import (
	"fmt"
	"log/slog"
	"net"
	"os"

	"tun_example/internal/tunctl"

	"github.com/songgao/water"
)

var (
	tun0Peer = "10.0.0.1"
	tun1Peer = "10.0.1.1"
)

func init() {
	tun0Name = "u" + tun0Name
	tun1Name = "u" + tun1Name
}

func mustCreateTuns() (*water.Interface, *water.Interface) {
	mask := net.IP(net.CIDRMask(tunPrefixLen, 32)).String()

	tun0 := mustCreateTun(tun0Name, tun0IP.String(), tun0Peer, mask)
	tun1 := mustCreateTun(tun1Name, tun1IP.String(), tun1Peer, mask)
	return tun0, tun1
}

func mustCreateTun(name, localAddr, peerAddr, mask string) *water.Interface {
	tun, err := water.New(water.Config{
		DeviceType:             water.TUN,
		PlatformSpecificParams: water.PlatformSpecificParams{Name: name},
	})
	if err != nil {
		slog.Error(fmt.Sprintf("create tunnel: %v", err))
		os.Exit(1)
	}

	err = tunctl.UpIface(name, localAddr, peerAddr, mask)
	if err != nil {
		slog.Error(fmt.Sprintf("up face %v: %v", tun.Name(), err))
		os.Exit(1)
	}

	err = tunctl.AddIfaceRoute(name, peerAddr)
	if err != nil {
		slog.Error(fmt.Sprintf("add route %v: %v", tun.Name(), err))
		os.Exit(1)
	}

	slog.Info("interface created", "name", name)
	return tun
}
