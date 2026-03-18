package tunctl

import (
	"fmt"
	"os/exec"
)

func UpIface(name, localAddr, peerAddr, mask string) error {
	if err := exec.Command("ifconfig", name, localAddr, peerAddr, "netmask", mask, "up").Run(); err != nil {
		return fmt.Errorf("ifconfig (%v): %w", name, err)
	}
	return nil
}

func AddIfaceRoute(name, addr string) error {
	if err := exec.Command("route", "add", "-ifscope", name, "default", addr).Run(); err != nil {
		return fmt.Errorf("route add: %w", err)
	}
	return nil
}
