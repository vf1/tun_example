package tunctl

import (
	"fmt"
	"os/exec"
)

func UpIface(name string, ipMask string) error {
	_ = exec.Command("ip", "addr", "flush", "dev", name).Run()
	if err := exec.Command("ip", "addr", "add", ipMask, "dev", name).Run(); err != nil {
		return fmt.Errorf("add ip (%v): %w", ipMask, err)
	}
	if err := exec.Command("ip", "link", "set", "dev", name, "up").Run(); err != nil {
		return fmt.Errorf("up iface: %v", err)
	}
	return nil
}
