package main

import (
	"fmt"
	"log/slog"
	"os"
	"syscall"
	"unsafe"

	"tun_example/internal/tunctl"

	"golang.org/x/sys/unix"
)

func mustCreateTuns() (*os.File, *os.File) {
	tun0 := mustCreateTun(tun0Name, fmt.Sprintf("%s/%d", tun0IP.String(), tunPrefixLen))
	tun1 := mustCreateTun(tun1Name, fmt.Sprintf("%s/%d", tun1IP.String(), tunPrefixLen))
	return tun0, tun1
}

func mustCreateTun(name string, ipMask string) *os.File {
	f, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		panic(err)
	}

	ifreq, err := unix.NewIfreq(name)
	if err != nil {
		slog.Error("new ifreq", "err", err)
		os.Exit(1)
	}
	ifreq.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)

	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(unix.TUNSETIFF),
		uintptr(unsafe.Pointer(ifreq)),
	)
	if errno != 0 {
		err := os.NewSyscallError("ioctl", errno)
		slog.Error(fmt.Sprintf("create tunnel %v: %v", name, err))
		os.Exit(1)
	}

	err = tunctl.UpIface(name, ipMask)
	if err != nil {
		slog.Error(fmt.Sprintf("up face %v: %v", name, err))
		os.Exit(1)
	}

	slog.Info("interface created", "name", name, "ip", ipMask)
	return f
}
