package main

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"syscall"
	"unsafe"

	"tun_example/internal/iptool"
	"tun_example/internal/tunctl"

	"golang.org/x/sys/unix"
)

const (
	tunPrefixLen = 24
)

var (
	tun0IP     = net.ParseIP("10.0.0.2")
	tun1IP     = net.ParseIP("10.0.1.2")
	tun1SomeIP = net.ParseIP("10.0.1.3")
)

func main() {
	tun0 := mustCreateTun("tun0", fmt.Sprintf("%s/%d", tun0IP.String(), tunPrefixLen))
	tun1 := mustCreateTun("tun1", fmt.Sprintf("%s/%d", tun1IP.String(), tunPrefixLen))

	go pipe(tun0, tun1, &tun1SomeIP, nil)
	go pipe(tun1, tun0, nil, &tun0IP)

	select {}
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

func pipe(a io.Reader, b io.Writer, newSrc, newDst *net.IP) {
	buf := make([]byte, 2000)

	for {
		n, err := a.Read(buf)
		if err != nil {
			slog.Error("pipe read", "err", err)
			continue
		}

		packet := buf[:n]
		if len(packet) < iptool.IPHeaderMinSize {
			slog.Error("too small packet")
			continue
		}
		nat(packet, newSrc, newDst)

		_, err = b.Write(packet)
		if err != nil {
			slog.Error("pipe write", "err", err)
		}
	}
}

func nat(packet []byte, newSrc, newDst *net.IP) {
	var src, dst [4]byte
	if newSrc != nil {
		src = iptool.Src(packet)
		iptool.PutSrc(packet, [4]byte(newSrc.To4()))
	}
	if newDst != nil {
		dst = iptool.Dst(packet)
		iptool.PutDst(packet, [4]byte(newDst.To4()))
	}
	if newSrc != nil || newDst != nil {
		cs := iptool.IPChecksum(packet)
		iptool.PutIPChecksum(packet, cs)
	}

	protocol := packet[iptool.ProtocolOffset]
	switch protocol {
	case iptool.ProtocolTcp:
		tcpPacket := packet[iptool.IPHeaderSize(packet):]
		if len(tcpPacket) < iptool.TCPHeaderMinSize {
			slog.Error("too small tcp packet")
			return
		}
		checksum := iptool.TCPChecksum(tcpPacket)
		if newSrc != nil {
			checksum = iptool.RecalcTCPChecksumIP(checksum, src, [4]byte(newSrc.To4()))
		}
		if newDst != nil {
			checksum = iptool.RecalcTCPChecksumIP(checksum, dst, [4]byte(newDst.To4()))
		}
		iptool.PutTCPChecksum(tcpPacket, checksum)
	case iptool.ProtocolUdp:
		udpPacket := packet[iptool.IPHeaderSize(packet):]
		if len(udpPacket) < iptool.UdpChecksummOffset+2 {
			slog.Error("too small udp packet")
			return
		}
		checksum := iptool.UDPChecksum(udpPacket)
		if checksum != 0 {
			if newSrc != nil {
				checksum = iptool.RecalcTCPChecksumIP(checksum, src, [4]byte(newSrc.To4()))
			}
			if newDst != nil {
				checksum = iptool.RecalcTCPChecksumIP(checksum, dst, [4]byte(newDst.To4()))
			}
			iptool.PutUDPChecksum(udpPacket, checksum)
		}
	}
}
