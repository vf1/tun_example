package main

import (
	"io"
	"log/slog"
	"net"

	"tun_example/internal/iptool"
)

const (
	tunPrefixLen = 24
)

var (
	tun0Name   = "tun10" // will be changed to utun* on darwin
	tun1Name   = "tun11"
	tun0IP     = net.ParseIP("10.0.0.2")
	tun1IP     = net.ParseIP("10.0.1.2")
	tun1SomeIP = net.ParseIP("10.0.1.1")
)

func main() {
	tun0, tun1 := mustCreateTuns()

	go pipe(tun0, tun1, &tun1SomeIP, nil)
	go pipe(tun1, tun0, nil, &tun0IP)

	select {}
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
