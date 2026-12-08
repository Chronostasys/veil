package vless

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"veil/internal/outbound"
)

// Standard VLESS UDP (command=UDP, 0x02): the destination is carried once in
// the VLESS request header, and each subsequent datagram on the wire is simply:
//
//	2 byte big-endian payload length || payload
const maxDatagramPayload = maxPacketLen

// packetConn is an outbound.PacketConn over a VLESS UDP association.
type packetConn struct {
	conn   net.Conn
	remote netip.AddrPort

	rmu sync.Mutex
	wmu sync.Mutex
}

// ReadFrom implements outbound.PacketConn.
func (p *packetConn) ReadFrom(b []byte) (int, netip.AddrPort, error) {
	p.rmu.Lock()
	defer p.rmu.Unlock()

	var lenBuf [2]byte
	if _, err := io.ReadFull(p.conn, lenBuf[:]); err != nil {
		return 0, netip.AddrPort{}, err
	}
	length := int(binary.BigEndian.Uint16(lenBuf[:]))
	if length == 0 {
		return 0, p.remote, nil
	}
	if length <= len(b) {
		if _, err := io.ReadFull(p.conn, b[:length]); err != nil {
			return 0, netip.AddrPort{}, err
		}
		return length, p.remote, nil
	}
	// Caller buffer is shorter than the packet: fill b and drain the excess so
	// framing stays synchronized.
	if _, err := io.ReadFull(p.conn, b); err != nil {
		return 0, netip.AddrPort{}, err
	}
	if _, err := io.CopyN(io.Discard, p.conn, int64(length-len(b))); err != nil {
		return 0, netip.AddrPort{}, err
	}
	return len(b), p.remote, nil
}

// WriteTo implements outbound.PacketConn.
func (p *packetConn) WriteTo(b []byte, addr netip.AddrPort) (int, error) {
	if len(b) > maxDatagramPayload {
		return 0, fmt.Errorf("vless: datagram of %d bytes exceeds the maximum (%d)", len(b), maxDatagramPayload)
	}
	frame := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(b)))
	copy(frame[2:], b)

	p.wmu.Lock()
	defer p.wmu.Unlock()
	if _, err := p.conn.Write(frame); err != nil {
		return 0, err
	}
	return len(b), nil
}

// Close implements outbound.PacketConn.
func (p *packetConn) Close() error { return p.conn.Close() }

// SetDeadline implements outbound.PacketConn.
func (p *packetConn) SetDeadline(t time.Time) error { return p.conn.SetDeadline(t) }

var _ outbound.PacketConn = (*packetConn)(nil)
