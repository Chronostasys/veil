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

// XUDP carries UDP over a MUX stream (command=Mux + v1.mux.cool:666), matching
// Xray-core's common/mux frame layout:
//
//	2 bytes meta length
//	2 bytes session ID (uint16 BE)
//	1 byte  status (1=New, 2=Keep, 3=End, 4=KeepAlive)
//	1 byte  option (bit 0: has payload data)
//	[when status==New (or Keep with target):]
//	  1 byte  network (1=TCP, 2=UDP)
//	  2 bytes port (uint16 BE)
//	  1 byte  addr type (1=IPv4, 2=Domain, 3=IPv6)
//	  n bytes addr
//	[when option&0x01 != 0:]
//	  2 bytes payload length (uint16 BE)
//	  n bytes payload
const (
	muxTarget    = "v1.mux.cool"
	muxStatusNew = byte(1)
	muxStatusKeep = byte(2)
	muxStatusEnd  = byte(3)
	muxOptData    = byte(1)
	muxNetUDP     = byte(2)
)

type xudpConn struct {
	conn net.Conn

	wmu     sync.Mutex
	sentNew bool
	wDest   netip.AddrPort

	rmu   sync.Mutex
	rDest netip.AddrPort
}

func newXUDP(conn net.Conn, dest netip.AddrPort) *xudpConn {
	return &xudpConn{conn: conn, rDest: dest}
}

// WriteTo sends one datagram. Uses separate write lock so concurrent ReadFrom
// never deadlocks WriteTo.
func (c *xudpConn) WriteTo(p []byte, addr netip.AddrPort) (int, error) {
	if len(p) > maxPacketLen {
		return 0, fmt.Errorf("vless xudp: datagram too large (%d)", len(p))
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()

	addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	meta := make([]byte, 0, 26)
	// 2-byte Session ID = 1
	meta = append(meta, 0, 1)
	if !c.sentNew {
		meta = append(meta, muxStatusNew, muxOptData, muxNetUDP)
		meta = appendMuxAddrPort(meta, addr)
		c.sentNew = true
		c.wDest = addr
	} else if addr == c.wDest {
		meta = append(meta, muxStatusKeep, muxOptData)
	} else {
		meta = append(meta, muxStatusKeep, muxOptData, muxNetUDP)
		meta = appendMuxAddrPort(meta, addr)
		c.wDest = addr
	}

	frame := make([]byte, 2, 2+len(meta)+2+len(p))
	binary.BigEndian.PutUint16(frame, uint16(len(meta)))
	frame = append(frame, meta...)
	frame = append(frame, byte(len(p)>>8), byte(len(p)))
	frame = append(frame, p...)
	if _, err := c.conn.Write(frame); err != nil {
		return 0, err
	}
	return len(p), nil
}

// ReadFrom reads one datagram. Uses separate read lock so concurrent WriteTo
// never deadlocks ReadFrom.
func (c *xudpConn) ReadFrom(p []byte) (int, netip.AddrPort, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()

	for {
		var hdr [2]byte
		if _, err := io.ReadFull(c.conn, hdr[:]); err != nil {
			return 0, netip.AddrPort{}, err
		}
		metaLen := int(binary.BigEndian.Uint16(hdr[:]))
		if metaLen < 4 || metaLen > 512 {
			return 0, netip.AddrPort{}, fmt.Errorf("vless xudp: bad meta length %d", metaLen)
		}
		meta := make([]byte, metaLen)
		if _, err := io.ReadFull(c.conn, meta); err != nil {
			return 0, netip.AddrPort{}, err
		}
		status := meta[2]
		option := meta[3]

		addr := c.rDest
		if (status == muxStatusNew || status == muxStatusKeep) && len(meta) > 5 {
			// meta[4] is network (2=UDP), followed by port(2) + atyp(1) + addr
			if a, n := parseMuxAddrPort(meta[5:]); n > 0 {
				addr, c.rDest = a, a
			}
		}
		if status == muxStatusEnd {
			return 0, netip.AddrPort{}, io.EOF
		}
		if option&muxOptData == 0 {
			// Control/keepalive frame with no payload.
			continue
		}

		var lp [2]byte
		if _, err := io.ReadFull(c.conn, lp[:]); err != nil {
			return 0, netip.AddrPort{}, err
		}
		payloadLen := int(binary.BigEndian.Uint16(lp[:]))
		if payloadLen == 0 {
			return 0, addr, nil
		}
		if payloadLen <= len(p) {
			if _, err := io.ReadFull(c.conn, p[:payloadLen]); err != nil {
				return 0, netip.AddrPort{}, err
			}
			return payloadLen, addr, nil
		}
		// Fill caller's buffer and drain remaining payload bytes to stay in sync.
		if _, err := io.ReadFull(c.conn, p); err != nil {
			return 0, netip.AddrPort{}, err
		}
		if _, err := io.CopyN(io.Discard, c.conn, int64(payloadLen-len(p))); err != nil {
			return 0, netip.AddrPort{}, err
		}
		return len(p), addr, nil
	}
}

func (c *xudpConn) Close() error                  { return c.conn.Close() }
func (c *xudpConn) SetDeadline(t time.Time) error { return c.conn.SetDeadline(t) }

// appendMuxAddrPort encodes Xray Mux/VLESS address order: port(2) + atyp(1) + addr.
func appendMuxAddrPort(b []byte, ap netip.AddrPort) []byte {
	b = append(b, byte(ap.Port()>>8), byte(ap.Port()))
	a := ap.Addr().Unmap()
	if a.Is4() {
		v := a.As4()
		b = append(b, addrIPv4)
		return append(b, v[:]...)
	}
	v := a.As16()
	b = append(b, addrIPv6)
	return append(b, v[:]...)
}

func parseMuxAddrPort(b []byte) (netip.AddrPort, int) {
	if len(b) < 3 {
		return netip.AddrPort{}, 0
	}
	port := binary.BigEndian.Uint16(b[0:2])
	switch b[2] {
	case addrIPv4:
		if len(b) < 7 {
			return netip.AddrPort{}, 0
		}
		ip, _ := netip.AddrFromSlice(b[3:7])
		return netip.AddrPortFrom(ip, port), 7
	case addrIPv6:
		if len(b) < 19 {
			return netip.AddrPort{}, 0
		}
		ip, _ := netip.AddrFromSlice(b[3:19])
		return netip.AddrPortFrom(ip, port), 19
	case addrDomain:
		if len(b) < 4 {
			return netip.AddrPort{}, 0
		}
		n := int(b[3])
		if len(b) < 4+n {
			return netip.AddrPort{}, 0
		}
		if ip, err := netip.ParseAddr(string(b[4 : 4+n])); err == nil {
			return netip.AddrPortFrom(ip.Unmap(), port), 4 + n
		}
		return netip.AddrPort{}, 4 + n
	}
	return netip.AddrPort{}, 0
}

var _ outbound.PacketConn = (*xudpConn)(nil)
