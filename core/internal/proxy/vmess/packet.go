package vmess

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"veil/internal/outbound"
)

// packetConn is the UDP half of a VMess session (cmdUDP = 0x02): the
// destination is carried in the VMess request header, and each AEAD chunk
// carries one raw UDP datagram payload (matching Xray / v2ray / sing-box).
type packetConn struct {
	conn   net.Conn
	remote netip.AddrPort

	writeMu sync.Mutex
	writer  *chunkWriter

	readMu sync.Mutex
	reader *responseReader

	closeOnce sync.Once
	closed    atomic.Bool
}

var _ outbound.PacketConn = (*packetConn)(nil)

// WriteTo sends one datagram as a single AEAD chunk.
func (p *packetConn) WriteTo(b []byte, addr netip.AddrPort) (int, error) {
	if len(b) > maxDatagramSize {
		return 0, fmt.Errorf("vmess: datagram of %d bytes exceeds %d", len(b), maxDatagramSize)
	}

	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if p.closed.Load() {
		return 0, net.ErrClosed
	}
	if _, err := p.writer.Write(b); err != nil {
		return 0, err
	}
	return len(b), nil
}

// ReadFrom receives one datagram chunk.
func (p *packetConn) ReadFrom(b []byte) (int, netip.AddrPort, error) {
	p.readMu.Lock()
	defer p.readMu.Unlock()

	if p.closed.Load() {
		return 0, netip.AddrPort{}, net.ErrClosed
	}

	chunk, err := p.reader.nextChunk()
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	return copy(b, chunk), p.remote, nil
}

// Close closes the association.
func (p *packetConn) Close() error {
	var err error
	p.closeOnce.Do(func() {
		p.closed.Store(true)
		err = p.conn.Close()
	})
	return err
}

// SetDeadline applies to the underlying stream in both directions.
func (p *packetConn) SetDeadline(t time.Time) error {
	return p.conn.SetDeadline(t)
}

// maxDatagramSize bounds what we accept from WriteTo; the chunk length field
// caps a frame at 64 KiB anyway.
const maxDatagramSize = 8192
