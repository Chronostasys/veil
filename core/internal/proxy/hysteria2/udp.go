package hysteria2

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// randRead fills b with cryptographically random bytes.
func randRead(b []byte) (int, error) { return io.ReadFull(rand.Reader, b) }

// fragLifetime bounds how long an incomplete fragmented datagram is kept.
const fragLifetime = 10 * time.Second

// packetConn is one Hysteria2 UDP session. Every datagram carries the session
// id, so a single QUIC connection multiplexes independent UDP associations via
// Client.demuxDatagrams.
type packetConn struct {
	c         *Client
	conn      *quic.Conn
	sessionID uint32
	packetID  atomic.Uint32

	mu        sync.Mutex // guards deadline
	deadline  time.Time
	dlChanged chan struct{}

	fragMu sync.Mutex
	frags  map[uint16]*fragState

	wmu  sync.Mutex
	wbuf []byte

	inbox chan *udpMessage

	deadOnce  sync.Once
	connDead  chan struct{}
	closeOnce sync.Once
	closed    chan struct{}
}

func (p *packetConn) nextPacketID() uint16 {
	return uint16(p.packetID.Add(1) - 1)
}

func (p *packetConn) deliver(msg *udpMessage) {
	select {
	case p.inbox <- msg:
	default:
		// Drop newest on severe overload instead of blocking the shared demuxer.
	}
}

func (p *packetConn) signalConnDead() {
	p.deadOnce.Do(func() { close(p.connDead) })
}

// ReadFrom implements outbound.PacketConn.
func (p *packetConn) ReadFrom(b []byte) (int, netip.AddrPort, error) {
	for {
		msg, err := p.receive()
		if err != nil {
			return 0, netip.AddrPort{}, err
		}
		if msg.fragCount > 1 {
			data := p.addFragment(msg)
			if data == nil {
				continue
			}
			msg.data = data
		}
		addr, err := netip.ParseAddrPort(msg.addr)
		if err != nil {
			continue
		}
		return copy(b, msg.data), netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()), nil
	}
}

func (p *packetConn) receive() (*udpMessage, error) {
	for {
		select {
		case <-p.closed:
			return nil, net.ErrClosed
		default:
		}

		p.mu.Lock()
		dl := p.deadline
		p.mu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return nil, deadlineError{}
			}
			timer = time.NewTimer(d)
			timerCh = timer.C
		}

		select {
		case msg := <-p.inbox:
			if timer != nil {
				timer.Stop()
			}
			return msg, nil
		case <-p.closed:
			if timer != nil {
				timer.Stop()
			}
			return nil, net.ErrClosed
		case <-p.connDead:
			if timer != nil {
				timer.Stop()
			}
			return nil, errors.New("hysteria2: quic connection closed")
		case <-p.dlChanged:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timerCh:
			return nil, deadlineError{}
		}
	}
}

// addFragment collects fragments and returns the reassembled payload once it is
// complete.
func (p *packetConn) addFragment(msg *udpMessage) []byte {
	p.fragMu.Lock()
	defer p.fragMu.Unlock()

	now := time.Now()
	for id, st := range p.frags {
		if now.Sub(st.seen) > fragLifetime {
			delete(p.frags, id)
		}
	}
	st, ok := p.frags[msg.packetID]
	if !ok || st.total != int(msg.fragCount) {
		st = &fragState{
			frags: make([][]byte, msg.fragCount),
			total: int(msg.fragCount),
		}
		p.frags[msg.packetID] = st
	}
	if st.frags[msg.fragID] == nil {
		st.frags[msg.fragID] = append([]byte(nil), msg.data...)
		st.filled++
	}
	st.seen = now
	data := st.commit()
	if data != nil {
		delete(p.frags, msg.packetID)
	}
	return data
}

// WriteTo implements outbound.PacketConn.
func (p *packetConn) WriteTo(b []byte, addr netip.AddrPort) (int, error) {
	select {
	case <-p.closed:
		return 0, net.ErrClosed
	default:
	}

	if addr.Port() == 0 || !addr.Addr().IsValid() {
		return 0, fmt.Errorf("hysteria2: invalid destination %s", addr)
	}
	target := addrString(netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()))

	msg := &udpMessage{
		sessionID: p.sessionID,
		packetID:  p.nextPacketID(),
		fragID:    0,
		fragCount: 1,
		addr:      target,
		data:      b,
	}

	p.wmu.Lock()
	defer p.wmu.Unlock()

	packet := msg.appendTo(p.wbuf[:0])
	err := p.conn.SendDatagram(packet)
	var tooLarge *quic.DatagramTooLargeError
	if err == nil || !errors.As(err, &tooLarge) {
		if err != nil {
			return 0, err
		}
		return len(b), nil
	}

	maxPayload := int(tooLarge.MaxDatagramPayloadSize)
	if maxPayload <= 0 {
		return 0, fmt.Errorf("hysteria2: datagram too large and cannot be fragmented")
	}
	header := 4 + 2 + 1 + 1 + quicvarintLen(uint64(len(target))) + len(target)
	chunk := maxPayload - header
	if chunk <= 0 {
		return 0, fmt.Errorf("hysteria2: datagram header leaves no room for payload")
	}
	count := (len(b) + chunk - 1) / chunk
	if count > 255 {
		return 0, fmt.Errorf("hysteria2: payload %d bytes needs %d fragments (max 255)", len(b), count)
	}
	for i := 0; i < count; i++ {
		start := i * chunk
		end := min(start+chunk, len(b))
		frag := &udpMessage{
			sessionID: msg.sessionID,
			packetID:  msg.packetID,
			fragID:    uint8(i),
			fragCount: uint8(count),
			addr:      target,
			data:      b[start:end],
		}
		if err := p.conn.SendDatagram(frag.appendTo(p.wbuf[:0])); err != nil {
			return start, err
		}
	}
	return len(b), nil
}

// SetDeadline implements outbound.PacketConn.
func (p *packetConn) SetDeadline(t time.Time) error {
	p.mu.Lock()
	p.deadline = t
	p.mu.Unlock()
	select {
	case p.dlChanged <- struct{}{}:
	default:
	}
	return nil
}

// Close implements outbound.PacketConn.
func (p *packetConn) Close() error {
	p.closeOnce.Do(func() {
		close(p.closed)
		p.c.mu.Lock()
		delete(p.c.sessions, p.sessionID)
		p.c.mu.Unlock()
	})
	return nil
}

func quicvarintLen(v uint64) int {
	switch {
	case v < 64:
		return 1
	case v < 16384:
		return 2
	case v < 1073741824:
		return 4
	default:
		return 8
	}
}

var _ = binary.BigEndian
