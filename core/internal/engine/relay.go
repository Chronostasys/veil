package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"veil/internal/outbound"
	"veil/internal/transport"
)

// bufPool recycles 32 KiB relay buffers; a long-lived proxy must not allocate a
// fresh buffer for every megabyte it moves.
var bufPool = sync.Pool{New: func() any { b := make([]byte, 32*1024); return &b }}

// udpBufPool recycles 64 KiB UDP buffers to avoid per-datagram heap churn.
var udpBufPool = sync.Pool{New: func() any { b := make([]byte, 64*1024); return &b }}

const (
	// idleTimeout bounds how long a half-dead connection can occupy a slot.
	idleTimeout = 10 * time.Minute
	// writeTimeout bounds how long a single Write may stall on a blackholed peer.
	writeTimeout = 60 * time.Second
	// halfCloseGrace bounds how long the remaining direction may drain after
	// the peer finishes when the transport does not support CloseWrite().
	halfCloseGrace = 5 * time.Second
	// udpIdleTimeout bounds bidirectional UDP / QUIC flow lifetime when idle.
	udpIdleTimeout = 60 * time.Second
)

// HandleTCP implements inbound.Handler and the netstack TCP forwarder.
func (e *Engine) HandleTCP(ctx context.Context, client net.Conn, target, source string) error {
	ob, action, target, err := e.route(ctx, "tcp", target)
	if err != nil {
		_ = client.Close()
		return err
	}
	upstream, err := dialOutbound(ctx, ob, "tcp", target)
	if err != nil {
		// Warn level on purpose: this is the line that tells us (and the user)
		// which hop broke — the in-app log viewer shows it without a debugger.
		e.log.Warnf("tcp %s via %s failed: %v", target, ob.Tag(), err)
		_ = client.Close()
		return err
	}
	e.log.Debugf("tcp %s via %s (%s)", target, ob.Tag(), action.Rule)

	tracked := e.stats.conns.Add(&Conn{
		Network:  "tcp",
		Source:   source,
		Dest:     target,
		Outbound: ob.Tag(),
		Rule:     action.Rule,
		Chain:    ob.Type(),
		closer:   upstream,
	})
	if tracked == nil {
		e.log.Warnf("connection limit reached, dropping %s -> %s", source, target)
		_ = upstream.Close()
		_ = client.Close()
		return errors.New("connection limit reached")
	}
	e.stats.active.Add(1)
	e.stats.totalConn.Add(1)

	stopCancel := context.AfterFunc(ctx, func() {
		_ = tracked.Close()
		_ = client.Close()
	})
	defer func() {
		stopCancel()
		e.stats.active.Add(-1)
		e.stats.conns.Remove(tracked.ID)
		_ = tracked.Close()
		_ = client.Close()
	}()

	var halfClosed atomic.Bool
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		pipe(upstream, client, &tracked.up, e.stats.AddUp, &halfClosed)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			// Transport cannot signal TCP half-close (e.g. utls/ws/grpc/vision/hy2).
			// Switch the opposite direction to a short drain deadline so dead
			// connections do not pin goroutines & registry slots for 10 minutes.
			halfClosed.Store(true)
			_ = upstream.SetReadDeadline(time.Now().Add(halfCloseGrace))
		}
	}()
	go func() {
		defer wg.Done()
		pipe(client, upstream, &tracked.down, e.stats.AddDown, &halfClosed)
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			halfClosed.Store(true)
			_ = client.SetReadDeadline(time.Now().Add(halfCloseGrace))
		}
	}()
	wg.Wait()
	return nil
}

// pipe copies src to dst, counting bytes and refreshing read/write deadlines
// so a silently dead peer cannot pin resources forever.
func pipe(dst, src net.Conn, counter *atomic.Int64, global func(int64), halfClosed *atomic.Bool) {
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	buf := *bp
	for {
		rd := idleTimeout
		if halfClosed != nil && halfClosed.Load() {
			rd = halfCloseGrace
		}
		_ = src.SetReadDeadline(time.Now().Add(rd))
		n, err := src.Read(buf)
		if n > 0 {
			if counter != nil {
				counter.Add(int64(n))
			}
			if global != nil {
				global(int64(n))
			}
			_ = dst.SetWriteDeadline(time.Now().Add(writeTimeout))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// HandleUDPConn implements netstack.UDPStreamHandler: true full-duplex
// bidirectional UDP relay for TUN flows (QUIC/HTTP3, WebRTC, gaming) and
// concurrent DNS hijacking on port 53.
func (e *Engine) HandleUDPConn(ctx context.Context, client net.Conn, target, source string) error {
	defer client.Close()

	// Port 53: intercept DNS locally and answer queries concurrently so a slow
	// lookup never head-of-line blocks subsequent queries on the same socket.
	e.mu.RLock()
	resolver := e.resolver
	e.mu.RUnlock()
	if resolver != nil {
		if _, port, err := net.SplitHostPort(target); err == nil && port == "53" {
			return e.serveDNSDatagrams(ctx, client, resolver)
		}
	}

	ob, action, routed, err := e.route(ctx, "udp", target)
	if err != nil {
		return err
	}
	target = routed

	ap, err := e.udpAddr(target)
	if err != nil {
		return err
	}

	dctx, dcancel := context.WithTimeout(ctx, 10*time.Second)
	var (
		pc         outbound.PacketConn
		directConn net.Conn
		closer     interface{ Close() error }
	)
	if po, ok := ob.(outbound.PacketOutbound); ok {
		pc, err = po.DialPacket(dctx, ap.String())
		closer = pc
	} else {
		// e.g. VLESS Vision without XUDP support: keep one persistent protected
		// direct UDP socket per flow (preserves source port for QUIC/STUN) and
		// log at Debugf once per flow instead of Infof per packet.
		e.log.Debugf("udp via %s unsupported, using direct udp flow for %s", ob.Tag(), target)
		directConn, err = transport.NewDialer().DialContext(dctx, "udp", ap.String())
		closer = directConn
	}
	dcancel()
	if err != nil {
		e.log.Debugf("udp dial %s via %s failed: %v", target, ob.Tag(), err)
		return err
	}

	tracked := e.stats.conns.Add(&Conn{
		Network:  "udp",
		Source:   source,
		Dest:     target,
		Outbound: ob.Tag(),
		Rule:     action.Rule,
		Chain:    ob.Type(),
		closer:   closer,
	})
	if tracked == nil {
		_ = closer.Close()
		return errors.New("connection limit reached")
	}
	e.stats.active.Add(1)
	e.stats.totalConn.Add(1)

	stopCancel := context.AfterFunc(ctx, func() {
		_ = tracked.Close()
		_ = client.Close()
	})
	defer func() {
		stopCancel()
		e.stats.active.Add(-1)
		e.stats.conns.Remove(tracked.ID)
		_ = tracked.Close()
		_ = client.Close()
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	// Uplink: TUN -> remote
	go func() {
		defer wg.Done()
		defer func() { _ = tracked.Close() }()
		bp := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bp)
		buf := *bp
		for {
			_ = client.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			n, rerr := client.Read(buf)
			if n > 0 {
				tracked.up.Add(int64(n))
				e.stats.AddUp(int64(n))
				var werr error
				if pc != nil {
					_ = pc.SetDeadline(time.Now().Add(udpIdleTimeout))
					_, werr = pc.WriteTo(buf[:n], ap)
				} else {
					_ = directConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
					_, werr = directConn.Write(buf[:n])
				}
				if werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	// Downlink: remote -> TUN
	go func() {
		defer wg.Done()
		defer func() { _ = client.Close() }()
		bp := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bp)
		buf := *bp
		for {
			var (
				n    int
				rerr error
			)
			if pc != nil {
				_ = pc.SetDeadline(time.Now().Add(udpIdleTimeout))
				n, _, rerr = pc.ReadFrom(buf)
			} else {
				_ = directConn.SetReadDeadline(time.Now().Add(udpIdleTimeout))
				n, rerr = directConn.Read(buf)
			}
			if n > 0 {
				tracked.down.Add(int64(n))
				e.stats.AddDown(int64(n))
				_ = client.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if _, werr := client.Write(buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	wg.Wait()
	return nil
}

func (e *Engine) serveDNSDatagrams(ctx context.Context, client net.Conn, resolver interface {
	Exchange(context.Context, []byte) ([]byte, error)
}) error {
	var (
		writeMu sync.Mutex
		wg      sync.WaitGroup
		sem     = make(chan struct{}, 16)
	)
	stopCancel := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer func() {
		stopCancel()
		wg.Wait()
	}()

	buf := make([]byte, 4096)
	for {
		_ = client.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, err := client.Read(buf)
		if err != nil {
			return nil
		}
		if n == 0 {
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return nil
		}
		wg.Add(1)
		go func(payload []byte) {
			defer wg.Done()
			defer func() { <-sem }()
			rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			resp, exErr := resolver.Exchange(rctx, payload)
			cancel()
			if exErr != nil || len(resp) == 0 {
				return
			}
			writeMu.Lock()
			_ = client.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, _ = client.Write(resp)
			writeMu.Unlock()
		}(pkt)
	}
}

// udpSession is a cached UDP association for one outbound + destination + source.
type udpSession struct {
	pc   outbound.PacketConn
	ob   string
	mu   sync.Mutex
	last time.Time
}

// udpKey identifies a UDP association, scoped by source so different apps /
// sockets never collide or steal each other's replies.
type udpKey struct {
	ob     string
	target string
	source string
}

// HandleUDP implements inbound.Handler: one datagram in, one datagram out
// (used by SOCKS5 UDP associate and tests; TUN uses full-duplex HandleUDPConn).
func (e *Engine) HandleUDP(ctx context.Context, payload []byte, target, source string) ([]byte, error) {
	// DNS hijack: anything aimed at :53 is answered locally through the resolver.
	e.mu.RLock()
	resolver := e.resolver
	e.mu.RUnlock()
	if resolver != nil {
		if _, port, err := net.SplitHostPort(target); err == nil && port == "53" {
			rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			return resolver.Exchange(rctx, payload)
		}
	}

	ob, _, routed, err := e.route(ctx, "udp", target)
	if err != nil {
		return nil, err
	}
	target = routed
	po, ok := ob.(outbound.PacketOutbound)
	if !ok {
		e.log.Debugf("udp via %s unsupported, using direct udp for %s", ob.Tag(), target)
		return e.directUDP(ctx, payload, target)
	}

	key := udpKey{ob: ob.Tag(), target: target, source: source}
	s := e.getUDPSession(ctx, po, key)
	if s == nil {
		return nil, errors.New("cannot open udp association")
	}

	ap, err := e.udpAddr(target)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.last = time.Now()

	_ = s.pc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := s.pc.WriteTo(payload, ap); err != nil {
		e.dropUDPSession(key, s)
		return nil, err
	}
	e.stats.AddUp(int64(len(payload)))
	bp := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bp)
	buf := *bp
	n, _, err := s.pc.ReadFrom(buf)
	_ = s.pc.SetDeadline(time.Time{})
	if err != nil {
		// Drop timed-out / errored sessions so poisoned underlying streams are
		// never reused by subsequent packets.
		e.dropUDPSession(key, s)
		return nil, err
	}
	e.stats.AddDown(int64(n))
	out := make([]byte, n)
	copy(out, buf[:n])
	return out, nil
}

func (e *Engine) getUDPSession(ctx context.Context, po outbound.PacketOutbound, key udpKey) *udpSession {
	if v, ok := e.udpCache.Load(key); ok {
		return v.(*udpSession)
	}
	target := key.target
	if ap, aerr := e.udpAddr(target); aerr == nil {
		target = ap.String()
	}
	pc, err := po.DialPacket(ctx, target)
	if err != nil {
		e.log.Debugf("udp dial %s via %s: %v", target, key.ob, err)
		return nil
	}
	s := &udpSession{pc: pc, ob: key.ob, last: time.Now()}
	actual, loaded := e.udpCache.LoadOrStore(key, s)
	if loaded {
		_ = pc.Close()
		return actual.(*udpSession)
	}
	e.udpSessions.Add(1)
	e.sweepIdleUDP()
	return s
}

func (e *Engine) dropUDPSession(key udpKey, s *udpSession) {
	if e.udpCache.CompareAndDelete(key, s) {
		e.udpSessions.Add(-1)
		_ = s.pc.Close()
	}
}

func (e *Engine) closeAllUDPSessions() {
	e.udpCache.Range(func(k, v any) bool {
		if s, ok := v.(*udpSession); ok {
			e.dropUDPSession(k.(udpKey), s)
		}
		return true
	})
}

// sweepIdleUDP closes associations that have been idle for over a minute.
func (e *Engine) sweepIdleUDP() {
	now := time.Now()
	e.udpCache.Range(func(k, v any) bool {
		s, ok := v.(*udpSession)
		if !ok {
			return true
		}
		s.mu.Lock()
		idle := now.Sub(s.last) > 60*time.Second
		s.mu.Unlock()
		if idle {
			e.dropUDPSession(k.(udpKey), s)
		}
		return true
	})
}

// directUDP sends one datagram outside the tunnel.
func (e *Engine) directUDP(ctx context.Context, payload []byte, target string) ([]byte, error) {
	ap, err := e.udpAddr(target)
	if err != nil {
		return nil, err
	}
	conn, err := transport.NewDialer().DialContext(ctx, "udp", net.JoinHostPort(ap.Addr().String(), fmt.Sprint(ap.Port())))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	e.stats.AddUp(int64(len(payload)))
	bp := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bp)
	buf := *bp
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	e.stats.AddDown(int64(n))
	out := make([]byte, n)
	copy(out, buf[:n])
	return out, nil
}

// udpAddr converts a target to an address, resolving a domain if needed.
func (e *Engine) udpAddr(target string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(target); err == nil {
		return ap, nil
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return netip.AddrPort{}, err
	}
	ap, err := e.resolveTarget(context.Background(), host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	p, err := net.LookupPort("udp", port)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(ap.Addr(), uint16(p)), nil
}

// ActiveUDPSessions reports the number of cached UDP associations.
func (e *Engine) ActiveUDPSessions() int64 { return e.udpSessions.Load() }

// DialDefault dials address through the current default proxy outbound (used by
// subscription fetches when direct access is blocked).
func (e *Engine) DialDefault(ctx context.Context, network, address string) (net.Conn, error) {
	e.mu.RLock()
	ob := e.defaultOB
	e.mu.RUnlock()
	if ob == nil {
		return transport.NewDialer().DialContext(ctx, network, address)
	}
	return ob.DialContext(ctx, network, address)
}
