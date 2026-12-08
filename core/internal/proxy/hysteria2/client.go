package hysteria2

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"veil/internal/config"
	"veil/internal/outbound"
	"veil/internal/transport"
)

const (
	// dialTimeout bounds a fresh QUIC handshake plus authentication.
	dialTimeout = 10 * time.Second

	defaultIdleTimeout = 30 * time.Second
	keepAlivePeriod    = 10 * time.Second
)

// errClosed is returned once Close has been called.
var errClosed = errors.New("hysteria2: client closed")

// dialRefusedError means the server answered but refused the target. It is a
// per-request failure, not a connection failure, so the QUIC connection is kept.
type dialRefusedError struct{ msg string }

func (e *dialRefusedError) Error() string {
	return "hysteria2: server refused connection: " + e.msg
}

// Client is one Hysteria2 server. It owns a single lazily established QUIC
// connection shared by all streams and datagram sessions.
type Client struct {
	tag        string
	serverAddr string
	password   string

	tlsConfig  *tls.Config
	quicConfig *quic.Config

	mu      sync.Mutex
	dialMu  sync.Mutex // serialises handshakes so only one runs at a time
	conn    *quic.Conn
	tr      *quic.Transport
	pktConn net.PacketConn
	h3      *h3State
	closed  bool

	// udpDisabled is set when the server's auth response says it does not
	// relay UDP.
	udpDisabled bool

	sessions map[uint32]*packetConn
}

var (
	_ outbound.Outbound       = (*Client)(nil)
	_ outbound.PacketOutbound = (*Client)(nil)
)

// New builds a Hysteria2 client for n.
func New(n config.Node) (*Client, error) {
	if n.Password == "" {
		return nil, fmt.Errorf("hysteria2 %s: missing password", n.Tag)
	}
	return &Client{
		tag:        n.Tag,
		serverAddr: n.Addr(),
		password:   n.Password,
		tlsConfig:  buildTLSConfig(n),
		quicConfig: buildQUICConfig(),
		sessions:   make(map[uint32]*packetConn),
	}, nil
}

func buildTLSConfig(n config.Node) *tls.Config {
	cfg := &tls.Config{
		ServerName: n.Server,
		NextProtos: []string{alpnH3},
		MinVersion: tls.VersionTLS13,
	}
	if n.TLS != nil {
		if n.TLS.ServerName != "" {
			cfg.ServerName = n.TLS.ServerName
		}
		cfg.InsecureSkipVerify = n.TLS.Insecure
		cfg.NextProtos = []string{alpnH3}
		for _, p := range n.TLS.ALPN {
			if p != "" && p != alpnH3 {
				cfg.NextProtos = append(cfg.NextProtos, p)
			}
		}
	}
	return cfg
}

func buildQUICConfig() *quic.Config {
	return &quic.Config{
		MaxIdleTimeout:                 defaultIdleTimeout,
		KeepAlivePeriod:                keepAlivePeriod,
		EnableDatagrams:                true,
		InitialStreamReceiveWindow:     4 << 20,
		MaxStreamReceiveWindow:         8 << 20,
		InitialConnectionReceiveWindow: 8 << 20,
		MaxConnectionReceiveWindow:     16 << 20,
	}
}

// Tag implements outbound.Outbound.
func (c *Client) Tag() string { return c.tag }

// Type implements outbound.Outbound.
func (c *Client) Type() string { return "hysteria2" }

// Close tears down the QUIC connection and every datagram session.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	sessions := make([]*packetConn, 0, len(c.sessions))
	for _, s := range c.sessions {
		sessions = append(sessions, s)
	}
	c.sessions = nil
	conn, tr, pkt := c.conn, c.tr, c.pktConn
	c.conn, c.tr, c.pktConn, c.h3 = nil, nil, nil, nil
	c.mu.Unlock()

	for _, s := range sessions {
		_ = s.Close()
	}
	if conn != nil {
		_ = conn.CloseWithError(0, "")
	}
	if tr != nil {
		_ = tr.Close()
	}
	if pkt != nil {
		_ = pkt.Close()
	}
	return nil
}

// invalidate drops conn if it is still the connection we are using, so the next
// call dials a fresh one.
func (c *Client) invalidate(conn *quic.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != conn {
		return
	}
	c.dropLocked()
}

func (c *Client) dropLocked() {
	conn, tr, pkt := c.conn, c.tr, c.pktConn
	c.conn, c.tr, c.pktConn, c.h3 = nil, nil, nil, nil
	if conn != nil {
		_ = conn.CloseWithError(0, "")
	}
	if tr != nil {
		_ = tr.Close()
	}
	if pkt != nil {
		_ = pkt.Close()
	}
}

// getConn returns the shared QUIC connection, dialing and authenticating it on
// first use or after a failure.
func (c *Client) getConn(ctx context.Context) (*quic.Conn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, errClosed
	}
	if c.conn != nil {
		select {
		case <-c.conn.Context().Done():
			c.dropLocked()
		default:
			conn := c.conn
			c.mu.Unlock()
			return conn, nil
		}
	}
	c.mu.Unlock()

	c.dialMu.Lock()
	defer c.dialMu.Unlock()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, errClosed
	}
	if c.conn != nil {
		select {
		case <-c.conn.Context().Done():
			c.dropLocked()
		default:
			conn := c.conn
			c.mu.Unlock()
			return conn, nil
		}
	}
	c.mu.Unlock()

	conn, tr, pkt, h3, udpDisabled, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = conn.CloseWithError(0, "")
		_ = tr.Close()
		_ = pkt.Close()
		return nil, errClosed
	}
	c.conn, c.tr, c.pktConn, c.h3 = conn, tr, pkt, h3
	c.udpDisabled = udpDisabled
	c.mu.Unlock()
	go c.demuxDatagrams(conn)
	return conn, nil
}

// demuxDatagrams is the single reader for QUIC datagrams on conn. It parses
// each datagram's sessionID and dispatches it to the matching packetConn's
// channel so multiple concurrent UDP sessions never steal or drop each other's
// packets.
func (c *Client) demuxDatagrams(conn *quic.Conn) {
	for {
		data, err := conn.ReceiveDatagram(conn.Context())
		if err != nil {
			// Wake all sessions bound to this dead connection.
			c.mu.Lock()
			var bound []*packetConn
			for _, s := range c.sessions {
				if s.conn == conn {
					bound = append(bound, s)
				}
			}
			c.mu.Unlock()
			for _, s := range bound {
				s.signalConnDead()
			}
			return
		}
		msg, err := parseUDPMessage(data)
		if err != nil {
			continue
		}
		c.mu.Lock()
		s := c.sessions[msg.sessionID]
		c.mu.Unlock()
		if s == nil {
			continue
		}
		s.deliver(msg)
	}
}

func (c *Client) dial(ctx context.Context) (*quic.Conn, *quic.Transport, net.PacketConn, *h3State, bool, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dialTimeout)
		defer cancel()
	}
	serverAddr, err := c.resolveServer(ctx)
	if err != nil {
		return nil, nil, nil, nil, false, err
	}
	// Match the server's address family and protect the UDP socket via
	// transport.ListenUDP so QUIC never loops back into the HarmonyOS VPN tun.
	udpNet := "udp4"
	if serverAddr.IP != nil && serverAddr.IP.To4() == nil {
		udpNet = "udp6"
	}
	pkt, err := transport.ListenUDP(udpNet, nil)
	if err != nil {
		return nil, nil, nil, nil, false, fmt.Errorf("hysteria2 %s: %w", c.tag, err)
	}
	tr := &quic.Transport{Conn: pkt}
	conn, err := tr.Dial(ctx, serverAddr, c.tlsConfig.Clone(), c.quicConfig)
	if err != nil {
		_ = tr.Close()
		_ = pkt.Close()
		return nil, nil, nil, nil, false, fmt.Errorf("hysteria2 %s: quic dial %s: %w", c.tag, serverAddr, err)
	}
	h3, udpDisabled, err := c.authenticate(ctx, conn)
	if err != nil {
		_ = conn.CloseWithError(0, "")
		_ = tr.Close()
		_ = pkt.Close()
		return nil, nil, nil, nil, false, err
	}
	return conn, tr, pkt, h3, udpDisabled, nil
}

func (c *Client) resolveServer(ctx context.Context) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(c.serverAddr)
	if err != nil {
		return nil, fmt.Errorf("hysteria2 %s: %w", c.tag, err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("hysteria2 %s: bad port %q", c.tag, portStr)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip.Unmap(), uint16(port))), nil
	}
	ips, err := transport.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("hysteria2 %s: resolve %s: %w", c.tag, host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("hysteria2 %s: no address for %s", c.tag, host)
	}
	// Prefer IPv4 when available for widest mobile network compatibility.
	chosen := ips[0].Unmap()
	for _, ip := range ips {
		if u := ip.Unmap(); u.Is4() {
			chosen = u
			break
		}
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(chosen, uint16(port))), nil
}

// authenticate performs the HTTP/3 auth exchange on the freshly dialed
// connection.
func (c *Client) authenticate(ctx context.Context, conn *quic.Conn) (*h3State, bool, error) {
	h3, err := openH3Streams(ctx, conn)
	if err != nil {
		return nil, false, fmt.Errorf("hysteria2 %s: open h3 streams: %w", c.tag, err)
	}
	fields, err := h3Request(ctx, conn, authHost, authPath, []headerField{
		{headerAuth, c.password},
		{headerCCRX, "0"},
		{headerPadding, randomPadding(authPaddingMin, authPaddingMax)},
	})
	if err != nil {
		return nil, false, fmt.Errorf("hysteria2 %s: auth request: %w", c.tag, err)
	}
	status, err := statusOf(fields)
	if err != nil {
		return nil, false, fmt.Errorf("hysteria2 %s: %w", c.tag, err)
	}
	if status != statusAuth {
		return nil, false, fmt.Errorf("hysteria2 %s: authentication failed (status %d)", c.tag, status)
	}
	udpDisabled := false
	if v := headerValue(fields, headerUDPEnabled); v != "" {
		if enabled, perr := strconv.ParseBool(v); perr == nil && !enabled {
			udpDisabled = true
		}
	}
	return h3, udpDisabled, nil
}

// DialContext opens a proxied TCP stream to address ("host:port").
func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "", "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("hysteria2 %s: unsupported network %q", c.tag, network)
	}
	addr, err := normalizeAddr(address)
	if err != nil {
		return nil, err
	}
	stream, conn, err := c.openStream(ctx, addr)
	if err != nil {
		return nil, err
	}
	tc := &tcpConn{stream: stream, conn: conn}
	if err := ctx.Err(); err != nil {
		_ = tc.Close()
		return nil, err
	}
	return tc, nil
}

func (c *Client) openStream(ctx context.Context, addr string) (*quic.Stream, *quic.Conn, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		conn, err := c.getConn(ctx)
		if err != nil {
			return nil, nil, err
		}
		stream, err := conn.OpenStreamSync(ctx)
		if err == nil {
			stop := context.AfterFunc(ctx, func() {
				stream.CancelRead(0)
				stream.CancelWrite(0)
			})
			if err = writeTCPRequest(stream, addr); err == nil {
				err = readTCPResponse(stream)
			}
			stop()
			if err == nil {
				return stream, conn, nil
			}
			stream.CancelRead(0)
			stream.CancelWrite(0)
		}
		// Never destroy the shared QUIC connection when the caller cancelled
		// this dial or when the server merely refused this single target.
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		var refused *dialRefusedError
		if errors.As(err, &refused) {
			return nil, conn, err
		}
		lastErr = err
		c.invalidate(conn)
	}
	return nil, nil, fmt.Errorf("hysteria2 %s: open stream: %w", c.tag, lastErr)
}

// tcpConn adapts a QUIC stream to net.Conn.
type tcpConn struct {
	stream *quic.Stream
	conn   *quic.Conn
}

func (t *tcpConn) Read(p []byte) (int, error)  { return t.stream.Read(p) }
func (t *tcpConn) Write(p []byte) (int, error) { return t.stream.Write(p) }
func (t *tcpConn) CloseWrite() error           { return t.stream.Close() }
func (t *tcpConn) Close() error {
	t.stream.CancelRead(0)
	return t.stream.Close()
}

func (t *tcpConn) LocalAddr() net.Addr  { return t.conn.LocalAddr() }
func (t *tcpConn) RemoteAddr() net.Addr { return t.conn.RemoteAddr() }

func (t *tcpConn) SetDeadline(deadline time.Time) error {
	return t.stream.SetDeadline(deadline)
}

func (t *tcpConn) SetReadDeadline(deadline time.Time) error {
	return t.stream.SetReadDeadline(deadline)
}

func (t *tcpConn) SetWriteDeadline(deadline time.Time) error {
	return t.stream.SetWriteDeadline(deadline)
}

// DialPacket opens a UDP session.
func (c *Client) DialPacket(ctx context.Context, address string) (outbound.PacketConn, error) {
	conn, err := c.getConn(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, errClosed
	}
	if c.udpDisabled {
		c.mu.Unlock()
		return nil, fmt.Errorf("hysteria2 %s: server disabled udp relay", c.tag)
	}
	var session uint32
	for {
		b := make([]byte, 4)
		if _, err := randRead(b); err != nil {
			c.mu.Unlock()
			return nil, err
		}
		session = uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		if session != 0 && c.sessions[session] == nil {
			break
		}
	}
	pc := &packetConn{
		c:         c,
		conn:      conn,
		sessionID: session,
		frags:     make(map[uint16]*fragState),
		inbox:     make(chan *udpMessage, 128),
		dlChanged: make(chan struct{}, 1),
		connDead:  make(chan struct{}),
		closed:    make(chan struct{}),
	}
	c.sessions[session] = pc
	c.mu.Unlock()
	return pc, nil
}
