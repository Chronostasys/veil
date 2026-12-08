package dns

import (
	"bytes"
	"container/list"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"veil/internal/transport"
)

const (
	// maxCacheEntries bounds the resolve cache; oldest entries are evicted.
	maxCacheEntries = 4096
	// negativeTTL is how long a failed lookup is remembered.
	negativeTTL = 5 * time.Second
	// queryTimeout bounds a single upstream attempt.
	queryTimeout = 5 * time.Second
	// defaultTTL is used when an upstream answer carries no usable TTL and is
	// also the TTL stamped on synthesized answers in Exchange.
	defaultTTL = 60
	// maxTTL caps how long we trust an upstream record.
	maxTTL = 3600
)

// state holds everything the resolver needs besides cfg/log/hooks.
type state struct {
	mu          sync.Mutex
	order       *list.List               // front = most recently used
	items       map[string]*list.Element // key -> element holding *cacheEntry
	flight      map[string]*flight
	httpClients map[string]*http.Client // detour key -> pooled DoH client

	udpWarn sync.Once
}

func newState() *state {
	return &state{
		order:       list.New(),
		items:       make(map[string]*list.Element),
		flight:      make(map[string]*flight),
		httpClients: make(map[string]*http.Client),
	}
}

func (st *state) close() {
	st.mu.Lock()
	clients := st.httpClients
	st.httpClients = nil
	st.mu.Unlock()
	for _, c := range clients {
		c.CloseIdleConnections()
	}
}

// cacheEntry is either a positive (addrs) or negative (err) result.
type cacheEntry struct {
	key     string
	addrs   []netip.Addr
	err     error
	expires time.Time
}

// flight is an in-progress lookup that concurrent callers wait on.
type flight struct {
	done  chan struct{}
	addrs []netip.Addr
	err   error
}

// states maps *Resolver to its mutable state. Cleaned up in Resolver.Close().
var states sync.Map // *Resolver -> *state

func (r *Resolver) state() *state {
	if v, ok := states.Load(r); ok {
		return v.(*state)
	}
	v, _ := states.LoadOrStore(r, newState())
	return v.(*state)
}

func (r *Resolver) warnf(format string, args ...any) {
	if r.log != nil {
		r.log.Warnf(format, args...)
	}
}

func (r *Resolver) debugf(format string, args ...any) {
	if r.log != nil {
		r.log.Debugf(format, args...)
	}
}

// cacheGet returns a cached result; ok reports whether the entry was fresh.
func (st *state) cacheGet(key string) (addrs []netip.Addr, err error, ok bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	el, found := st.items[key]
	if !found {
		return nil, nil, false
	}
	ent := el.Value.(*cacheEntry)
	if time.Now().After(ent.expires) {
		st.order.Remove(el)
		delete(st.items, key)
		return nil, nil, false
	}
	st.order.MoveToFront(el)
	return ent.addrs, ent.err, true
}

func (st *state) cachePut(ent *cacheEntry) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if el, ok := st.items[ent.key]; ok {
		el.Value = ent
		st.order.MoveToFront(el)
		return
	}
	st.items[ent.key] = st.order.PushFront(ent)
	for st.order.Len() > maxCacheEntries {
		back := st.order.Back()
		if back == nil {
			break
		}
		st.order.Remove(back)
		delete(st.items, back.Value.(*cacheEntry).key)
	}
}

func (st *state) cacheLen() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.order.Len()
}

// lookup resolves host, serving from cache and collapsing concurrent identical
// queries into one upstream round trip. When directOnly is true, only direct
// (non-proxy) upstreams are used, with fallback to protected domestic UDP DNS.
func (r *Resolver) lookup(ctx context.Context, host string, directOnly bool) ([]netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	name := normalizeHost(host)
	if name == "" {
		return nil, errors.New("dns: empty host name")
	}
	if ip, err := netip.ParseAddr(strings.Trim(name, "[]")); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	cacheKey := name
	if directOnly {
		cacheKey = "direct:" + name
	}
	st := r.state()
	useCache := r.cfg.Cache
	if useCache {
		if addrs, err, ok := st.cacheGet(cacheKey); ok {
			return addrs, err
		}
	}

	st.mu.Lock()
	if f, ok := st.flight[cacheKey]; ok {
		st.mu.Unlock()
		select {
		case <-f.done:
			return f.addrs, f.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f := &flight{done: make(chan struct{})}
	st.flight[cacheKey] = f
	st.mu.Unlock()

	// Detach the shared upstream flight from any single caller's cancellation
	// so one short-deadline caller cannot abort a lookup others are awaiting.
	go func() {
		fctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
		defer cancel()
		addrs, ttl, err := r.resolve(fctx, name, directOnly)
		if err == nil && len(addrs) == 0 {
			err = fmt.Errorf("dns: no addresses for %s", name)
		}
		if useCache && fctx.Err() == nil {
			ent := &cacheEntry{key: cacheKey, addrs: addrs, expires: time.Now().Add(ttl)}
			if err != nil {
				ent.addrs = nil
				ent.err = err
				ent.expires = time.Now().Add(negativeTTL)
			}
			st.cachePut(ent)
		}
		st.mu.Lock()
		delete(st.flight, cacheKey)
		st.mu.Unlock()
		f.addrs, f.err = addrs, err
		close(f.done)
		if r.log != nil {
			if err != nil {
				r.log.Debugf("dns %s -> error: %v", cacheKey, err)
			} else {
				r.log.Debugf("dns %s -> %v", cacheKey, addrs)
			}
		}
	}()

	select {
	case <-f.done:
		return f.addrs, f.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// resolve walks the configured upstreams in priority order.
func (r *Resolver) resolve(ctx context.Context, host string, directOnly bool) ([]netip.Addr, time.Duration, error) {
	ups := r.upstreamsFor(host)
	if directOnly {
		var direct []upstream
		for _, u := range ups {
			if isDirectDetour(u.detour) {
				direct = append(direct, u)
			}
		}
		if len(direct) == 0 {
			// Fallback to protected domestic public DNS so direct lookups work
			// even if the user only configured proxy-detour DNS servers.
			for _, addr := range []string{"https://doh.pub/dns-query", "udp://223.5.5.5:53", "udp://119.29.29.29:53"} {
				if u, err := parseUpstream(addr); err == nil {
					u.detour = "direct"
					direct = append(direct, u)
				}
			}
		}
		ups = direct
	}
	if len(ups) == 0 {
		return nil, 0, errors.New("dns: no upstream servers configured")
	}
	var lastErr error
	for _, u := range ups {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		addrs, ttl, err := r.queryServer(ctx, u, host)
		if err != nil {
			lastErr = err
			continue
		}
		return addrs, ttl, nil
	}
	return nil, 0, lastErr
}

// queryServer asks one upstream for A and AAAA records concurrently.
func (r *Resolver) queryServer(ctx context.Context, u upstream, host string) ([]netip.Addr, time.Duration, error) {
	type qres struct {
		qt  uint16
		msg *mdns.Msg
		err error
	}
	qtypes := []uint16{mdns.TypeA, mdns.TypeAAAA}
	results := make([]qres, len(qtypes))
	var wg sync.WaitGroup
	for i, qt := range qtypes {
		wg.Add(1)
		go func(idx int, qtype uint16) {
			defer wg.Done()
			msg, err := r.queryType(ctx, u, host, qtype)
			results[idx] = qres{qt: qtype, msg: msg, err: err}
		}(i, qt)
	}
	wg.Wait()

	var (
		addrs    []netip.Addr
		ttl      = time.Duration(defaultTTL) * time.Second
		firstErr error
	)
	for _, res := range results {
		if res.err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("dns: %s: query %s: %w", u.display, mdns.TypeToString[res.qt], res.err)
			}
			continue
		}
		switch res.msg.Rcode {
		case mdns.RcodeSuccess:
			got := collectAddrs(res.msg, res.qt)
			if len(got) == 0 {
				continue
			}
			addrs = appendUnique(addrs, got...)
			if t := minTTL(res.msg); t > 0 && t < ttl {
				ttl = t
			}
		case mdns.RcodeNameError:
			if firstErr == nil {
				firstErr = fmt.Errorf("dns: %s: NXDOMAIN for %s", u.display, host)
			}
		default:
			if firstErr == nil {
				firstErr = fmt.Errorf("dns: %s: rcode %s for %s", u.display, mdns.RcodeToString[res.msg.Rcode], host)
			}
		}
	}
	if len(addrs) == 0 {
		if firstErr == nil {
			firstErr = fmt.Errorf("dns: %s: no address records for %s", u.display, host)
		}
		return nil, 0, firstErr
	}
	return addrs, ttl, nil
}

func (r *Resolver) queryType(ctx context.Context, u upstream, host string, qtype uint16) (*mdns.Msg, error) {
	m := new(mdns.Msg)
	m.SetQuestion(mdns.Fqdn(host), qtype)
	m.RecursionDesired = true
	m.SetEdns0(1232, false)

	switch u.scheme {
	case "udp":
		return r.queryUDP(ctx, u, m)
	case "tcp":
		return r.queryTCP(ctx, u, m)
	case "tls":
		return r.queryTLS(ctx, u, m)
	case "https":
		return r.queryDOH(ctx, u, m)
	default:
		return nil, fmt.Errorf("dns: unsupported scheme %q", u.scheme)
	}
}

func isDirectDetour(detour string) bool {
	return detour == "" || strings.EqualFold(detour, "direct")
}

// useProxyDetour reports whether upstream u should dial through a proxy detour.
func (r *Resolver) useProxyDetour(u upstream) bool {
	r.hookMu.RLock()
	dd := r.detourDial
	legacy := r.dial
	r.hookMu.RUnlock()
	if dd != nil {
		return !isDirectDetour(u.detour)
	}
	if !isDirectDetour(u.detour) {
		return legacy != nil
	}
	return legacy != nil && u.detour == ""
}

// queryUDP sends a plain UDP query. When u specifies a proxy detour, try
// DNS-over-TCP through that detour first and fall back to protected direct UDP.
func (r *Resolver) queryUDP(ctx context.Context, u upstream, m *mdns.Msg) (*mdns.Msg, error) {
	if r.useProxyDetour(u) {
		if msg, err := r.queryTCP(ctx, u, m); err == nil {
			return msg, nil
		} else {
			r.state().udpWarn.Do(func() {
				r.warnf("dns: udp upstream %s unavailable via detour (%v); using direct UDP", u.display, err)
			})
		}
	}
	deadline := attemptDeadline(ctx)
	d := transport.NewDialer()
	conn, err := d.DialContext(ctx, "udp", u.addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	out, err := m.Pack()
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(out); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	resp := new(mdns.Msg)
	if err := resp.Unpack(buf[:n]); err != nil {
		return nil, fmt.Errorf("dns: malformed UDP response: %w", err)
	}
	if resp.Truncated {
		// Retry over TCP to get the full answer.
		return r.queryTCP(ctx, u, m)
	}
	return resp, nil
}

func (r *Resolver) queryTCP(ctx context.Context, u upstream, m *mdns.Msg) (*mdns.Msg, error) {
	conn, err := r.streamConn(ctx, u, "tcp", u.addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return exchangeStream(conn, m, attemptDeadline(ctx))
}

func (r *Resolver) queryTLS(ctx context.Context, u upstream, m *mdns.Msg) (*mdns.Msg, error) {
	tlsCfg := &tls.Config{ServerName: u.serverName(), MinVersion: tls.VersionTLS12}
	raw, err := r.streamConn(ctx, u, "tcp", u.addr)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(raw, tlsCfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	defer tc.Close()
	return exchangeStream(tc, m, attemptDeadline(ctx))
}

func (r *Resolver) queryDOH(ctx context.Context, u upstream, m *mdns.Msg) (*mdns.Msg, error) {
	out, err := m.Pack()
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, u.url, bytes.NewReader(out))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	client := r.httpClient(u)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("dns: %s: http status %d", u.display, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, err
	}
	msg := new(mdns.Msg)
	if err := msg.Unpack(body); err != nil {
		return nil, fmt.Errorf("dns: malformed DoH response: %w", err)
	}
	return msg, nil
}

// httpClient returns a pooled DoH client scoped to u's detour so HTTP/2
// connections are reused across queries instead of re-handshaking every lookup.
func (r *Resolver) httpClient(u upstream) *http.Client {
	key := "direct"
	if r.useProxyDetour(u) {
		key = "detour:" + u.detour
	}
	st := r.state()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.httpClients == nil {
		st.httpClients = make(map[string]*http.Client)
	}
	if c, ok := st.httpClients[key]; ok {
		return c
	}
	detourCopy := u
	tr := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   4 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return r.streamConn(ctx, detourCopy, network, addr)
		},
	}
	c := &http.Client{Transport: tr}
	st.httpClients[key] = c
	return c
}

func (r *Resolver) streamConn(ctx context.Context, u upstream, network, addr string) (net.Conn, error) {
	r.hookMu.RLock()
	dd := r.detourDial
	legacy := r.dial
	r.hookMu.RUnlock()

	if dd != nil {
		if isDirectDetour(u.detour) {
			return transport.NewDialer().DialContext(ctx, network, addr)
		}
		return dd(ctx, u.detour, network, addr)
	}
	if legacy != nil && !strings.EqualFold(u.detour, "direct") {
		return legacy(ctx, network, addr)
	}
	return transport.NewDialer().DialContext(ctx, network, addr)
}

// exchangeStream writes a length-prefixed query and reads the reply.
func exchangeStream(conn net.Conn, m *mdns.Msg, deadline time.Time) (*mdns.Msg, error) {
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	out, err := m.Pack()
	if err != nil {
		return nil, err
	}
	frame := make([]byte, 2+len(out))
	binary.BigEndian.PutUint16(frame, uint16(len(out)))
	copy(frame[2:], out)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	body := make([]byte, binary.BigEndian.Uint16(hdr[:]))
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	resp := new(mdns.Msg)
	if err := resp.Unpack(body); err != nil {
		return nil, fmt.Errorf("dns: malformed response: %w", err)
	}
	return resp, nil
}

func attemptDeadline(ctx context.Context) time.Time {
	d := time.Now().Add(queryTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(d) {
		return dl
	}
	return d
}

// upstream is a parsed config.DNSServer.
type upstream struct {
	scheme  string // udp | tcp | tls | https
	addr    string // host:port for udp/tcp/tls
	url     string // full URL for https
	host    string // host part (used for SNI)
	server  string // TLS server name override, if any
	detour  string // outbound tag; "" or "direct" = direct protected socket
	display string
	tag     string
}

func (u upstream) serverName() string {
	if u.server != "" {
		return u.server
	}
	return u.host
}

// parseUpstream understands "1.1.1.1:53", "udp://", "tcp://", "tls://" and
// "https://" forms.
func parseUpstream(addr string) (upstream, error) {
	raw := strings.TrimSpace(addr)
	if raw == "" {
		return upstream{}, errors.New("dns: empty server address")
	}
	u := upstream{display: raw}
	scheme := "udp"
	rest := raw
	if i := strings.Index(raw, "://"); i >= 0 {
		scheme = strings.ToLower(raw[:i])
		rest = raw[i+3:]
	}
	switch scheme {
	case "udp", "tcp":
		u.scheme = scheme
		host, port, err := splitHostPort(rest, "53")
		if err != nil {
			return upstream{}, err
		}
		u.host, u.addr = host, net.JoinHostPort(host, port)
	case "tls", "dot":
		u.scheme = "tls"
		host, port, err := splitHostPort(rest, "853")
		if err != nil {
			return upstream{}, err
		}
		u.host, u.addr = host, net.JoinHostPort(host, port)
	case "https", "doh", "http":
		// DoH uses wire-format POST. Plain "http://" is tolerated so local and
		// test resolvers work; production configs should use https://.
		u.scheme = "https"
		full := raw
		if !strings.HasPrefix(full, "http://") && !strings.HasPrefix(full, "https://") {
			full = "https://" + rest
		}
		pu, err := url.Parse(full)
		if err != nil {
			return upstream{}, fmt.Errorf("dns: bad DoH url %q: %w", addr, err)
		}
		if pu.Path == "" || pu.Path == "/" {
			pu.Path = "/dns-query"
		}
		u.url = pu.String()
		u.host = pu.Hostname()
	default:
		return upstream{}, fmt.Errorf("dns: unsupported scheme %q", scheme)
	}
	return u, nil
}

func splitHostPort(hostport, defPort string) (string, string, error) {
	hostport = strings.TrimSuffix(hostport, "/")
	if hostport == "" {
		return "", "", errors.New("dns: empty server host")
	}
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		if h == "" || p == "" {
			return "", "", fmt.Errorf("dns: bad server address %q", hostport)
		}
		return h, p, nil
	}
	// No port: add the protocol default.
	h := strings.Trim(hostport, "[]")
	return h, defPort, nil
}

// upstreamsFor orders servers: best domain suffix match first, then cfg.Final,
// then the rest.
func (r *Resolver) upstreamsFor(host string) []upstream {
	var (
		matched []upstream
		rest    []upstream
		final   *upstream
	)
	for _, s := range r.cfg.Servers {
		u, err := parseUpstream(s.Addr)
		if err != nil {
			r.warnf("dns: skipping server %q: %v", s.Addr, err)
			continue
		}
		u.tag = s.Tag
		u.detour = s.Detour
		if r.cfg.Final != "" && (strings.EqualFold(s.Tag, r.cfg.Final) || s.Addr == r.cfg.Final) {
			c := u
			final = &c
		}
		if domainMatch(host, s.Domains) {
			matched = append(matched, u)
		} else {
			rest = append(rest, u)
		}
	}

	out := make([]upstream, 0, len(r.cfg.Servers)+1)
	seen := make(map[string]bool)
	push := func(u upstream) {
		key := u.scheme + "|" + u.addr + u.url + "|" + u.detour
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, u)
	}
	for _, u := range matched {
		push(u)
	}
	if final != nil {
		push(*final)
	}
	for _, u := range rest {
		push(u)
	}
	return out
}

// domainMatch reports whether host falls under any of the suffix patterns.
func domainMatch(host string, patterns []string) bool {
	host = normalizeHost(host)
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		p = strings.TrimPrefix(p, "*")
		p = strings.TrimPrefix(p, ".")
		p = strings.TrimSuffix(p, ".")
		if p == "" {
			continue
		}
		if host == p || strings.HasSuffix(host, "."+p) {
			return true
		}
	}
	return false
}

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	return h
}

func collectAddrs(msg *mdns.Msg, qtype uint16) []netip.Addr {
	var out []netip.Addr
	for _, rr := range msg.Answer {
		switch v := rr.(type) {
		case *mdns.A:
			if qtype != mdns.TypeA {
				continue
			}
			if addr, ok := netip.AddrFromSlice(v.A); ok {
				out = append(out, addr.Unmap())
			}
		case *mdns.AAAA:
			if qtype != mdns.TypeAAAA {
				continue
			}
			if addr, ok := netip.AddrFromSlice(v.AAAA); ok {
				out = append(out, addr)
			}
		}
	}
	return out
}

// minTTL returns the smallest answer TTL as a duration, clamped to [1s, maxTTL].
func minTTL(msg *mdns.Msg) time.Duration {
	best := uint32(0)
	for _, rr := range msg.Answer {
		t := rr.Header().Ttl
		if best == 0 || t < best {
			best = t
		}
	}
	if best == 0 {
		return time.Duration(defaultTTL) * time.Second
	}
	if best < 1 {
		best = 1
	}
	if best > maxTTL {
		best = maxTTL
	}
	return time.Duration(best) * time.Second
}

func appendUnique(dst []netip.Addr, addrs ...netip.Addr) []netip.Addr {
	for _, a := range addrs {
		dup := false
		for _, e := range dst {
			if e == a {
				dup = true
				break
			}
		}
		if !dup {
			dst = append(dst, a)
		}
	}
	return dst
}

// Exchange answers a raw DNS query. It never panics: malformed input yields a
// FORMERR reply.
const fakeIPTTL = 60

func (r *Resolver) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	var req mdns.Msg
	if err := req.Unpack(query); err != nil || len(req.Question) != 1 {
		return errorReply(query, mdns.RcodeFormatError), nil
	}
	q := req.Question[0]

	switch q.Qtype {
	case mdns.TypeA, mdns.TypeAAAA:
	case mdns.TypeHTTPS, mdns.TypeSVCB:
		// Modern browsers and mobile OSes issue HTTPS/SVCB queries alongside
		// A/AAAA. Return empty NOERROR (not NXDOMAIN) so resolvers do not
		// negatively cache the entire domain.
		return replyFor(&req, mdns.RcodeSuccess, nil), nil
	default:
		return replyFor(&req, mdns.RcodeNameError, nil), nil
	}

	host := normalizeHost(q.Name)

	// Fake-IP: answer foreign / unknown domains locally with a synthetic
	// address so the proxy resolves them abroad without leaking or poisoning.
	// Direct / domestic domains bypass Fake-IP and receive real domestic CDN
	// addresses from direct DNS.
	if r.fakeOn && !r.shouldBypassFakeIP(host) {
		if q.Qtype == mdns.TypeAAAA {
			// No AAAA: force fake-IP flows onto IPv4 so every flow carries the
			// domain back to us.
			return replyFor(&req, mdns.RcodeSuccess, nil), nil
		}
		if ip := r.fake.ipFor(host); ip.IsValid() {
			return replyFor(&req, mdns.RcodeSuccess, []mdns.RR{&mdns.A{
				Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: fakeIPTTL},
				A:   net.IP(ip.AsSlice()),
			}}), nil
		}
		return replyFor(&req, mdns.RcodeNameError, nil), nil
	}

	var (
		addrs []netip.Addr
		err   error
	)
	if r.fakeOn {
		// Bypassed Fake-IP (domestic/direct domain or direct mode): resolve via
		// direct domestic DNS, never through the overseas proxy.
		addrs, err = r.lookup(ctx, q.Name, true)
	} else {
		addrs, err = r.lookup(ctx, q.Name, false)
	}
	if err != nil {
		if ctx.Err() != nil {
			return replyFor(&req, mdns.RcodeServerFailure, nil), nil
		}
		return replyFor(&req, mdns.RcodeNameError, nil), nil
	}

	var rrs []mdns.RR
	for _, a := range addrs {
		switch {
		case q.Qtype == mdns.TypeA && a.Is4():
			rrs = append(rrs, &mdns.A{
				Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: defaultTTL},
				A:   net.IP(a.AsSlice()),
			})
		case q.Qtype == mdns.TypeAAAA && a.Is6():
			rrs = append(rrs, &mdns.AAAA{
				Hdr:  mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: defaultTTL},
				AAAA: net.IP(a.AsSlice()),
			})
		}
	}
	// The domain resolved (len(addrs) > 0), so even if no records of the
	// requested family exist (e.g. AAAA on an IPv4-only host), RFC 4074
	// requires NOERROR with an empty answer section — NOT NXDOMAIN.
	return replyFor(&req, mdns.RcodeSuccess, rrs), nil
}

// replyFor builds a response preserving the query's ID, question and flags.
func replyFor(req *mdns.Msg, rcode int, answers []mdns.RR) []byte {
	resp := new(mdns.Msg)
	resp.MsgHdr = mdns.MsgHdr{
		Id:                 req.Id,
		Response:           true,
		Opcode:             req.Opcode,
		RecursionDesired:   req.RecursionDesired,
		RecursionAvailable: true,
		AuthenticatedData:  req.AuthenticatedData,
		CheckingDisabled:   req.CheckingDisabled,
		Rcode:              rcode,
	}
	if len(req.Question) > 0 {
		resp.Question = append(resp.Question, req.Question...)
	}
	resp.Answer = answers
	if len(answers) > 0 && req.IsEdns0() != nil {
		resp.SetEdns0(1232, false)
	}
	out, err := resp.Pack()
	if err != nil {
		// Last resort: a bare header-only SERVFAIL with the original ID.
		fallback := new(mdns.Msg)
		fallback.Id = req.Id
		fallback.Response = true
		fallback.Rcode = mdns.RcodeServerFailure
		if b, e := fallback.Pack(); e == nil {
			return b
		}
		return nil
	}
	return out
}

// errorReply synthesizes a header-only error response for unparsable input.
func errorReply(query []byte, rcode int) []byte {
	m := new(mdns.Msg)
	if len(query) >= 2 {
		m.Id = binary.BigEndian.Uint16(query[:2])
	}
	m.Response = true
	m.Rcode = rcode
	out, _ := m.Pack()
	return out
}
