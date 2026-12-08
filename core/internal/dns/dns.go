// Package dns provides resolve-cache, UDP/TCP/DoT/DoH upstreams and an
// in-tunnel DNS server for the tun device.
package dns

import (
	"context"
	"net"
	"net/netip"
	"sync"

	"veil/internal/config"
	"veil/internal/logx"
)

// DialFunc opens a stream. The engine supplies one that honours routing so DNS
// can be sent through a proxy.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// DetourDialFunc opens a stream through the named outbound/detour tag.
type DetourDialFunc func(ctx context.Context, detour, network, address string) (net.Conn, error)

// Resolver resolves names with a TTL cache.
type Resolver struct {
	cfg    config.DNSConfig
	log    *logx.Logger
	fake   *fakeIPPool
	fakeOn bool

	hookMu      sync.RWMutex
	dial        DialFunc
	detourDial  DetourDialFunc
	directMatch func(host string) bool
}

// New builds a resolver. dial is used for DoH/DoT and for UDP detours; it may
// be nil until SetDial or SetDetourDial is called.
func New(cfg config.DNSConfig, log *logx.Logger) (*Resolver, error) {
	return &Resolver{cfg: cfg, log: log, fake: newFakeIPPool(), fakeOn: true}, nil
}

// ReuseFakeIP adopts prev's Fake-IP pool so live OS/app DNS caches keep
// resolving cleanly across engine config reloads without a 60s blackout.
func (r *Resolver) ReuseFakeIP(prev *Resolver) {
	if r == nil || prev == nil || prev.fake == nil {
		return
	}
	r.fake = prev.fake
}

// HostFor maps a fake address back to the domain it stands for.
func (r *Resolver) HostFor(ip netip.Addr) (string, bool) {
	if r == nil || r.fake == nil {
		return "", false
	}
	return r.fake.hostFor(ip)
}

// DisableFakeIP turns off synthetic answers (used by tests that exercise the
// upstream path directly).
func (r *Resolver) DisableFakeIP() { r.fakeOn = false }

// IsFake reports whether ip is a synthetic address handed out by this resolver.
func (r *Resolver) IsFake(ip netip.Addr) bool {
	return r != nil && r.fakeOn && isFakeAddr(ip)
}

// SetDial injects a single routing-aware dialer (legacy hook).
func (r *Resolver) SetDial(d DialFunc) {
	r.hookMu.Lock()
	r.dial = d
	r.hookMu.Unlock()
}

// SetDetourDial injects a detour-aware dialer so DNSServer.Detour is honoured
// per upstream ("direct"/"" goes directly over protected physical NIC; named
// detours such as "proxy" dial through that outbound).
func (r *Resolver) SetDetourDial(d DetourDialFunc) {
	r.hookMu.Lock()
	r.detourDial = d
	r.hookMu.Unlock()
}

// SetDirectMatcher installs a predicate that decides whether a domain should
// bypass Fake-IP and return real addresses from direct domestic DNS.
func (r *Resolver) SetDirectMatcher(fn func(host string) bool) {
	r.hookMu.Lock()
	r.directMatch = fn
	r.hookMu.Unlock()
}

func (r *Resolver) shouldBypassFakeIP(host string) bool {
	r.hookMu.RLock()
	fn := r.directMatch
	r.hookMu.RUnlock()
	if fn == nil {
		return false
	}
	return fn(host)
}

// Lookup resolves host to addresses (A and AAAA), using the cache.
func (r *Resolver) Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return r.lookup(ctx, host, false)
}

// LookupDirect resolves host strictly through direct (domestic) upstreams
// without touching proxy outbounds. Used for CN/direct domains and route-time
// geoip:cn checks.
func (r *Resolver) LookupDirect(ctx context.Context, host string) ([]netip.Addr, error) {
	return r.lookup(ctx, host, true)
}

// Close releases idle connections and cleans up resolver state from the global
// state table.
func (r *Resolver) Close() error {
	if r == nil {
		return nil
	}
	if v, ok := states.LoadAndDelete(r); ok {
		v.(*state).close()
	}
	return nil
}
