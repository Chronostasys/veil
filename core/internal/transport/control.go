package transport

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	protectMu    sync.RWMutex
	protectFn    func(fd uintptr) error
	bootstrapDNS = []string{"223.5.5.5:53", "119.29.29.29:53"}
	bootstrapIdx atomic.Uint32
)

// SetProtector installs a hook called for every socket before connect.
//
// On HarmonyOS the VPN captures all traffic; sockets created by the core must
// call VpnConnection.protect(fd) first or they would loop back into the tun and
// take the whole tunnel down. On other platforms the hook stays nil and costs
// nothing.
func SetProtector(fn func(fd uintptr) error) {
	protectMu.Lock()
	protectFn = fn
	protectMu.Unlock()
}

// HasProtector reports whether a socket protection hook is currently installed.
func HasProtector() bool {
	protectMu.RLock()
	ok := protectFn != nil
	protectMu.RUnlock()
	return ok
}

// SetBootstrapDNS overrides the direct DNS servers used by protected dialers
// to resolve proxy server hostnames and direct connections without looping
// through the VPN tun / Fake-IP resolver.
func SetBootstrapDNS(addrs []string) {
	if len(addrs) == 0 {
		return
	}
	cp := append([]string(nil), addrs...)
	protectMu.Lock()
	bootstrapDNS = cp
	protectMu.Unlock()
}

func currentProtector() func(fd uintptr) error {
	protectMu.RLock()
	fn := protectFn
	protectMu.RUnlock()
	return fn
}

func controlHook(network, address string, c syscall.RawConn) error {
	fn := currentProtector()
	if fn == nil {
		return nil
	}
	var perr error
	if err := c.Control(func(fd uintptr) {
		perr = fn(fd)
	}); err != nil {
		return err
	}
	return perr
}

// directResolver is shared across protected dialers. When a VPN protector is
// installed, it bypasses the OS resolver (which points at the in-tunnel Fake-IP
// DNS server 172.19.0.2) and sends protected DNS queries directly to the
// bootstrap DNS servers over the physical interface.
var directResolver = &net.Resolver{
	PreferGo: true,
	Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		d := &net.Dialer{
			Timeout: 4 * time.Second,
			Control: controlHook,
		}
		target := address
		if currentProtector() != nil {
			protectMu.RLock()
			servers := bootstrapDNS
			protectMu.RUnlock()
			if len(servers) > 0 {
				idx := bootstrapIdx.Add(1) - 1
				target = servers[int(idx)%len(servers)]
			}
		}
		return d.DialContext(ctx, network, target)
	},
}

// NewDialer returns the net.Dialer every transport should use.
//
// The protect hook is read dynamically on each socket creation so dialers
// constructed before SetProtector (or across protector swaps) always protect
// their file descriptors. When a protector is active, DNS lookups also go
// through protected direct sockets instead of the in-tunnel Fake-IP server.
func NewDialer() *net.Dialer {
	d := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   controlHook,
	}
	if HasProtector() {
		d.Resolver = directResolver
	}
	return d
}

// DirectResolver returns a *net.Resolver that resolves hostnames via protected
// direct sockets when VPN protection is active (falling back to the default
// resolver on host/test builds).
func DirectResolver() *net.Resolver {
	if HasProtector() {
		return directResolver
	}
	return net.DefaultResolver
}

// LookupNetIP resolves host using DirectResolver with a bounded timeout.
func LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	return DirectResolver().LookupNetIP(ctx, network, host)
}

// ListenUDP opens a UDP socket and immediately protects its file descriptor so
// QUIC / UDP outbounds never loop back into the VPN tun.
func ListenUDP(network string, laddr *net.UDPAddr) (*net.UDPConn, error) {
	conn, err := net.ListenUDP(network, laddr)
	if err != nil {
		return nil, err
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	var perr error
	if cerr := raw.Control(func(fd uintptr) {
		perr = ProtectFD(fd)
	}); cerr != nil {
		_ = conn.Close()
		return nil, cerr
	}
	if perr != nil {
		_ = conn.Close()
		return nil, perr
	}
	return conn, nil
}

// ProtectFD protects an already-created descriptor (QUIC sockets, tun-side
// helpers). It is a no-op when no protector is installed.
func ProtectFD(fd uintptr) error {
	fn := currentProtector()
	if fn == nil {
		return nil
	}
	return fn(fd)
}
