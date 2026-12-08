package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"veil/internal/outbound"
	"veil/internal/rules"
)

// route decides which outbound carries a connection and records why.
func (e *Engine) route(ctx context.Context, network, target string) (outbound.Outbound, rules.Action, string, error) {
	host, port, ip, err := parseTarget(target)
	if err != nil {
		return nil, rules.Action{}, target, err
	}

	// Take a consistent snapshot under RLock so Reload / SetMode / SetDefault
	// never race with the hot path.
	e.mu.RLock()
	router := e.router
	resolver := e.resolver
	needsIP := e.needsIP
	outbounds := e.outbounds
	defaultOB := e.defaultOB
	e.mu.RUnlock()

	// A fake address stands for a domain: recover the hostname so routing rules
	// can inspect it and proxy outbounds receive the real domain name.
	fromFake := false
	if host == "" && ip.IsValid() && resolver != nil && resolver.IsFake(ip) {
		if name, ok := resolver.HostFor(ip); ok {
			host = name
			ip = netip.Addr{}
			target = net.JoinHostPort(name, fmt.Sprint(port))
			fromFake = true
		} else {
			// Stale fake-IP from a previous process/cache: dialing 198.18.x.x
			// directly would blackhole for 15s, so fail fast instead.
			return nil, rules.Action{}, target, fmt.Errorf("stale fake-ip %s (dns cache expired)", ip)
		}
	}

	meta := rules.Meta{Network: network, Host: host, Dst: ip, Port: port}

	// Fast path: evaluate all rules ahead of the first IP rule (domain,
	// geosite, port, network, process, or global/direct mode) with zero DNS
	// lookup latency.
	action, decided := router.MatchBeforeIP(meta)

	// Slow path: no non-IP rule matched before an IP rule (e.g. geoip:cn or
	// ip-cidr). Resolve via direct domestic DNS (even for Fake-IP domains that
	// weren't in geosite:cn) so domestic domains outside the suffix list still
	// accurately match geoip:cn / geoip:private!
	//
	// Crucially, if the connection still routes to a proxy outbound, we keep
	// `target` as the original hostname so the exit node resolves it abroad
	// with zero DNS poisoning.
	var resolvedIP netip.Addr
	if !decided {
		if needsIP && host != "" && !meta.Dst.IsValid() && resolver != nil {
			rctx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
			addrs, lerr := resolver.LookupDirect(rctx, host)
			cancel()
			if lerr != nil {
				e.log.Debugf("resolve %s for routing failed: %v", host, lerr)
			} else if len(addrs) > 0 {
				// Prefer a CN/private address if present among dual-stack results
				// so domestic hosts with mixed records still match geoip:cn.
				chosen := addrs[0]
				for _, a := range addrs {
					if rules.IsPrivateIP(a) || rules.IsCNIP(a) {
						chosen = a
						break
					}
				}
				meta.Dst = chosen
				resolvedIP = chosen
			}
		}
		action = router.Match(meta)
	}

	if action.Reject {
		return nil, action, target, outbound.ErrRejected
	}

	ob := resolveTagMap(outbounds, action.Outbound)
	if ob == nil {
		if action.Outbound != "" {
			e.log.Warnf("rule %q wants unknown outbound %q, using default", action.Rule, action.Outbound)
		}
		ob = defaultOB
	}
	if ob == nil {
		ob = outbounds["direct"]
	}
	if ob == nil {
		return nil, action, target, fmt.Errorf("no outbound available")
	}

	// When routing directly and we already resolved a real IP for a Fake-IP
	// domain, hand the resolved IP to direct dial to avoid a duplicate lookup.
	if strings.EqualFold(ob.Tag(), "direct") && fromFake && resolvedIP.IsValid() {
		target = net.JoinHostPort(resolvedIP.String(), fmt.Sprint(port))
	}

	return ob, action, target, nil
}

func resolveTagMap(m map[string]outbound.Outbound, tag string) outbound.Outbound {
	if tag == "" || m == nil {
		return nil
	}
	return m[tag]
}

// resolveTarget resolves a domain to a single address for protocols that need
// an IP (UDP association), using direct domestic DNS to avoid proxy loops.
func (e *Engine) resolveTarget(ctx context.Context, host string) (netip.AddrPort, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(ip.Unmap(), 0), nil
	}
	e.mu.RLock()
	resolver := e.resolver
	e.mu.RUnlock()
	if resolver == nil {
		return netip.AddrPort{}, fmt.Errorf("no resolver for %q", host)
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := resolver.LookupDirect(ctx, host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if len(addrs) == 0 {
		return netip.AddrPort{}, fmt.Errorf("no address for %q", host)
	}
	// Prefer IPv4 when available for widest UDP/QUIC compatibility.
	for _, a := range addrs {
		if a.Is4() {
			return netip.AddrPortFrom(a, 0), nil
		}
	}
	return netip.AddrPortFrom(addrs[0], 0), nil
}

// dialOutbound opens the stream, honouring both the caller's context and a
// hard connect budget.
func dialOutbound(ctx context.Context, ob outbound.Outbound, network, target string) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := ob.DialContext(dctx, network, target)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", ob.Tag(), target, err)
	}
	return conn, nil
}
