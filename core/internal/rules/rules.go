// Package rules implements Veil's routing rule matcher.
package rules

import (
	"net/netip"
	"strings"

	"veil/internal/config"
)

// Meta is the per-connection information available to the matcher.
type Meta struct {
	Network string // tcp | udp
	Host    string // requested domain, empty when the client sent an IP
	Dst     netip.Addr
	Port    uint16
	Process string
}

// Action is the routing decision.
type Action struct {
	Outbound string // node or group tag; "direct" / "reject" are built-ins
	Reject   bool
	Rule     string // matched rule, for display; empty when the default applied
}

// Engine matches Meta values against an ordered rule list.
type Engine struct {
	rules   []compiled
	mode    string
	final   string
	hasIP   bool
}

// New compiles rs. mode is config.ModeRule/Global/Direct; final is the fallback
// outbound tag.
func New(rs []config.Rule, mode, final string) (*Engine, error) {
	e := &Engine{mode: mode, final: final}
	compiledRules, err := compile(rs)
	if err != nil {
		return nil, err
	}
	e.rules = compiledRules
	for _, c := range compiledRules {
		if c.isIPRule() {
			e.hasIP = true
			break
		}
	}
	return e, nil
}

// HasIPRules reports whether any compiled rule inspects Dst IP addresses.
func (e *Engine) HasIPRules() bool { return e != nil && e.hasIP }

// Mode returns the routing mode this engine was compiled with.
func (e *Engine) Mode() string { return e.mode }

// Match returns the first matching action. It never blocks and never performs
// DNS lookups.
func (e *Engine) Match(m Meta) Action {
	switch e.mode {
	case config.ModeGlobal:
		return Action{Outbound: e.final, Rule: "global"}
	case config.ModeDirect:
		return Action{Outbound: "direct", Rule: "direct"}
	}
	for i := range e.rules {
		if e.rules[i].match(m) {
			return e.rules[i].action
		}
	}
	return Action{Outbound: e.final}
}

// MatchBeforeIP evaluates rules in order up to (but not including) the first
// IP-based rule. If a non-IP rule (domain, geosite, port, network, process,
// final) matches before any IP rule is encountered, it returns (action, true),
// allowing callers to skip DNS resolution entirely.
func (e *Engine) MatchBeforeIP(m Meta) (Action, bool) {
	switch e.mode {
	case config.ModeGlobal:
		return Action{Outbound: e.final, Rule: "global"}, true
	case config.ModeDirect:
		return Action{Outbound: "direct", Rule: "direct"}, true
	}
	for i := range e.rules {
		if e.rules[i].isIPRule() {
			return Action{}, false
		}
		if e.rules[i].match(m) {
			return e.rules[i].action, true
		}
	}
	return Action{Outbound: e.final}, true
}

// ShouldBypassFakeIP reports whether a DNS query for host should bypass
// Fake-IP and return real addresses from direct domestic DNS instead.
//
// Returning real IPs for direct/domestic domains:
//   - lets domestic CDN GeoDNS pick the optimal local ISP node,
//   - avoids extra DNS lookup during connect, and
//   - prevents Fake-IP overhead on Chinese apps/QUIC/banking/local services.
func (e *Engine) ShouldBypassFakeIP(host string) bool {
	if e == nil {
		return false
	}
	if e.mode == config.ModeDirect {
		return true
	}
	if e.mode == config.ModeGlobal {
		// Still bypass Fake-IP for LAN / private domains so local devices work.
		return IsPrivateDomain(host)
	}
	h := normalizeDomain(host)
	if h == "" {
		return false
	}
	if IsPrivateDomain(h) {
		return true
	}
	m := Meta{Host: h}
	for i := range e.rules {
		c := e.rules[i]
		if c.kind == kindFinal {
			return false
		}
		if c.isIPRule() {
			// A direct geoip:private rule ahead of domain rules only matches
			// LAN IPs and cannot send a domain to proxy, so keep scanning for
			// domain rules; any other IP rule stops domain-only bypass.
			if c.kind == kindGeoIPPrivate && strings.EqualFold(c.action.Outbound, "direct") {
				continue
			}
			return false
		}
		if !c.isDomainRule() {
			continue
		}
		if c.match(m) {
			return strings.EqualFold(c.action.Outbound, "direct")
		}
	}
	return false
}
