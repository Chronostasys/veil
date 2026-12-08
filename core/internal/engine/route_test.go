package engine

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"veil/internal/config"
	"veil/internal/logx"
	"veil/internal/outbound"
)

type stubOutbound struct {
	tag string
}

func (s *stubOutbound) Tag() string  { return s.tag }
func (s *stubOutbound) Type() string { return "stub" }
func (s *stubOutbound) Close() error { return nil }
func (s *stubOutbound) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return nil, nil
}

// startMockDNS starts a local UDP DNS server mapping host -> IPv4.
func startMockDNS(t *testing.T, records map[string]string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	srv := &mdns.Server{
		PacketConn: pc,
		Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, req *mdns.Msg) {
			resp := new(mdns.Msg)
			resp.SetReply(req)
			resp.RecursionAvailable = true
			q := req.Question[0]
			name := q.Name
			if len(name) > 0 && name[len(name)-1] == '.' {
				name = name[:len(name)-1]
			}
			if ipStr, ok := records[name]; ok && q.Qtype == mdns.TypeA {
				resp.Answer = append(resp.Answer, &mdns.A{
					Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
					A:   net.ParseIP(ipStr).To4(),
				})
			} else if _, ok := records[name]; !ok {
				resp.Rcode = mdns.RcodeNameError
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = pc.Close() })
	return pc.LocalAddr().String()
}

func queryDNSA(t *testing.T, r interface {
	Exchange(context.Context, []byte) ([]byte, error)
}, domain string) netip.Addr {
	t.Helper()
	q := new(mdns.Msg)
	q.SetQuestion(mdns.Fqdn(domain), mdns.TypeA)
	raw, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	out, err := r.Exchange(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	var resp mdns.Msg
	if err := resp.Unpack(out); err != nil {
		t.Fatal(err)
	}
	if len(resp.Answer) == 0 {
		t.Fatalf("no A answer for %s (rcode=%s)", domain, mdns.RcodeToString[resp.Rcode])
	}
	a, ok := resp.Answer[0].(*mdns.A)
	if !ok {
		t.Fatalf("unexpected rr type %T", resp.Answer[0])
	}
	ip, _ := netip.AddrFromSlice(a.A)
	return ip.Unmap()
}

func TestChinaSplitRoutingEndToEnd(t *testing.T) {
	dnsAddr := startMockDNS(t, map[string]string{
		"www.baidu.com":       "220.181.38.148",  // CN IP, in geosite:cn
		"niche-cn.example":    "223.5.5.5",       // CN IP, NOT in geosite:cn
		"niche-us.example":    "8.8.8.8",         // Foreign IP, NOT in geosite:cn
		"www.google.com":      "142.250.190.100", // Foreign IP, in geosite:geolocation-!cn
	})

	cfg := config.Default()
	cfg.Mixed = ""
	cfg.DNS.Servers = []config.DNSServer{
		{Tag: "direct", Addr: "udp://" + dnsAddr, Detour: "direct"},
	}
	cfg.DNS.Final = "direct"

	e, err := New(cfg, logx.New(logx.Error, 32))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := e.Start(context.Background(), -1); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = e.Stop(ctx)
	}()

	// Install a stub proxy outbound as default so we can tell proxy vs direct apart.
	proxyOB := &stubOutbound{tag: "hk-node"}
	e.mu.Lock()
	e.outbounds["hk-node"] = proxyOB
	e.mu.Unlock()
	if err := e.SetDefault("hk-node"); err != nil {
		t.Fatalf("SetDefault: %v", err)
	}

	// 1. Known CN domain (geosite:cn): DNS bypasses Fake-IP and returns real CN IP!
	baiduIP := queryDNSA(t, e.resolver, "www.baidu.com")
	if e.resolver.IsFake(baiduIP) || baiduIP.String() != "220.181.38.148" {
		t.Fatalf("baidu.com should get real CN IP, got %s", baiduIP)
	}
	ob, act, _, err := e.route(context.Background(), "tcp", baiduIP.String()+":443")
	if err != nil || ob.Tag() != "direct" {
		t.Fatalf("baidu route = %v (%s) err=%v, want direct", ob, act.Rule, err)
	}

	// 2. Niche CN domain NOT in geosite:cn: gets Fake-IP at DNS time, then
	//    route() resolves via direct DNS, matches geoip:cn -> direct with real IP!
	nicheCNFake := queryDNSA(t, e.resolver, "niche-cn.example")
	if !e.resolver.IsFake(nicheCNFake) {
		t.Fatalf("niche-cn.example should get fake-ip, got %s", nicheCNFake)
	}
	ob, act, target, err := e.route(context.Background(), "tcp", nicheCNFake.String()+":443")
	if err != nil || ob.Tag() != "direct" {
		t.Fatalf("niche-cn route = %v (%s) err=%v, want direct", ob, act.Rule, err)
	}
	if target != "223.5.5.5:443" {
		t.Fatalf("niche-cn direct target = %q, want resolved real IP 223.5.5.5:443", target)
	}

	// 3. Known foreign domain (geosite:geolocation-!cn): gets Fake-IP, routes
	//    to proxy with original hostname (0ms DNS, remote resolution).
	googleFake := queryDNSA(t, e.resolver, "www.google.com")
	if !e.resolver.IsFake(googleFake) {
		t.Fatalf("google.com must get fake-ip, got %s", googleFake)
	}
	ob, _, target, err = e.route(context.Background(), "tcp", googleFake.String()+":443")
	if err != nil || ob.Tag() != "hk-node" || target != "www.google.com:443" {
		t.Fatalf("google route = %v target=%q err=%v, want hk-node / www.google.com:443", ob, target, err)
	}

	// 4. Unknown foreign domain: gets Fake-IP, route() checks geoip:cn (false),
	//    routes to proxy keeping original hostname!
	nicheUSFake := queryDNSA(t, e.resolver, "niche-us.example")
	if !e.resolver.IsFake(nicheUSFake) {
		t.Fatalf("niche-us.example must get fake-ip, got %s", nicheUSFake)
	}
	ob, _, target, err = e.route(context.Background(), "tcp", nicheUSFake.String()+":443")
	if err != nil || ob.Tag() != "hk-node" || target != "niche-us.example:443" {
		t.Fatalf("niche-us route = %v target=%q err=%v, want hk-node / niche-us.example:443", ob, target, err)
	}

	// 5. Engine.Reload preserves Fake-IP pool so existing OS DNS cache survives!
	if err := e.Reload(cfg); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if host, ok := e.resolver.HostFor(googleFake); !ok || host != "www.google.com" {
		t.Fatalf("Reload lost Fake-IP mapping for %s: got %q, %v", googleFake, host, ok)
	}
	var _ outbound.Outbound = proxyOB
}
