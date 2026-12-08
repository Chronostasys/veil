package dns

import (
	"container/list"
	"net/netip"
	"strings"
	"sync"
)

const maxFakeIPs = 65536

type fakeEntry struct {
	ip   netip.Addr
	host string
}

// fakeIPPool hands out synthetic addresses for domains and maps them back.
//
// Why: Foreign DNS must be answered at the *proxy* end. A client-side resolver
// either gets poisoned answers or leaks which sites you visit. With fake-IP
// the tunnel answers non-direct A queries with 198.18.x.x / 198.19.x.x, and
// the engine turns that address back into the domain so the proxy resolves it.
//
// Entries are LRU-evicted once the pool reaches maxFakeIPs so a long-running
// tunnel can never exhaust the pool or stall in allocation loops.
type fakeIPPool struct {
	mu     sync.Mutex
	order  *list.List                  // front = most recently used
	byIP   map[netip.Addr]*list.Element
	byHost map[string]*list.Element
	next   uint32
}

func newFakeIPPool() *fakeIPPool {
	return &fakeIPPool{
		order:  list.New(),
		byIP:   make(map[netip.Addr]*list.Element, 1024),
		byHost: make(map[string]*list.Element, 1024),
		next:   1,
	}
}

// nextAddr generates the next usable address in 198.18.0.0/15, skipping .0 and
// .255 host octets to avoid network/broadcast edge cases.
func (p *fakeIPPool) nextAddr() netip.Addr {
	for {
		n := p.next
		p.next = (p.next + 1) & 0x1ffff // 17 bits -> 198.18.0.0 .. 198.19.255.255
		last := byte(n)
		if last == 0 || last == 255 {
			continue
		}
		b1 := byte(18 + ((n >> 16) & 1))
		b2 := byte(n >> 8)
		return netip.AddrFrom4([4]byte{198, b1, b2, last})
	}
}

// ipFor returns the fake address for host, allocating or recycling one if needed.
func (p *fakeIPPool) ipFor(host string) netip.Addr {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return netip.Addr{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if el, ok := p.byHost[host]; ok {
		p.order.MoveToFront(el)
		return el.Value.(*fakeEntry).ip
	}

	var ip netip.Addr
	if p.order.Len() >= maxFakeIPs {
		// Recycle the least recently used slot in O(1).
		back := p.order.Back()
		old := back.Value.(*fakeEntry)
		delete(p.byHost, old.host)
		ip = old.ip
		old.host = host
		p.byHost[host] = back
		p.order.MoveToFront(back)
		return ip
	}

	for tries := 0; tries < 131072; tries++ {
		cand := p.nextAddr()
		if _, taken := p.byIP[cand]; !taken {
			ip = cand
			break
		}
	}
	if !ip.IsValid() {
		return netip.Addr{}
	}
	el := p.order.PushFront(&fakeEntry{ip: ip, host: host})
	p.byIP[ip] = el
	p.byHost[host] = el
	return ip
}

// hostFor resolves a fake address back to its domain and refreshes its LRU age.
func (p *fakeIPPool) hostFor(ip netip.Addr) (string, bool) {
	ip = ip.Unmap()
	p.mu.Lock()
	defer p.mu.Unlock()
	el, ok := p.byIP[ip]
	if !ok {
		return "", false
	}
	p.order.MoveToFront(el)
	return el.Value.(*fakeEntry).host, true
}

// isFakeAddr reports whether ip belongs to the pool range (198.18.0.0/15).
func isFakeAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	b := ip.As4()
	return b[0] == 198 && (b[1] == 18 || b[1] == 19)
}
