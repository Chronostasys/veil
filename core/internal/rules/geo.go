package rules

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/binary"
	"io"
	"net/netip"
	"sort"
	"strings"
	"sync"
)

//go:embed data/cn_ipv4.bin.gz
var cnIPv4GZ []byte

//go:embed data/cn_ipv6.bin.gz
var cnIPv6GZ []byte

//go:embed data/cn_domains.txt.gz
var cnDomainsGZ []byte

type ipv4Range struct {
	start uint32
	end   uint32
}

type ipv6Range struct {
	startHi uint64
	startLo uint64
	endHi   uint64
	endLo   uint64
}

// domainTable stores sorted, newline-delimited domain suffixes in a single
// flat byte slice plus uint32 offsets (zero GC pointers, ~1.8 MB RAM for
// >108k suffixes, O(log N) binary search with zero allocations).
type domainTable struct {
	data    []byte
	offsets []uint32 // len = count+1; entry i is data[offsets[i] : offsets[i+1]-1]
}

func (t *domainTable) containsExact(s string) bool {
	n := len(t.offsets) - 1
	if n <= 0 {
		return false
	}
	lo, hi := 0, n
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		start := t.offsets[mid]
		end := t.offsets[mid+1] - 1 // strip trailing '\n'
		entry := t.data[start:end]
		cmp := compareStringBytes(s, entry)
		if cmp == 0 {
			return true
		}
		if cmp < 0 {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return false
}

// compareStringBytes compares s against b without allocating a string copy.
func compareStringBytes(s string, b []byte) int {
	n := len(s)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if s[i] != b[i] {
			if s[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	if len(s) < len(b) {
		return -1
	}
	if len(s) > len(b) {
		return 1
	}
	return 0
}

// containsSuffix reports whether host (already normalized lowercase, no trailing
// dot) matches any suffix in t.
func (t *domainTable) containsSuffix(host string) bool {
	if host == "" {
		return false
	}
	s := host
	for {
		if t.containsExact(s) {
			return true
		}
		i := strings.IndexByte(s, '.')
		if i < 0 {
			return false
		}
		s = s[i+1:]
	}
}

var (
	geoIPOnce sync.Once
	cnV4      []ipv4Range
	cnV6      []ipv6Range

	geoSiteCNOnce sync.Once
	cnDomainTable domainTable
)

func loadGeoIP() {
	geoIPOnce.Do(func() {
		if raw, err := gunzip(cnIPv4GZ); err == nil && len(raw)%8 == 0 {
			n := len(raw) / 8
			cnV4 = make([]ipv4Range, n)
			for i := 0; i < n; i++ {
				off := i * 8
				cnV4[i] = ipv4Range{
					start: binary.BigEndian.Uint32(raw[off : off+4]),
					end:   binary.BigEndian.Uint32(raw[off+4 : off+8]),
				}
			}
		}
		if raw, err := gunzip(cnIPv6GZ); err == nil && len(raw)%32 == 0 {
			n := len(raw) / 32
			cnV6 = make([]ipv6Range, n)
			for i := 0; i < n; i++ {
				off := i * 32
				cnV6[i] = ipv6Range{
					startHi: binary.BigEndian.Uint64(raw[off : off+8]),
					startLo: binary.BigEndian.Uint64(raw[off+8 : off+16]),
					endHi:   binary.BigEndian.Uint64(raw[off+16 : off+24]),
					endLo:   binary.BigEndian.Uint64(raw[off+24 : off+32]),
				}
			}
		}
	})
}

func loadGeoSiteCN() {
	geoSiteCNOnce.Do(func() {
		raw, err := gunzip(cnDomainsGZ)
		if err != nil || len(raw) == 0 {
			return
		}
		count := bytes.Count(raw, []byte{'\n'})
		offsets := make([]uint32, 0, count+1)
		offsets = append(offsets, 0)
		for i, b := range raw {
			if b == '\n' {
				offsets = append(offsets, uint32(i+1))
			}
		}
		cnDomainTable = domainTable{data: raw, offsets: offsets}
	})
}

func gunzip(data []byte) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

// IsPrivateIP reports whether a is non-public: RFC1918, loopback, link-local,
// CGNAT, or IPv6 ULA.
func IsPrivateIP(a netip.Addr) bool {
	return isPrivateAddr(a)
}

// IsCNIP reports whether addr falls within mainland China IPv4 or IPv6
// allocations (APNIC/CNNIC/BGP dataset) using O(log N) binary search.
func IsCNIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	loadGeoIP()
	a := addr.Unmap().WithZone("")
	if a.Is4() {
		b := a.As4()
		v := binary.BigEndian.Uint32(b[:])
		i := sort.Search(len(cnV4), func(i int) bool { return cnV4[i].end >= v })
		return i < len(cnV4) && cnV4[i].start <= v
	}
	if a.Is6() {
		b := a.As16()
		hi := binary.BigEndian.Uint64(b[:8])
		lo := binary.BigEndian.Uint64(b[8:])
		i := sort.Search(len(cnV6), func(i int) bool {
			return cmp128(cnV6[i].endHi, cnV6[i].endLo, hi, lo) >= 0
		})
		return i < len(cnV6) && cmp128(cnV6[i].startHi, cnV6[i].startLo, hi, lo) <= 0
	}
	return false
}

func cmp128(aHi, aLo, bHi, bLo uint64) int {
	if aHi < bHi {
		return -1
	}
	if aHi > bHi {
		return 1
	}
	if aLo < bLo {
		return -1
	}
	if aLo > bLo {
		return 1
	}
	return 0
}

// IsCNDomain reports whether host matches the embedded mainland-China domain
// suffix set (dnsmasq-china-list + Apple CN + Huawei/HarmonyOS + *.cn).
func IsCNDomain(host string) bool {
	h := normalizeDomain(host)
	if h == "" {
		return false
	}
	if h == "cn" || strings.HasSuffix(h, ".cn") {
		return true
	}
	loadGeoSiteCN()
	return cnDomainTable.containsSuffix(h)
}

var privateDomainSuffixes = map[string]struct{}{
	"local":       {},
	"localhost":   {},
	"lan":         {},
	"home.arpa":   {},
	"internal":    {},
	"intranet":    {},
	"localdomain": {},
	"corp":        {},
	"home":        {},
	"invalid":     {},
	"test":        {},
}

// IsPrivateDomain reports whether host is a local/private/single-label domain.
func IsPrivateDomain(host string) bool {
	h := normalizeDomain(host)
	if h == "" {
		return false
	}
	if !strings.ContainsRune(h, '.') {
		// Single-label hostname (e.g. "router", "nas", "localhost").
		return true
	}
	s := h
	for {
		if _, ok := privateDomainSuffixes[s]; ok {
			return true
		}
		i := strings.IndexByte(s, '.')
		if i < 0 {
			return false
		}
		s = s[i+1:]
	}
}

// proxyDomainSuffixes is a curated set of high-traffic foreign/blocked domains
// matched immediately at 0ms without any local DNS lookup.
var proxyDomainSuffixes = map[string]struct{}{
	"google.com":            {},
	"googleapis.com":        {},
	"googleusercontent.com": {},
	"googlevideo.com":       {},
	"gstatic.com":           {},
	"gmail.com":             {},
	"youtube.com":           {},
	"youtu.be":              {},
	"ytimg.com":             {},
	"ggpht.com":             {},
	"google.co.jp":          {},
	"google.com.hk":         {},
	"google.com.tw":         {},
	"android.com":           {},
	"gvt1.com":              {},
	"gvt2.com":              {},
	"1e100.net":             {},
	"withgoogle.com":        {},
	"chromium.org":          {},
	"golang.org":            {},
	"github.com":            {},
	"githubusercontent.com": {},
	"githubassets.com":      {},
	"github.io":             {},
	"openai.com":            {},
	"chatgpt.com":           {},
	"oaistatic.com":         {},
	"oaiusercontent.com":    {},
	"sora.com":              {},
	"anthropic.com":         {},
	"claude.ai":             {},
	"perplexity.ai":         {},
	"cursor.sh":             {},
	"cursor.com":            {},
	"huggingface.co":        {},
	"x.com":                 {},
	"twitter.com":           {},
	"twimg.com":             {},
	"t.co":                  {},
	"telegram.org":          {},
	"t.me":                  {},
	"telegra.ph":            {},
	"tdesktop.com":          {},
	"whatsapp.com":          {},
	"whatsapp.net":          {},
	"facebook.com":          {},
	"fbcdn.net":             {},
	"instagram.com":         {},
	"cdninstagram.com":      {},
	"threads.net":           {},
	"discord.com":           {},
	"discordapp.com":        {},
	"discord.gg":            {},
	"reddit.com":            {},
	"redd.it":               {},
	"redditmedia.com":       {},
	"redditstatic.com":      {},
	"wikipedia.org":         {},
	"wikimedia.org":         {},
	"wiktionary.org":        {},
	"cloudflare.com":        {},
	"cloudflare-dns.com":    {},
	"one.one.one.one":       {},
	"netflix.com":           {},
	"nflxvideo.net":         {},
	"nflxso.net":            {},
	"spotify.com":           {},
	"scdn.co":               {},
	"twitch.tv":             {},
	"medium.com":            {},
	"v2ex.com":              {},
	"notion.so":             {},
	"figma.com":             {},
	"vercel.com":            {},
	"vercel.app":            {},
	"docker.com":            {},
	"docker.io":             {},
	"arxiv.org":             {},
	"npmjs.org":             {},
	"pypi.org":              {},
	"pythonhosted.org":      {},
	"rust-lang.org":         {},
	"crates.io":             {},
	"stackoverflow.com":     {},
	"sstatic.net":           {},
	"slack.com":             {},
	"line.me":               {},
	"pixiv.net":             {},
	"pximg.net":             {},
	"bbc.com":               {},
	"bbc.co.uk":             {},
	"nytimes.com":           {},
	"reuters.com":           {},
	"bloomberg.com":         {},
	"economist.com":         {},
	"wsj.com":               {},
	"ft.com":                {},
	"duckduckgo.com":        {},
	"proton.me":             {},
	"protonmail.com":        {},
	"dropbox.com":           {},
	"archive.org":           {},
	"vimeo.com":             {},
	"soundcloud.com":        {},
	"quora.com":             {},
	"pinterest.com":         {},
	"tumblr.com":            {},
	"flickr.com":            {},
	"imgur.com":             {},
	"gravatar.com":          {},
	"wordpress.com":         {},
	"blogger.com":           {},
	"blogspot.com":          {},
	"substack.com":          {},
	"goodreads.com":         {},
	"imdb.com":              {},
	"steampowered.com":      {},
	"steamcommunity.com":    {},
	"steamstatic.com":       {},
	"x.ai":                  {},
	"grok.com":              {},
}

// IsProxyDomain reports whether host is in the curated foreign/blocked domain
// set (geosite:geolocation-!cn / geosite:gfw).
func IsProxyDomain(host string) bool {
	h := normalizeDomain(host)
	if h == "" {
		return false
	}
	s := h
	for {
		if _, ok := proxyDomainSuffixes[s]; ok {
			return true
		}
		i := strings.IndexByte(s, '.')
		if i < 0 {
			return false
		}
		s = s[i+1:]
	}
}
