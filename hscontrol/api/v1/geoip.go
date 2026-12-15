// TODO(0.33): remove with /api/v1.

package apiv1

import (
	"context"
	"math"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
	"github.com/rs/zerolog/log"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
	"tailscale.com/util/lru"
)

// Only positions and their provenance leave the admin API, never endpoints.
type mapLocation struct {
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
	Source    string  `json:"source" enum:"reported,ip"`
	City      string  `json:"city,omitempty"`
	Country   string  `json:"country,omitempty"`
}

func located(lat, lon float64) bool {
	return math.Abs(lat) <= 90 && math.Abs(lon) <= 180 && (lat != 0 || lon != 0)
}

var specialNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return false
	}
	// Only global IPv6 allocations in 2000::/3, excluding transition and test ranges.
	if ip.Is6() && ip.As16()[0]>>5 != 1 {
		return false
	}
	for _, p := range specialNetworks {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

type cachedLocation struct {
	point   *mapLocation
	expires time.Time
}
type geoLocator struct {
	lookup  func(netip.Addr) *mapLocation
	resolve func(context.Context, string, string) ([]netip.Addr, error)
	mu      sync.Mutex
	cache   lru.Cache[string, cachedLocation]
}

// Map the local City database once for the lifetime of the control process.
var globeLocator = sync.OnceValue(func() *geoLocator {
	g := &geoLocator{resolve: net.DefaultResolver.LookupNetIP}
	file := os.Getenv("DERP_GEOIP_DB")
	if file == "off" {
		return g
	}
	if file == "" {
		file = "/usr/share/headscale/city.mmdb"
	}
	db, err := maxminddb.Open(file)
	if err != nil {
		log.Warn().Err(err).Msg("IP location unavailable, using supplied coordinates only")
		return g
	}
	g.lookup = func(ip netip.Addr) *mapLocation { return cityLookup(db, ip) }
	return g
})

func cityLookup(db *maxminddb.Reader, ip netip.Addr) *mapLocation {
	var record struct {
		Location struct {
			Latitude  float64 `maxminddb:"latitude"`
			Longitude float64 `maxminddb:"longitude"`
		} `maxminddb:"location"`
		City struct {
			Names struct {
				English string `maxminddb:"en"`
			} `maxminddb:"names"`
		} `maxminddb:"city"`
		Country struct {
			Code string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	if err := db.Lookup(ip).Decode(&record); err != nil || !located(record.Location.Latitude, record.Location.Longitude) {
		return nil
	}
	return &mapLocation{Latitude: record.Location.Latitude, Longitude: record.Location.Longitude, Source: "ip", City: record.City.Names.English, Country: record.Country.Code}
}

func (g *geoLocator) address(ip netip.Addr) *mapLocation {
	if g.lookup == nil || !publicIP(ip) {
		return nil
	}
	return g.lookup(ip.Unmap())
}

func (g *geoLocator) device(hi tailcfg.HostinfoView, endpoints views.Slice[netip.AddrPort]) *mapLocation {
	if hi.Valid() {
		if loc := hi.Location(); loc.Valid() && located(loc.Latitude(), loc.Longitude()) {
			return &mapLocation{Latitude: loc.Latitude(), Longitude: loc.Longitude(), Source: "reported"}
		}
	}
	for _, ep := range endpoints.All() {
		if point := g.address(ep.Addr()); point != nil {
			return point
		}
	}
	return nil
}

// Only relay names from the control server's DERP map are resolved. Clients
// contribute literal endpoints only. Use one DNS time budget for the whole map.
func (g *geoLocator) relay(ctx context.Context, r tailcfg.DERPRegionView) *mapLocation {
	if located(r.Latitude(), r.Longitude()) || g.lookup == nil {
		return nil
	}
	for _, n := range r.Nodes().All() {
		if !n.Valid() || n.STUNOnly() {
			continue
		}
		for _, raw := range []string{n.IPv4(), n.IPv6(), n.HostName()} {
			if ip, err := netip.ParseAddr(raw); err == nil {
				if point := g.address(ip); point != nil {
					return point
				}
			}
		}
		if n.IPv4() == "" && n.IPv6() == "" {
			if p := g.host(ctx, n.HostName()); p != nil {
				return p
			}
		}
	}
	return nil
}

func (g *geoLocator) host(ctx context.Context, name string) *mapLocation {
	host := strings.ToLower(strings.TrimSuffix(name, "."))
	if _, err := netip.ParseAddr(host); err == nil || !strings.Contains(host, ".") || len(host) > 253 || strings.HasSuffix(host, ".local") {
		return nil
	}
	g.mu.Lock()
	cached, ok := g.cache.GetOk(host)
	g.mu.Unlock()
	if ok && time.Now().Before(cached.expires) {
		return cached.point
	}
	if ctx.Err() != nil {
		return nil
	}
	ips, err := g.resolve(ctx, "ip", host+".")
	var point *mapLocation
	ttl := time.Minute
	if err == nil {
		for _, ip := range ips {
			if point = g.address(ip); point != nil {
				ttl = 15 * time.Minute
				break
			}
		}
	}
	g.mu.Lock()
	g.cache.MaxEntries = 512
	g.cache.Set(host, cachedLocation{point, time.Now().Add(ttl)})
	g.mu.Unlock()
	return point
}
