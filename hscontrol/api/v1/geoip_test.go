// TODO(0.33): remove with /api/v1.

package apiv1

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
)

func TestGeoIPSkipsNonPublicAddresses(t *testing.T) {
	for _, s := range []string{"0.0.0.0", "10.0.4.8", "127.0.0.1", "172.16.0.1", "192.168.2.188", "169.254.1.1", "100.64.0.1", "100.127.255.254", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.2", "239.1.2.3", "240.0.0.1", "::1", "fd7a:115c:a1e0::1", "::ffff:10.0.0.1", "fe80::123", "2001:db8::1", "3fff::1", "64:ff9b::808:808"} {
		require.False(t, publicIP(netip.MustParseAddr(s)), s)
	}
	for _, s := range []string{"8.8.8.8", "2001:4860:4860::8888", "2606:4700:4700::1111"} {
		require.True(t, publicIP(netip.MustParseAddr(s)), s)
	}
}

func TestGeoIPLocationPriority(t *testing.T) {
	ip := netip.MustParseAddr("8.8.8.8")
	calls := 0
	g := &geoLocator{lookup: func(addr netip.Addr) *mapLocation {
		calls++
		require.Equal(t, ip, addr)
		return &mapLocation{Latitude: 37.4, Longitude: -122.1, Source: "ip"}
	}}
	endpoints := views.SliceOf([]netip.AddrPort{netip.MustParseAddrPort("192.168.1.1:123"), netip.MustParseAddrPort("[::ffff:8.8.8.8]:123")})
	hi := &tailcfg.Hostinfo{Location: &tailcfg.Location{Latitude: 0, Longitude: 15}}
	require.Equal(t, "reported", g.device(hi.View(), endpoints).Source)
	require.Zero(t, calls)
	hi.Location = nil
	require.Equal(t, "ip", g.device(hi.View(), endpoints).Source)
	require.Equal(t, 1, calls)
	require.Nil(t, g.device(hi.View(), views.SliceOf([]netip.AddrPort{netip.MustParseAddrPort("100.64.0.1:1000")})))
}

func TestGeoIPRelayPrefersCoordinatesAndCachesDNS(t *testing.T) {
	calls := 0
	g := &geoLocator{lookup: func(addr netip.Addr) *mapLocation { return &mapLocation{Source: "ip", Latitude: 1, Longitude: 2} }, resolve: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		calls++
		require.Equal(t, "derp.example.org.", host)
		return []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("8.8.8.8")}, nil
	}}
	r := &tailcfg.DERPRegion{Latitude: 35, Longitude: 139, Nodes: []*tailcfg.DERPNode{{HostName: "derp.example.org"}}}
	require.Nil(t, g.relay(t.Context(), r.View()))
	require.Zero(t, calls)
	r.Latitude, r.Longitude = 0, 0
	for range 2 {
		require.Equal(t, "ip", g.relay(t.Context(), r.View()).Source)
	}
	require.Equal(t, 1, calls)
	r.Nodes[0].IPv4 = "10.0.0.1"
	require.Nil(t, g.relay(t.Context(), r.View()))
	r.Nodes[0].IPv4 = "8.8.8.8"
	ctx, cancel := context.WithTimeout(t.Context(), time.Nanosecond)
	defer cancel()
	require.Equal(t, "ip", g.relay(ctx, r.View()).Source)
	require.Equal(t, 1, calls)
}
