package state

import (
	"context"
	"math"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func TestPeerPingSample(t *testing.T) {
	for _, tt := range []struct {
		r    tailcfg.PingResponse
		path string
		ok   bool
	}{
		{tailcfg.PingResponse{LatencySeconds: .01, Endpoint: "[2001:db8::1]:41641"}, "direct", true},
		{tailcfg.PingResponse{LatencySeconds: .01, PeerRelay: "192.0.2.4:41641:vni:32"}, "peer-relay", true},
		{tailcfg.PingResponse{LatencySeconds: .01, DERPRegionID: 123}, "derp", true},
		{tailcfg.PingResponse{LatencySeconds: .01}, "unknown", true},
		{tailcfg.PingResponse{Err: "no route"}, "", true},
		{tailcfg.PingResponse{IsLocalIP: true, LatencySeconds: .01}, "", true},
		{tailcfg.PingResponse{LatencySeconds: .01, Endpoint: "invalid"}, "", false},
		{tailcfg.PingResponse{LatencySeconds: .01, PeerRelay: "x:vni:1"}, "", false},
		{tailcfg.PingResponse{LatencySeconds: .01, Endpoint: "192.0.2.4:41641", DERPRegionID: 3}, "", false},
		{tailcfg.PingResponse{LatencySeconds: math.NaN()}, "", false},
		{tailcfg.PingResponse{LatencySeconds: 120}, "", false},
		{tailcfg.PingResponse{}, "", false},
	} {
		got, ok := peerPingSample(tt.r)
		require.Equal(t, tt.ok, ok)
		require.Equal(t, tt.path, got.Path)
	}
}

func TestPeerPingLimits(t *testing.T) {
	pt := newPingTracker()
	now := time.Now()
	for i := 1; i <= maxPeerPingSources; i++ {
		require.True(t, pt.startPeerPing(types.NodeID(i), now))
	}
	require.False(t, pt.startPeerPing(1, now.Add(time.Hour)))
	require.False(t, pt.startPeerPing(maxPeerPingSources+1, now))
	pt.finishPeerPing(1)
	require.False(t, pt.startPeerPing(1, now))
	require.True(t, pt.startPeerPing(1, time.Now().Add(peerPingCooldown)))
}

func TestPeerPingLifecycle(t *testing.T) {
	_, s, id := persistTestSetup(t)
	s.cfg.ServerURL = "http://control.example.test"
	user := s.CreateUserForTest("target-user")
	dst := s.CreateRegisteredNodeForTest(user, "target")
	s.PutNodeInStoreForTest(*dst)
	source, ok := s.GetNodeByID(id)
	require.True(t, ok)
	s.Connect(id)
	_, err := s.peerPingPair(id, dst.ID)
	require.ErrorIs(t, err, ErrPeerPingUnavailable)
	s.Connect(dst.ID)
	pair, err := s.peerPingPair(id, dst.ID)
	require.NoError(t, err)
	require.Equal(t, *dst.IPv4, pair.ip)

	// Key rotation during the request invalidates even a matching callback.
	_, err = s.PingPeer(t.Context(), id, dst.ID, func(cs ...change.Change) {
		pr := cs[0].PingRequest
		u, err := url.Parse(pr.URL)
		require.NoError(t, err)
		s.nodeStore.UpdateNode(dst.ID, func(n *types.Node) { n.NodeKey = key.NewNode().Public() })
		s.CompletePeerPing(u.Query().Get("id"), source.MachineKey(), tailcfg.PingResponse{Type: tailcfg.PingDisco, IP: pr.IP.String(), LatencySeconds: .02})
	})
	require.ErrorIs(t, err, ErrPeerPingUnavailable)
	require.Empty(t, s.pings.peers)

	// Neither an arbitrary address nor an unapproved device is a valid target.
	s.nodeStore.UpdateNode(dst.ID, func(n *types.Node) { n.IPv4 = new(netip.MustParseAddr("192.0.2.222")); n.IPv6 = nil })
	_, err = s.peerPingPair(id, dst.ID)
	require.ErrorIs(t, err, ErrPeerPingInvalid)
	s.nodeStore.UpdateNode(dst.ID, func(n *types.Node) { n.Approved = false })
	_, err = s.peerPingPair(id, dst.ID)
	require.ErrorIs(t, err, ErrPeerPingDenied)
}

func TestPeerPingShutdown(t *testing.T) {
	pt := newPingTracker()
	pair := peerPingPair{source: (&types.Node{ID: 1}).View()}
	_, err := pt.pingOnce(t.Context(), pair, "control.example.test", func(...change.Change) { pt.drain() })
	require.ErrorIs(t, err, ErrShuttingDown)
	require.Empty(t, pt.peers)
}

func TestPeerPingRelayFallback(t *testing.T) {
	_, s, id := persistTestSetup(t)
	s.cfg.ServerURL = "http://control.example.test"
	dst := s.CreateRegisteredNodeForTest(s.CreateUserForTest("other-user"), "target")
	s.PutNodeInStoreForTest(*dst)
	source, _ := s.GetNodeByID(id)
	s.Connect(id)
	s.Connect(dst.ID)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	attempts := 0
	res, err := s.PingPeer(ctx, id, dst.ID, func(cs ...change.Change) {
		attempts++
		pr := cs[0].PingRequest
		u, err := url.Parse(pr.URL)
		require.NoError(t, err)
		require.True(t, s.CompletePeerPing(u.Query().Get("id"), source.MachineKey(), tailcfg.PingResponse{Type: tailcfg.PingDisco, IP: pr.IP.String(), LatencySeconds: .02, DERPRegionID: 11}))
	})
	require.NoError(t, err)
	require.Equal(t, 1, attempts)
	require.Equal(t, "derp", res.Path)
	require.EqualValues(t, 11, res.DERPRegionID)
	require.Equal(t, 20*time.Millisecond, res.Latency)
	require.Empty(t, s.pings.peers)
}
