package state

import (
	"math"
	"strconv"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func TestRefreshDERPMap(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	original := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: {RegionID: 1, RegionCode: "one"}}}
	s.SetDERPMap(original)
	changed, err := s.RefreshDERPMap(original.Clone())
	require.NoError(t, err)
	require.False(t, changed)
	changed, err = s.RefreshDERPMap(&tailcfg.DERPMap{HomeParams: &tailcfg.DERPHomeParams{}})
	require.Error(t, err)
	require.False(t, changed)
	require.Equal(t, original, s.configDERPMap)
	require.Equal(t, "one", s.DERPMap().Regions().Get(1).RegionCode())
	updated := original.Clone()
	updated.Regions[1].RegionCode = "new"
	changed, err = s.RefreshDERPMap(updated)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, "new", s.DERPMap().Regions().Get(1).RegionCode())
}

func TestDERPLatencyRetention(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })
	node, ok := s.GetNodeByID(id)
	require.True(t, ok)
	samples := map[string]float64{
		"1-v4": 0.02, "23-v6": 0.005, "0-v6": 1, "bad": 1,
		"01-v4": 1, "42-v4": math.NaN(), "3-v4": -1, "1-v5": 1,
		"3-v6": math.Inf(1), "5-v6": 0, "9007199254740992-v4": 1,
	}
	s.RecordDERPLatency(node, samples)
	s.recordDERPLatency(id, node.NodeKey(), map[string]float64{"1-v4": 0.5}, time.Now().Add(-time.Minute))
	samples["1-v4"] = 42
	got, received := s.DERPLatency(node)
	require.Equal(t, map[string]float64{"1-v4": 0.02, "23-v6": 0.005}, got)
	got["1-v4"] = 99

	// Missing and oversized reports must not refresh the previous sample.
	s.RecordDERPLatency(node, nil)
	tooMany := make(map[string]float64)
	for i := 1; i <= maxLatencySamples+1; i++ {
		tooMany[strconv.Itoa(i)+"-v4"] = 0.02
	}
	s.RecordDERPLatency(node, tooMany)
	got, again := s.DERPLatency(node)
	require.Equal(t, received, again)
	require.Equal(t, 0.02, got["1-v4"])

	rotated, ok := s.nodeStore.UpdateNode(id, func(n *types.Node) { n.NodeKey = key.NewNode().Public() })
	require.True(t, ok)
	got, _ = s.DERPLatency(rotated)
	require.Empty(t, got)
	s.RecordDERPLatency(rotated, map[string]float64{"1-v4": 0.08})
	s.RecordDERPLatency(node, samples)
	got, _ = s.DERPLatency(rotated)
	require.Equal(t, 0.08, got["1-v4"])

	r, ok := s.derpLatency.reports.PeekOk(id)
	require.True(t, ok)
	r.receivedAt = time.Now().Add(-latencyReportTTL)
	s.derpLatency.reports.Set(id, r)
	got, _ = s.DERPLatency(rotated)
	require.Empty(t, got)
	require.Zero(t, s.derpLatency.reports.Len())

	s.RecordDERPLatency(rotated, samples)
	_, err := s.DeleteNode(rotated)
	require.NoError(t, err)
	s.RecordDERPLatency(rotated, samples)
	require.Zero(t, s.derpLatency.reports.Len())
}
