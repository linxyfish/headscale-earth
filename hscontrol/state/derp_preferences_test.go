package state

import (
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

func TestDERPPreferencesPersistAndMerge(t *testing.T) {
	path, s, id := persistTestSetup(t)
	base := &tailcfg.DERPMap{
		HomeParams: &tailcfg.DERPHomeParams{RegionScore: map[tailcfg.DERPRegionID]float64{900: 0.8, 999: 2}},
		Regions:    map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{},
	}
	for _, rid := range []tailcfg.DERPRegionID{900, 901, 999} {
		base.Regions[rid] = &tailcfg.DERPRegion{RegionID: rid, Nodes: []*tailcfg.DERPNode{{RegionID: rid}}}
	}
	s.SetDERPMap(base)
	pol := fmt.Sprintf(`{
		"derpMap":{"HomeParams":{"RegionScore":{"999":0.001}}},
		"derpRegionScores":{"900":0.5,"901":0.0001},
		"derpNodePreferences":{"%d":901,"%d":900,"%d":902}
	}`, id, id+1, id+2)
	_, _, err := s.UpdatePolicy([]byte(pol))
	require.NoError(t, err)
	require.NoError(t, s.Close())
	s = persistTestReopen(t, path)
	s.SetDERPMap(base)
	global := map[tailcfg.DERPRegionID]float64{900: 0.5, 901: 0.0001, 999: 2}
	require.Equal(t, global, s.DERPMap().AsStruct().HomeParams.RegionScore)
	require.Equal(t, global, s.DERPMapForNode(id+2).HomeParams.RegionScore, "missing region")
	require.Equal(t, global, s.DERPMapForNode(id+3).HomeParams.RegionScore, "automatic")
	a := s.DERPMapForNode(id)
	b := s.DERPMapForNode(id + 1)
	require.Equal(t, map[tailcfg.DERPRegionID]float64{900: 0.5, 901: 0.005, 999: 2}, a.HomeParams.RegionScore)
	require.InDelta(t, 0.000001, b.HomeParams.RegionScore[900], 1e-15)
	a.HomeParams.RegionScore[901] = 42
	delete(a.Regions, 900)
	require.Equal(t, 0.0001, b.HomeParams.RegionScore[901])
	require.Contains(t, b.Regions, tailcfg.DERPRegionID(900))
	require.Equal(t, global, s.DERPMap().AsStruct().HomeParams.RegionScore)
	require.Equal(t, 0.8, base.HomeParams.RegionScore[900])

	refreshed := base.Clone()
	refreshed.HomeParams.RegionScore[900] = 0.6
	changed, err := s.RefreshDERPMap(refreshed)
	require.NoError(t, err)
	require.False(t, changed, "file change hidden by policy")
	refreshed = refreshed.Clone()
	refreshed.Regions[901].NoMeasureNoHome = true
	changed, err = s.RefreshDERPMap(refreshed)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, global, s.DERPMapForNode(id).HomeParams.RegionScore)
	_, _, err = s.UpdatePolicy([]byte("{}"))
	require.NoError(t, err)
	require.Equal(t, refreshed, s.DERPMapForNode(id), "restore latest file scores")
}

// A response must see a preference and scores from the same policy revision.
func TestDERPPreferencesConcurrentReads(t *testing.T) {
	_, s, id := persistTestSetup(t)
	s.SetDERPMap(&tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		900: {RegionID: 900, Nodes: []*tailcfg.DERPNode{{RegionID: 900}}},
		901: {RegionID: 901, Nodes: []*tailcfg.DERPNode{{RegionID: 901}}},
	}})
	set := func(region int, weight float64) {
		t.Helper()
		pol := fmt.Sprintf(`{"derpNodePreferences":{"%d":%d},"derpRegionScores":{"900":%g,"901":%g}}`, id, region, weight, weight)
		_, _, err := s.UpdatePolicy([]byte(pol))
		require.NoError(t, err)
	}
	set(900, 0.5)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for range 10000 {
				scores := s.DERPMapForNode(id).HomeParams.RegionScore
				a, b := scores[900], scores[901]
				if !(a == 0.005 && b == 0.5 || a == 0.25 && b == 0.0025) {
					t.Errorf("mixed revisions: %v", scores)
					return
				}
				auto := s.DERPMapForNode(id + 1).HomeParams.RegionScore
				if auto[900] != auto[901] {
					t.Errorf("preference leaked: %v", auto)
					return
				}
			}
		})
	}
	defer wg.Wait()
	for range 5 {
		set(901, 0.25)
		set(900, 0.5)
	}
}

func TestDERPPreferenceRegionDisappears(t *testing.T) {
	_, s, id := persistTestSetup(t)
	dm := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		900: {RegionID: 900, Nodes: []*tailcfg.DERPNode{{RegionID: 900}}},
		901: {RegionID: 901, Nodes: []*tailcfg.DERPNode{{RegionID: 901}}},
	}}
	s.SetDERPMap(dm)
	_, _, err := s.UpdatePolicy([]byte(fmt.Sprintf(`{"derpNodePreferences":{"%d":901}}`, id)))
	require.NoError(t, err)
	require.Equal(t, 0.01, s.DERPMapForNode(id).HomeParams.RegionScore[901])
	removed := dm.Clone()
	delete(removed.Regions, 901)
	changed, err := s.RefreshDERPMap(removed)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, map[tailcfg.DERPRegionID]float64{900: 1}, s.DERPMapForNode(id).HomeParams.RegionScore)
	require.Nil(t, s.DERPMapForNode(id+1).HomeParams)
	changed, err = s.RefreshDERPMap(removed.Clone())
	require.NoError(t, err)
	require.False(t, changed)
	changed, err = s.RefreshDERPMap(dm)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, 0.01, s.DERPMapForNode(id).HomeParams.RegionScore[901])
	_, _, err = s.UpdatePolicy([]byte("{}"))
	require.NoError(t, err)
	require.Equal(t, map[tailcfg.DERPRegionID]float64{900: 1}, s.DERPMapForNode(id).HomeParams.RegionScore)
	require.Nil(t, s.DERPMapForNode(id+1).HomeParams)
}
