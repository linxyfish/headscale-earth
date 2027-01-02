package state

import (
	"maps"
	"math"

	"github.com/juanfont/headscale/hscontrol/derp"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
)

// derpSnapshot is immutable. Comparing preferences as well as the global
// map makes a preference-only edit trigger a DERP update on open streams.
type derpSnapshot struct {
	global       *tailcfg.DERPMap
	preferences  map[types.NodeID]tailcfg.DERPRegionID
	policyScores bool
	resetScores  bool
	resetNodes   map[types.NodeID]bool
}

func (snap *derpSnapshot) globalMap() *tailcfg.DERPMap {
	if snap == nil {
		return nil
	}
	return snap.global
}

func (s *State) mergeDERPMap(base *tailcfg.DERPMap) *derpSnapshot {
	pol := s.polMan.DERPPolicy()
	dm := derp.ApplyPolicy(base, pol.Map)
	next := &derpSnapshot{global: dm, policyScores: len(pol.Scores) > 0}
	if dm == nil {
		return next
	}
	if len(pol.Preferences) != 0 {
		next.preferences = make(map[types.NodeID]tailcfg.DERPRegionID, len(pol.Preferences))
		for node, id := range pol.Preferences {
			if derp.CanPrefer(dm.Regions[id].View()) {
				next.preferences[node] = id
			}
		}
	}
	if next.policyScores {
		// ApplyPolicy may share the base map and HomeParams. Copy only the
		// parts changed here, leaving all region definitions immutable.
		merged := *dm
		merged.HomeParams = &tailcfg.DERPHomeParams{RegionScore: make(map[tailcfg.DERPRegionID]float64)}
		if dm.HomeParams != nil {
			maps.Copy(merged.HomeParams.RegionScore, dm.HomeParams.RegionScore)
		}
		maps.Copy(merged.HomeParams.RegionScore, pol.Scores)
		next.global = &merged
	} else if prev := s.derpMap.Load(); prev != nil && (dm.HomeParams == nil || len(dm.HomeParams.RegionScore) == 0) {
		// A client retains old scores when the new score map is omitted.
		// Keep the reset through coalesced refreshes until scores return.
		next.resetScores = prev.resetScores || prev.policyScores
		if !next.resetScores && (len(prev.preferences) != 0 || len(prev.resetNodes) != 0) {
			// Only reset devices that lost their preference. A region may
			// disappear in a file refresh without any policy change.
			resets := make(map[types.NodeID]bool)
			for node := range prev.resetNodes {
				if _, exists := s.GetNodeByID(node); exists && next.preferences[node] == 0 {
					resets[node] = true
				}
			}
			for node := range prev.preferences {
				if next.preferences[node] == 0 {
					resets[node] = true
				}
			}
			if len(resets) != 0 {
				next.resetNodes = resets
			}
		}
	}
	return next
}

// DERPMapForNode returns an owned response, never mutating the shared map.
func (s *State) DERPMapForNode(node types.NodeID) *tailcfg.DERPMap {
	snap := s.derpMap.Load()
	dm := snap.globalMap().Clone()
	if dm == nil {
		return nil
	}
	id := snap.preferences[node]
	if id == 0 {
		if snap.resetScores || snap.resetNodes[node] {
			// One explicit neutral entry replaces the entire previous score map.
			if ids := dm.RegionIDs(); len(ids) > 0 {
				dm.HomeParams = &tailcfg.DERPHomeParams{RegionScore: map[tailcfg.DERPRegionID]float64{ids[0]: 1}}
			}
		}
		return dm
	}
	if dm.HomeParams == nil {
		dm.HomeParams = &tailcfg.DERPHomeParams{}
	}
	if dm.HomeParams.RegionScore == nil {
		dm.HomeParams.RegionScore = make(map[tailcfg.DERPRegionID]float64)
	}
	best := 1.0
	for other, score := range dm.HomeParams.RegionScore {
		if other != id && score > 0 {
			best = min(best, score)
		}
	}
	dm.HomeParams.RegionScore[id] = max(math.SmallestNonzeroFloat64, best*0.01)
	return dm
}
