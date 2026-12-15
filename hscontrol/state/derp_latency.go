package state

import (
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/util/lru"
)

const (
	maxLatencyReports = 4096
	maxLatencySamples = 256
	latencyReportTTL  = 24 * time.Hour
)

// Reports are immutable once accepted. Polling the admin API must not extend
// retention or change which report is evicted next.
type derpLatencyCache struct {
	mu      sync.Mutex
	reports lru.Cache[types.NodeID, derpLatencyReport]
}

type derpLatencyReport struct {
	nodeKey    key.NodePublic
	latency    map[string]float64
	receivedAt time.Time
}

// RecordDERPLatency stores only samples from an accepted map update. The
// report is optional and must never cause a normal map request to fail.
func (s *State) RecordDERPLatency(node types.NodeView, samples map[string]float64) {
	s.recordDERPLatency(node.ID(), node.NodeKey(), samples, time.Now())
}

func (s *State) recordDERPLatency(id types.NodeID, nodeKey key.NodePublic, samples map[string]float64, received time.Time) {
	if len(samples) == 0 || len(samples) > maxLatencySamples {
		return
	}

	latency := make(map[string]float64, len(samples))
	for name, seconds := range samples {
		// A positive RTT of at most a minute also excludes NaN and infinity.
		if !(seconds > 0 && seconds <= 60) || len(name) > 19 {
			continue
		}
		region, family, ok := strings.Cut(name, "-")
		if !ok || (family != "v4" && family != "v6") {
			continue
		}
		id, err := tailcfg.ParseDERPRegionID(region)
		if err != nil || id.String() != region {
			continue
		}
		latency[name] = seconds
	}
	if len(latency) == 0 {
		return
	}

	c := &s.derpLatency
	c.mu.Lock()
	defer c.mu.Unlock()

	// Deletion or key rotation can race the completed map request.
	current, ok := s.GetNodeByID(id)
	if !ok || current.NodeKey() != nodeKey || current.IsExpired() {
		return
	}
	// A slower, persist-worthy update may finish after a newer lite report.
	if prev, ok := c.reports.PeekOk(id); ok && prev.nodeKey == nodeKey && !received.After(prev.receivedAt) {
		return
	}
	c.reports.MaxEntries = maxLatencyReports
	c.reports.Set(id, derpLatencyReport{nodeKey, latency, received})
}

// DERPLatency returns the latest client-reported seconds and server receipt
// time for this node key. A node key rotation invalidates the old report.
func (s *State) DERPLatency(node types.NodeView) (map[string]float64, time.Time) {
	c := &s.derpLatency
	c.mu.Lock()
	report, ok := c.reports.PeekOk(node.ID())
	if ok && time.Since(report.receivedAt) >= latencyReportTTL {
		c.reports.Delete(node.ID())
		ok = false
	}
	c.mu.Unlock()
	if !ok || report.nodeKey != node.NodeKey() || node.IsExpired() {
		return nil, time.Time{}
	}
	return maps.Clone(report.latency), report.receivedAt.UTC()
}

func (c *derpLatencyCache) remove(id types.NodeID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reports.Delete(id)
}
