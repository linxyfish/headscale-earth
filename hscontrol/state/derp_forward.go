package state

import (
	"sync"
	"time"

	"tailscale.com/types/key"
	"tailscale.com/util/lru"
)

const (
	maxForwardPairs = 4096
	forwardSeconds  = 60
)

// DERPForward counts encrypted WireGuard bytes in one direction on the
// embedded server. ObservedAt is the last completed write in that direction.
type DERPForward struct {
	Source, Target key.NodePublic
	Bytes          uint64
	ObservedAt     time.Time
}

type forwardPair struct{ source, target key.NodePublic }

type forwardWindow struct {
	last  time.Time
	bytes [forwardSeconds]uint64
}

type derpForwardCache struct {
	mu    sync.Mutex
	pairs lru.Cache[forwardPair, *forwardWindow]
}

func (p forwardPair) valid(snap *Snapshot, now time.Time) bool {
	return p.source != p.target && !snap.nodesByNodeKey[p.source].IsExpiredAt(now) && !snap.nodesByNodeKey[p.target].IsExpiredAt(now)
}

// RecordDERPForward is called only for complete outbound transport frames.
// Keep unregistered DERP clients out of the cache even with verification off.
func (s *State) RecordDERPForward(source, target key.NodePublic, size uint32) {
	p := forwardPair{source, target}
	if !p.valid(s.NodeSnapshot(), time.Now()) {
		return
	}
	c := &s.derpForwards
	c.mu.Lock()
	defer c.mu.Unlock()
	c.record(p, size, time.Now())
}

// One-second buckets avoid retaining packet sizes or individual timestamps.
// Only the first write in a new second has to clear skipped slots.
func (c *derpForwardCache) record(p forwardPair, size uint32, now time.Time) {
	w := c.pairs.Get(p)
	if w == nil {
		w = new(forwardWindow)
		c.pairs.MaxEntries = maxForwardPairs
		c.pairs.Set(p, w)
	}
	sec := now.Unix()
	gap := sec - w.last.Unix()
	if gap < 0 || gap >= forwardSeconds {
		clear(w.bytes[:])
	} else {
		for i := int64(0); i < gap; i++ {
			w.bytes[(sec-i)%forwardSeconds] = 0
		}
	}
	w.bytes[sec%forwardSeconds] += uint64(size)
	w.last = now
}

// DERPForwards uses the same snapshot as the response's nodes, so a
// deletion or key rotation can't leave dangling edges. Reads never refresh LRU.
func (s *State) DERPForwards(snap *Snapshot) []DERPForward {
	c := &s.derpForwards
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snapshot(snap, time.Now())
}

func (c *derpForwardCache) snapshot(snap *Snapshot, now time.Time) []DERPForward {
	rows := make([]DERPForward, 0, c.pairs.Len())
	c.pairs.ForEach(func(p forwardPair, w *forwardWindow) {
		age := now.Unix() - w.last.Unix()
		if age < 0 || age >= forwardSeconds || !p.valid(snap, now) {
			return
		}
		var total uint64
		for i := age; i < forwardSeconds; i++ {
			total += w.bytes[(now.Unix()-i)%forwardSeconds]
		}
		rows = append(rows, DERPForward{p.source, p.target, total, w.last.UTC()})
	})
	return rows
}

// ExpireDERPForwards reclaims stale keys even when the API is never polled.
func (s *State) ExpireDERPForwards() {
	c := &s.derpForwards
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	expired := 0
	// Only writes touch recency, so all expired pairs are at the tail.
	c.pairs.ForEach(func(_ forwardPair, w *forwardWindow) {
		if now.Sub(w.last) >= forwardSeconds*time.Second {
			expired++
		}
	})
	for range expired {
		c.pairs.DeleteOldest()
	}
}
