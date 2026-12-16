package state

import (
	"encoding/binary"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"go4.org/mem"
	"tailscale.com/types/key"
)

func TestDERPForwardWindow(t *testing.T) {
	a, b := key.NewNode().Public(), key.NewNode().Public()
	snap := &Snapshot{nodesByNodeKey: map[key.NodePublic]types.NodeView{
		a: (&types.Node{NodeKey: a}).View(), b: (&types.Node{NodeKey: b}).View(),
	}}
	var c derpForwardCache
	start := time.Unix(1000, 0).UTC()
	old := forwardPair{a, b}
	reverse := forwardPair{b, a}
	c.record(old, 64, start)
	c.record(old, 100, start)
	c.record(reverse, 48, start.Add(10*time.Second))
	last := start.Add(59 * time.Second)
	c.record(old, 128, last)
	require.Equal(t, []DERPForward{{a, b, 292, last}, {b, a, 48, start.Add(10 * time.Second)}}, c.snapshot(snap, last))
	rows := c.snapshot(snap, start.Add(time.Minute))
	require.Len(t, rows, 2)
	require.Equal(t, DERPForward{a, b, 128, last}, rows[0])
	require.Empty(t, c.snapshot(snap, last.Add(time.Minute)))
	c.record(old, 256, last.Add(time.Minute))
	require.Equal(t, []DERPForward{{a, b, 256, last.Add(time.Minute)}}, c.snapshot(snap, last.Add(time.Minute)))
	delete(snap.nodesByNodeKey, b)
	require.Empty(t, c.snapshot(snap, last.Add(time.Minute)))
}

func TestDERPForwardLimitAndExpiry(t *testing.T) {
	s := new(State)
	c := &s.derpForwards
	target := key.NewNode().Public()
	now := time.Now()
	var first forwardPair
	for i := range maxForwardPairs + 1 {
		var raw [32]byte
		binary.BigEndian.PutUint32(raw[:], uint32(i+1))
		p := forwardPair{key.NodePublicFromRaw32(mem.B(raw[:])), target}
		if i == 0 {
			first = p
		}
		c.record(p, 128, now.Add(-2*time.Minute))
	}
	require.Equal(t, maxForwardPairs, c.pairs.Len())
	require.False(t, c.pairs.Contains(first))
	c.record(first, 64, now)
	s.ExpireDERPForwards()
	require.Equal(t, 1, c.pairs.Len())
	require.True(t, c.pairs.Contains(first))
}

func TestDERPForwardConcurrent(t *testing.T) {
	a, b := key.NewNode().Public(), key.NewNode().Public()
	s := &State{nodeStore: new(NodeStore)}
	snap := &Snapshot{nodesByNodeKey: map[key.NodePublic]types.NodeView{
		a: (&types.Node{NodeKey: a}).View(),
		b: (&types.Node{NodeKey: b}).View(),
	}}
	s.nodeStore.data.Store(snap)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 1000 {
				s.RecordDERPForward(a, b, 128)
			}
		})
	}
	for range 100 {
		s.ExpireDERPForwards()
		_ = s.DERPForwards(snap)
	}
	wg.Wait()
	require.Zero(t, testing.AllocsPerRun(100, func() { s.RecordDERPForward(b, a, 64) }))
	s.RecordDERPForward(a, key.NewNode().Public(), 64)
	require.Equal(t, 2, s.derpForwards.pairs.Len())
	rows := s.DERPForwards(snap)
	require.Len(t, rows, 2)
	require.Equal(t, uint64(8*1000*128), rows[1].Bytes)
}
