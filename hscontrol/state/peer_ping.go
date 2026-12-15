package state

import (
	"context"
	"crypto/rand"
	"errors"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/matcher"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

const (
	peerPingTimeout     = 12 * time.Second
	peerPingCooldown    = 2 * time.Second
	maxPeerPingSources  = 16
	maxPeerPingAttempts = 4
)

var (
	ErrPeerPingInvalid     = errors.New("two different nodes with usable tailnet addresses are required")
	ErrPeerPingDenied      = errors.New("peer ping denied by approval or network policy")
	ErrPeerPingUnavailable = errors.New("node offline, expired or changed during peer ping")
	ErrPeerPingBusy        = errors.New("peer ping rate limit exceeded")
	ErrPeerPingFailed      = errors.New("source node could not ping the peer")
)

// PeerPingResult excludes private endpoints, names and raw client errors.
type PeerPingResult struct {
	Path         string
	Latency      time.Duration
	DERPRegionID tailcfg.DERPRegionID
	MeasuredAt   time.Time
}

type peerPingPair struct {
	source, target types.NodeView
	ip             netip.Addr
}

// Adjacency alone is symmetric and may come from an exit route, a subnet
// or a capability grant. Require an actual IP grant in this direction on
// the destination's packet filter, using only the nodes' own addresses.
func (s *State) peerPingPair(src, dst types.NodeID) (peerPingPair, error) {
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()
	snap := s.NodeSnapshot()
	a, foundA := snap.Node(src)
	b, foundB := snap.Node(dst)
	if !foundA || !foundB {
		return peerPingPair{}, ErrNodeNotFound
	}
	if !a.Approved() || !b.Approved() || !slices.Contains(snap.peersByNode[src], dst) {
		return peerPingPair{}, ErrPeerPingDenied
	}
	if !a.Online() || !b.Online() || a.IsExpired() || b.IsExpired() || a.MachineKey().IsZero() || a.NodeKey().IsZero() || b.NodeKey().IsZero() {
		return peerPingPair{}, ErrPeerPingUnavailable
	}
	rules, err := s.FilterForNode(b)
	if err != nil {
		return peerPingPair{}, ErrPeerPingDenied
	}
	usable := false
	for _, ip := range b.IPs() {
		if !tsaddr.IsTailscaleIP(ip) || a.HasIP(ip) {
			continue
		}
		for _, origin := range a.IPs() {
			if !tsaddr.IsTailscaleIP(origin) || origin.BitLen() != ip.BitLen() {
				continue
			}
			usable = true
			for _, rule := range rules {
				if len(rule.DstPorts) == 0 {
					continue
				}
				rule.CapGrant = nil
				m := matcher.MatchFromFilterRule(rule)
				if m.SrcsContainsIPs(origin) && m.DestsContainsIP(ip) {
					return peerPingPair{a, b, ip}, nil
				}
			}
		}
	}
	if !usable {
		return peerPingPair{}, ErrPeerPingInvalid
	}
	return peerPingPair{}, ErrPeerPingDenied
}

func (p peerPingPair) sameNodes(other peerPingPair) bool {
	return p.ip == other.ip && p.source.NodeKey() == other.source.NodeKey() &&
		p.source.MachineKey() == other.source.MachineKey() && p.target.NodeKey() == other.target.NodeKey() &&
		p.target.MachineKey() == other.target.MachineKey()
}

type pendingPeerPing struct {
	pair   peerPingPair
	ctx    context.Context
	result chan PeerPingResult
}

// Active and cooling-down sources share a fixed budget. Cancelling an HTTP
// request immediately after dispatch must not bypass the cooldown.
func (pt *pingTracker) startPeerPing(src types.NodeID, now time.Time) bool {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	maps.DeleteFunc(pt.peerSources, func(_ types.NodeID, until time.Time) bool {
		return !until.IsZero() && !now.Before(until)
	})
	if _, busy := pt.peerSources[src]; busy || len(pt.peerSources) >= maxPeerPingSources {
		return false
	}
	pt.peerSources[src] = time.Time{}
	return true
}

func (pt *pingTracker) finishPeerPing(src types.NodeID) {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	pt.peerSources[src] = time.Now().Add(peerPingCooldown)
}

// PingPeer asks the source's own tailscaled to measure the path. A first
// relay reply may precede discovery of a direct UDP path. Keep the latest
// successful sample if a subsequent attempt fails within the shared budget.
func (s *State) PingPeer(ctx context.Context, src, dst types.NodeID, send func(...change.Change)) (PeerPingResult, error) {
	var last PeerPingResult
	if src == 0 || dst == 0 || src == dst {
		return last, ErrPeerPingInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, peerPingTimeout)
	defer cancel()
	callback, err := url.Parse(s.cfg.ServerURL)
	if err != nil || callback.Host == "" {
		return last, ErrPeerPingUnavailable
	}
	pair, err := s.peerPingPair(src, dst)
	if err != nil {
		return last, err
	}
	if !s.pings.startPeerPing(src, time.Now()) {
		return last, ErrPeerPingBusy
	}
	defer s.pings.finishPeerPing(src)

	for attempt := range maxPeerPingAttempts {
		if attempt > 0 {
			select {
			case <-s.pings.done:
				return PeerPingResult{}, ErrShuttingDown
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
			if err := s.checkPeerPing(pair); err != nil {
				return PeerPingResult{}, err
			}
		}
		sample, err := s.pings.pingOnce(ctx, pair, callback.Host, send)
		if err != nil {
			if last.Path == "" || !(errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrPeerPingFailed)) {
				return PeerPingResult{}, err
			}
			break
		}
		last = sample
		if sample.Path != "derp" && sample.Path != "peer-relay" {
			break
		}
	}
	if err := s.checkPeerPing(pair); err != nil {
		return PeerPingResult{}, err
	}
	return last, nil
}

func (s *State) checkPeerPing(pair peerPingPair) error {
	current, err := s.peerPingPair(pair.source.ID(), pair.target.ID())
	if err != nil {
		return err
	}
	if !pair.sameNodes(current) {
		return ErrPeerPingUnavailable
	}
	return nil
}

func (pt *pingTracker) pingOnce(ctx context.Context, pair peerPingPair, host string, send func(...change.Change)) (PeerPingResult, error) {
	id := rand.Text()
	pending := &pendingPeerPing{pair, ctx, make(chan PeerPingResult, 1)}
	pt.mu.Lock()
	select {
	case <-pt.done:
		pt.mu.Unlock()
		return PeerPingResult{}, ErrShuttingDown
	default:
	}
	pt.peers[id] = pending
	pt.mu.Unlock()
	defer func() {
		pt.mu.Lock()
		delete(pt.peers, id)
		pt.mu.Unlock()
	}()
	if err := ctx.Err(); err != nil {
		return PeerPingResult{}, err
	}
	// Noise requires an https URL even on an HTTP control server.
	callback := url.URL{Scheme: "https", Host: host, Path: "/machine/peer-ping-response", RawQuery: "id=" + id}
	send(change.PingNode(pair.source.ID(), &tailcfg.PingRequest{
		URL: callback.String(), URLIsNoise: true, Types: string(tailcfg.PingDisco), IP: pair.ip,
	}))
	select {
	case <-pt.done:
		return PeerPingResult{}, ErrShuttingDown
	case <-ctx.Done():
		return PeerPingResult{}, ctx.Err()
	case result := <-pending.result:
		if result.Path == "" {
			return PeerPingResult{}, ErrPeerPingFailed
		}
		return result, nil
	}
}

// PeerPingPending rejects unrelated Noise sessions before reading a body.
func (s *State) PeerPingPending(id string, machine key.MachinePublic) bool {
	pt := s.pings
	pt.mu.Lock()
	defer pt.mu.Unlock()
	p := pt.peers[id]
	return p != nil && p.ctx.Err() == nil && p.pair.source.MachineKey() == machine
}

// CompletePeerPing atomically consumes only a matching one-time challenge.
// The waiting caller rechecks the live node keys and ACL before using it.
func (s *State) CompletePeerPing(id string, machine key.MachinePublic, r tailcfg.PingResponse) bool {
	pt := s.pings
	pt.mu.Lock()
	defer pt.mu.Unlock()
	p := pt.peers[id]
	if p == nil || p.ctx.Err() != nil || p.pair.source.MachineKey() != machine ||
		r.Type != tailcfg.PingDisco || r.IP != p.pair.ip.String() {
		return false
	}
	if r.NodeIP != "" {
		addr, err := netip.ParseAddr(r.NodeIP)
		if err != nil || !p.pair.target.HasIP(addr) {
			return false
		}
	}
	result, ok := peerPingSample(r)
	if !ok {
		return false
	}
	delete(pt.peers, id)
	p.result <- result
	return true
}

func peerPingSample(r tailcfg.PingResponse) (PeerPingResult, bool) {
	if r.Err != "" || r.IsLocalIP {
		return PeerPingResult{}, true
	}
	if !(r.LatencySeconds >= 1e-9 && r.LatencySeconds <= peerPingTimeout.Seconds()) {
		return PeerPingResult{}, false
	}
	result := PeerPingResult{Path: "unknown", Latency: time.Duration(r.LatencySeconds * float64(time.Second)), MeasuredAt: time.Now().UTC()}
	switch {
	case r.DERPRegionID != 0:
		if !r.DERPRegionID.IsValid() || r.Endpoint != "" || r.PeerRelay != "" {
			return PeerPingResult{}, false
		}
		result.Path, result.DERPRegionID = "derp", r.DERPRegionID
	case r.PeerRelay != "":
		addr, vni, found := strings.Cut(r.PeerRelay, ":vni:")
		_, err := strconv.ParseUint(vni, 10, 32)
		if !found || err != nil || !validPeerEndpoint(addr) || r.Endpoint != "" {
			return PeerPingResult{}, false
		}
		result.Path = "peer-relay"
	case r.Endpoint != "":
		if !validPeerEndpoint(r.Endpoint) {
			return PeerPingResult{}, false
		}
		result.Path = "direct"
	}
	return result, true
}

func validPeerEndpoint(s string) bool {
	ep, err := netip.ParseAddrPort(s)
	return err == nil && ep.Port() != 0 && !ep.Addr().IsUnspecified() && ep.Addr().Zone() == ""
}
