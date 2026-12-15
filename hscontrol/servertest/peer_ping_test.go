// TODO(0.33): remove with /api/v1.

package servertest_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/stretchr/testify/require"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

// Only the local pinger is simulated. The map stream, Direct's handling of
// the PingRequest, conversion to PingResponse and Noise POST are real.
type discoPinger struct{ calls atomic.Int32 }

func (p *discoPinger) Ping(_ context.Context, ip netip.Addr, typ tailcfg.PingType, size int) (*ipnstate.PingResult, error) {
	if typ != tailcfg.PingDisco || size != 0 {
		return nil, fmt.Errorf("unexpected ping %q size %d", typ, size)
	}
	r := &ipnstate.PingResult{IP: ip.String(), NodeIP: ip.String(), LatencySeconds: 0.0125}
	if p.calls.Add(1) == 1 {
		r.DERPRegionID = 1
	} else {
		r.Endpoint = "192.0.2.9:41641"
	}
	return r, nil
}

func TestPeerPingOverNoise(t *testing.T) {
	p := new(discoPinger)
	h := servertest.NewHarness(t, 2, servertest.WithDefaultClientOptions(servertest.WithPinger(p)))
	a, b := h.Client(0).Netmap().SelfNode, h.Client(1).Netmap().SelfNode
	path := fmt.Sprintf("%s/api/v1/node/%d/ping/%d", h.Server.URL, a.ID(), b.ID())
	token := h.Server.CreateAPIKey(t, nil)
	client := &http.Client{Transport: &http.Transport{DialContext: h.Server.MemNet().Dial}}
	defer client.CloseIdleConnections()
	post := func(key string, want int) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, path, nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+key)
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		require.Equal(t, want, res.StatusCode, string(body))
		if want == http.StatusOK {
			require.Equal(t, "no-store", res.Header.Get("Cache-Control"))
		}
		return body
	}
	post("wrong", http.StatusUnauthorized)
	body := post(token, http.StatusOK)
	var got struct {
		SourceID, TargetID, Path string
		LatencyMs                float64
		MeasuredAt               time.Time
	}
	require.NoError(t, json.Unmarshal(body, &got))
	require.Equal(t, fmt.Sprint(int64(a.ID())), got.SourceID)
	require.Equal(t, fmt.Sprint(int64(b.ID())), got.TargetID)
	require.Equal(t, "direct", got.Path)
	require.Equal(t, 12.5, got.LatencyMs)
	require.False(t, got.MeasuredAt.IsZero())
	require.NotContains(t, string(body), "192.0.2.9")
	require.NotContains(t, string(body), "derpRegionId")
	post(token, http.StatusTooManyRequests)
	require.EqualValues(t, 2, p.calls.Load())
}
