// TODO(0.33): remove with /api/v1.

package hscontrol

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/juanfont/headscale/hscontrol/api/v1"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func peerPingNodes(t *testing.T) (*Headscale, *types.Node, *types.Node) {
	t.Helper()
	app := newFastAPIV1Harness(t).app
	user := app.state.CreateUserForTest("ping-user")
	a, b := app.state.CreateRegisteredNodeForTest(user, "a"), app.state.CreateRegisteredNodeForTest(user, "b")
	for _, n := range []*types.Node{a, b} {
		app.state.PutNodeInStoreForTest(*n)
		app.state.Connect(n.ID)
	}
	return app, a, b
}

func TestAPIV1PeerPing(t *testing.T) {
	app, a, b := peerPingNodes(t)
	path := "/api/v1/node/" + a.ID.String() + "/ping/" + b.ID.String()
	var send func(...change.Change)
	mux, _ := apiv1.Handler(apiv1.Backend{State: app.state, Cfg: app.cfg, Change: func(cs ...change.Change) { send(cs...) }})
	token, _, err := app.state.CreateAPIKey(nil)
	require.NoError(t, err)
	post := func(path string, want int) string {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		require.Equal(t, want, rec.Code, rec.Body.String())
		return rec.Body.String()
	}
	post("/api/v1/node/1/ping/1", 400)
	post("/api/v1/node/1/ping/192.0.2.3", 400)
	post("/api/v1/node/1/ping/999", 404)
	_, err = app.state.SetPolicy([]byte(fmt.Sprintf(`{"acls":[{"action":"accept","src":["%s"],"dst":["%s:443"]}]}`, a.IPv4, b.IPv4)))
	require.NoError(t, err)
	post("/api/v1/node/"+b.ID.String()+"/ping/"+a.ID.String(), 403)
	send = func(cs ...change.Change) {
		require.Len(t, cs, 1)
		require.Equal(t, a.ID, cs[0].TargetNode)
		pr := cs[0].PingRequest
		require.True(t, pr.URLIsNoise)
		require.Equal(t, "disco", pr.Types)
		require.Equal(t, *b.IPv4, pr.IP)
		u, err := url.Parse(pr.URL)
		require.NoError(t, err)
		require.Equal(t, "https", u.Scheme)
		require.Equal(t, "/machine/peer-ping-response", u.Path)
		require.NotEmpty(t, u.Query().Get("id"))
		post(path, 429)
		callback := func(machine key.MachinePublic, body string, want int) {
			t.Helper()
			ns := &noiseServer{headscale: app, machineKey: machine}
			rec := httptest.NewRecorder()
			ns.PeerPingResponseHandler(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, pr.URL, strings.NewReader(body)))
			require.Equal(t, want, rec.Code)
		}
		r := tailcfg.PingResponse{IP: pr.IP.String(), Type: tailcfg.PingDisco, NodeIP: pr.IP.String(), LatencySeconds: 0.021, Endpoint: "192.0.2.12:2222"}
		body, err := json.Marshal(r)
		require.NoError(t, err)
		callback(b.MachineKey, string(body), 404)
		callback(a.MachineKey, strings.Repeat("x", 4097), 413)
		callback(a.MachineKey, string(body)+"{}", 400)
		callback(a.MachineKey, strings.ReplaceAll(string(body), "disco", "TSMP"), 400)
		callback(a.MachineKey, strings.ReplaceAll(string(body), pr.IP.String(), "100.77.88.99"), 400)
		callback(a.MachineKey, string(body), 204)
		callback(a.MachineKey, string(body), 404)
	}
	body := post(path+"?ip=192.0.2.3&url=http://invalid.example", 200)
	require.Contains(t, body, `"path":"direct"`)
	require.NotContains(t, body, "192.0.2.12")
	post(path, 429)
}

func TestAPIV1PeerPingRevocation(t *testing.T) {
	app, a, b := peerPingNodes(t)
	mux, _ := apiv1.Handler(apiv1.Backend{State: app.state, Cfg: app.cfg, Change: func(cs ...change.Change) {
		pr := cs[0].PingRequest
		u, err := url.Parse(pr.URL)
		require.NoError(t, err)
		_, err = app.state.SetPolicy([]byte(`{"acls":[]}`))
		require.NoError(t, err)
		app.state.CompletePeerPing(u.Query().Get("id"), a.MachineKey, tailcfg.PingResponse{Type: tailcfg.PingDisco, IP: pr.IP.String(), LatencySeconds: 0.02})
	}})
	path := "/api/v1/node/" + a.ID.String() + "/ping/" + b.ID.String()
	res := callHandler(apiv1.WithLocalTrust(mux), http.MethodPost, path, nil)
	require.Equal(t, 403, res.status, string(res.body))
}

func TestAPIV1PeerPingTimeout(t *testing.T) {
	app, a, b := peerPingNodes(t)
	var id string
	mux, _ := apiv1.Handler(apiv1.Backend{State: app.state, Cfg: app.cfg, Change: func(cs ...change.Change) {
		u, err := url.Parse(cs[0].PingRequest.URL)
		require.NoError(t, err)
		id = u.Query().Get("id")
	}})
	path := "/api/v1/node/" + a.ID.String() + "/ping/" + b.ID.String()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	rec := httptest.NewRecorder()
	apiv1.WithLocalTrust(mux).ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodPost, path, nil))
	require.Equal(t, 504, rec.Code, rec.Body.String())
	require.NotEmpty(t, id)
	require.False(t, app.state.PeerPingPending(id, a.MachineKey))
}
