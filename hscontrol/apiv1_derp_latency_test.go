// TODO(0.33): remove with /api/v1.

package hscontrol

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func TestAPIV1DERPLatency(t *testing.T) {
	app := newFastAPIV1Harness(t).app
	app.state.SetDERPMap(&tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		1: {RegionID: 1, RegionCode: "one", RegionName: "First", Nodes: []*tailcfg.DERPNode{{HostName: "private.example"}}},
		2: {RegionID: 2, RegionCode: "two", RegionName: "Second"},
	}})
	node := putTestNodeInStore(t, app, app.state.CreateUserForTest("latency-user"), "latency-node")
	ns := &noiseServer{headscale: app, machineKey: node.MachineKey}
	router := app.HTTPHandler()
	secret, _, err := app.state.CreateAPIKey(nil)
	require.NoError(t, err)
	get := func(apiKey string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/derp-latency", nil)
		if apiKey != "" {
			req.Header.Set("Authorization", "Bearer "+apiKey)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	require.Equal(t, http.StatusUnauthorized, get("").Code)
	require.Equal(t, http.StatusUnauthorized, get("wrong").Code)
	report := tailcfg.MapRequest{
		Version: tailcfg.CurrentCapabilityVersion, NodeKey: node.NodeKey, DiscoKey: node.DiscoKey, OmitPeers: true,
		Hostinfo: &tailcfg.Hostinfo{Hostname: node.Hostname, NetInfo: &tailcfg.NetInfo{
			WorkingUDP: "true", WorkingIPv6: "false", MappingVariesByDestIP: "false",
			UPnP: "false", PCP: "true", PMP: "false", FirewallMode: "private-mode",
			PreferredDERP: 2, DERPLatency: map[string]float64{"1-v4": 0.01, "2-v6": 0.08},
		}},
	}
	rogue := &noiseServer{headscale: app, machineKey: key.NewMachine().Public()}
	require.Equal(t, http.StatusNotFound, pollMapRequest(t, rogue, "", report).Code)
	report.Hostinfo.OSVersion = strings.Repeat("x", types.MaxHostinfoSize)
	require.Equal(t, http.StatusRequestEntityTooLarge, pollMapRequest(t, ns, "", report).Code)
	before := get(secret)
	require.Equal(t, http.StatusOK, before.Code)
	require.NotContains(t, before.Body.String(), "receivedAt")
	require.Contains(t, before.Body.String(), node.NodeKey.String())

	report.Hostinfo.OSVersion = ""
	require.Equal(t, http.StatusOK, pollMapRequest(t, ns, "", report).Code)
	stored, ok := app.state.GetNodeByID(node.ID)
	require.True(t, ok)
	require.Zero(t, stored.Hostinfo().NetInfo().DERPLatency().Len())

	// A latency-only change has no effect on peer maps, but should be visible here.
	report.Hostinfo.NetInfo.DERPLatency["1-v4"] = 0.02
	require.Equal(t, http.StatusOK, pollMapRequest(t, ns, "", report).Code)
	resp := get(secret)
	require.Equal(t, http.StatusOK, resp.Code)
	require.Equal(t, "no-store", resp.Header().Get("Cache-Control"))
	require.NotContains(t, resp.Body.String(), "private.example")
	var body struct {
		PeerPing bool
		Nodes    []struct {
			NetInfo    map[string]bool
			NodeKey    string
			HomeDERP   int
			Latency    map[string]float64
			ReceivedAt time.Time
		}
		Regions []struct{ ID, Servers int }
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
	require.True(t, body.PeerPing)
	require.Len(t, body.Nodes, 1)
	row := body.Nodes[0]
	require.Equal(t, node.NodeKey.String(), row.NodeKey)
	require.Equal(t, 2, row.HomeDERP)
	require.Equal(t, map[string]bool{
		"WorkingUDP": true, "WorkingIPv6": false, "MappingVariesByDestIP": false,
		"UPnP": false, "PCP": true, "PMP": false,
	}, row.NetInfo)
	require.NotContains(t, resp.Body.String(), "private-mode")
	require.Equal(t, report.Hostinfo.NetInfo.DERPLatency, row.Latency)
	require.False(t, row.ReceivedAt.IsZero())
	// Connectivity-only reports may omit any check. Missing and false differ.
	report.Hostinfo.NetInfo = &tailcfg.NetInfo{WorkingUDP: "false", PreferredDERP: 1}
	require.Equal(t, http.StatusOK, pollMapRequest(t, ns, "", report).Code)
	body.Nodes = nil
	require.NoError(t, json.Unmarshal(get(secret).Body.Bytes(), &body))
	require.Len(t, body.Nodes, 1)
	require.Equal(t, map[string]bool{"WorkingUDP": false}, body.Nodes[0].NetInfo)
	require.Len(t, body.Regions, 2)
	require.Equal(t, 1, body.Regions[0].ID)
	require.Equal(t, 1, body.Regions[0].Servers)
}
