// TODO(0.33): remove with /api/v1.

package hscontrol

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	derpServer "github.com/juanfont/headscale/hscontrol/derp/server"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/derp"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func TestAPIV1DERPLatency(t *testing.T) {
	app := newFastAPIV1Harness(t).app
	app.state.SetDERPMap(&tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		1: {RegionID: 1, RegionCode: "one", RegionName: "First", Nodes: []*tailcfg.DERPNode{{HostName: "private.example"}}},
		2: {RegionID: 2, RegionCode: "two", RegionName: "Second"},
		3: {RegionID: 3, Nodes: []*tailcfg.DERPNode{{STUNOnly: true}}},
		4: {RegionID: 4, NoMeasureNoHome: true, Nodes: []*tailcfg.DERPNode{{}}},
		5: {RegionID: 5, Nodes: []*tailcfg.DERPNode{{STUNOnly: true}, {}}},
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
	require.NotContains(t, before.Body.String(), "forwarded")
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
		SupportsDERPPreferences bool `json:"supportsDerpPreferences"`
		PeerPing                bool
		Nodes                   []struct {
			NetInfo    map[string]bool
			NodeKey    string
			HomeDERP   int
			Latency    map[string]float64
			ReceivedAt time.Time
		}
		Regions []struct {
			ID, Servers int
			NoMeasure   bool
			CanPrefer   *bool `json:"canPrefer"`
		}
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
	require.True(t, body.PeerPing)
	require.True(t, body.SupportsDERPPreferences)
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
	require.Len(t, body.Regions, 5)
	for i, want := range []bool{true, false, false, false, true} {
		require.NotNil(t, body.Regions[i].CanPrefer)
		require.Equal(t, want, *body.Regions[i].CanPrefer)
		require.Equal(t, i == 3, body.Regions[i].NoMeasure)
	}
	require.Equal(t, 1, body.Regions[0].ID)
	require.Equal(t, 1, body.Regions[0].Servers)
}

func TestAPIV1DERPLatencyForwarded(t *testing.T) {
	app := newFastAPIV1Harness(t).app
	cfg := &app.cfg.DERP
	cfg.Server.Enabled = true
	cfg.Server.VerifyClients = false
	cfg.Server.RegionID = 901
	serverKey := key.NewNode()
	srv, err := derpServer.NewDERPServer(app.cfg.ServerURL, serverKey, cfg, app.state.RecordDERPForward)
	require.NoError(t, err)
	app.DERPServer = srv
	t.Cleanup(func() { require.NoError(t, srv.Close()) })
	router := app.HTTPHandler()
	web := httptest.NewServer(router)
	t.Cleanup(web.Close)
	secret, _, err := app.state.CreateAPIKey(nil)
	require.NoError(t, err)
	type row struct {
		SourceKey  string    `json:"sourceKey"`
		TargetKey  string    `json:"targetKey"`
		RegionID   int       `json:"regionId"`
		Bytes      int       `json:"bytes"`
		ObservedAt time.Time `json:"observedAt"`
	}
	get := func() []row {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/derp-latency", nil)
		req.Header.Set("Authorization", "Bearer "+secret)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		var body struct {
			Forwarded []row `json:"forwarded"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		require.NotNil(t, body.Forwarded, "enabled DERP must return an array: %s", rec.Body.String())
		return body.Forwarded
	}
	user := app.state.CreateUserForTest("forward-user")
	connect := func(mode string) (*derp.Client, types.NodeID) {
		t.Helper()
		private := key.NewNode()
		node := app.state.CreateNodeForTest(user, mode)
		node.NodeKey = private.Public()
		app.state.PutNodeInStoreForTest(*node)
		var conn net.Conn
		if mode == "websocket" {
			ws, _, err := websocket.Dial(t.Context(), web.URL+"/derp", &websocket.DialOptions{Subprotocols: []string{"derp"}})
			require.NoError(t, err)
			conn = websocket.NetConn(t.Context(), ws, websocket.MessageBinary)
		} else {
			var err error
			conn, err = (&net.Dialer{}).DialContext(t.Context(), "tcp", web.Listener.Addr().String())
			require.NoError(t, err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
		rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
		var opts []derp.ClientOpt
		if mode != "websocket" {
			// Fast-start coalesces HTTP and ClientInfo in a single write.
			_, err := fmt.Fprintf(rw, "GET /derp HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n")
			require.NoError(t, err)
			if mode == "fast" {
				_, err = rw.WriteString("Derp-Fast-Start: 1\r\n\r\n")
				require.NoError(t, err)
				opts = append(opts, derp.ServerPublicKey(serverKey.Public()))
			} else {
				_, err = rw.WriteString("\r\n")
				require.NoError(t, err)
				require.NoError(t, rw.Flush())
				resp, err := http.ReadResponse(rw.Reader, nil)
				require.NoError(t, err)
				require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)
				resp.Body.Close()
			}
		}
		client, err := derp.NewClient(private, conn, rw, t.Logf, opts...)
		require.NoError(t, err)
		msg, err := client.Recv()
		require.NoError(t, err)
		require.IsType(t, derp.ServerInfoMessage{}, msg)
		return client, node.ID
	}
	a, id := connect("plain")
	b, _ := connect("fast")
	c, _ := connect("websocket")
	send := func(from, to *derp.Client, typ byte, n int) {
		t.Helper()
		data := make([]byte, n)
		data[0] = typ
		require.NoError(t, from.Send(to.PublicKey(), data))
		got, err := to.Recv()
		require.NoError(t, err)
		require.Equal(t, derp.ReceivedPacket{Source: from.PublicKey(), Data: data}, got)
	}
	send(a, b, 1, 148)
	send(b, a, 4, 32)
	require.Empty(t, get())
	start := time.Now()
	send(a, b, 4, 128)
	send(a, b, 4, 64)
	send(b, a, 4, 256)
	send(a, c, 4, 80)
	// A client can finish reading just before the writer returns from Write.
	require.Eventually(t, func() bool { return len(app.state.DERPForwards(app.state.NodeSnapshot())) == 3 }, time.Second, time.Millisecond)
	got := get()
	for i := range got {
		require.False(t, got[i].ObservedAt.Before(start))
		got[i].ObservedAt = time.Time{}
	}
	require.ElementsMatch(t, []row{
		{a.PublicKey().String(), b.PublicKey().String(), 901, 192, time.Time{}},
		{b.PublicKey().String(), a.PublicKey().String(), 901, 256, time.Time{}},
		{a.PublicKey().String(), c.PublicKey().String(), 901, 80, time.Time{}},
	}, got)
	app.state.DeleteNodeFromStoreForTest(id)
	require.Empty(t, get())
}

func TestAPIV1DERPLatencyPeerRelay(t *testing.T) {
	app := newFastAPIV1Harness(t).app
	user := app.state.CreateUserForTest("relay-user")
	relayNode := app.state.CreateRegisteredNodeForTest(user, "relay-node")
	plainNode := app.state.CreateRegisteredNodeForTest(user, "plain-node")
	relayNode.User = user
	plainNode.User = user
	app.state.PutNodeInStoreForTest(*relayNode)
	app.state.PutNodeInStoreForTest(*plainNode)
	require.NoError(t, app.state.UpdatePolicyManagerUsersForTest())
	require.NoError(t, app.state.UpdatePolicyManagerNodesForTest())
	ns := &noiseServer{headscale: app, machineKey: relayNode.MachineKey}
	router := app.HTTPHandler()
	secret, _, err := app.state.CreateAPIKey(nil)
	require.NoError(t, err)

	type nodeRow struct {
		NodeKey             string `json:"nodeKey"`
		PeerRelay           bool   `json:"peerRelay"`
		PeerRelayAuthorized bool   `json:"peerRelayAuthorized"`
	}
	fetch := func() map[string]nodeRow {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/derp-latency", nil)
		req.Header.Set("Authorization", "Bearer "+secret)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		var body struct {
			Nodes []nodeRow `json:"nodes"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		out := make(map[string]nodeRow, len(body.Nodes))
		for _, n := range body.Nodes {
			out[n.NodeKey] = n
		}
		return out
	}

	// Initially neither node enables Peer Relay nor has a relay grant.
	got := fetch()
	require.False(t, got[relayNode.NodeKey.String()].PeerRelay)
	require.False(t, got[relayNode.NodeKey.String()].PeerRelayAuthorized)

	// Client enables --relay-server-port -> Hostinfo.PeerRelay becomes true.
	report := tailcfg.MapRequest{
		Version:   tailcfg.CurrentCapabilityVersion,
		NodeKey:   relayNode.NodeKey,
		DiscoKey:  relayNode.DiscoKey,
		OmitPeers: true,
		Hostinfo:  &tailcfg.Hostinfo{Hostname: relayNode.Hostname, PeerRelay: true},
	}
	require.Equal(t, http.StatusOK, pollMapRequest(t, ns, "", report).Code)
	got = fetch()
	require.True(t, got[relayNode.NodeKey.String()].PeerRelay)
	require.False(t, got[relayNode.NodeKey.String()].PeerRelayAuthorized)
	require.False(t, got[plainNode.NodeKey.String()].PeerRelay)

	// Grant tailscale.com/cap/relay to relay-user@ -> both nodes are authorized targets,
	// while only relayNode reports PeerRelay: true.
	_, err = app.state.SetPolicy([]byte(`{"grants":[{"src":["*"],"dst":["relay-user@"],"app":{"tailscale.com/cap/relay":[{}]}}]}`))
	require.NoError(t, err)
	got = fetch()
	require.True(t, got[relayNode.NodeKey.String()].PeerRelay)
	require.True(t, got[relayNode.NodeKey.String()].PeerRelayAuthorized)
	require.False(t, got[plainNode.NodeKey.String()].PeerRelay)
	require.True(t, got[plainNode.NodeKey.String()].PeerRelayAuthorized)

	// disable-relay-server nodeAttr suppresses authorization on the target node.
	_, err = app.state.SetPolicy([]byte(`{
		"grants":[{"src":["*"],"dst":["relay-user@"],"app":{"tailscale.com/cap/relay":[{}]}}],
		"nodeAttrs":[{"target":["` + relayNode.IPv4.String() + `"],"attr":["disable-relay-server"]}]
	}`))
	require.NoError(t, err)
	got = fetch()
	require.True(t, got[relayNode.NodeKey.String()].PeerRelay)
	require.False(t, got[relayNode.NodeKey.String()].PeerRelayAuthorized)
	require.True(t, got[plainNode.NodeKey.String()].PeerRelayAuthorized)
}
