package servertest_test

import (
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/netmap"
)

// TestPolicyDERPMapReachesClient pins that a policy derpMap changes the map
// clients get, on a policy write that changes nothing else and on a DERP
// map refresh, as on SaaS (nodeattrs-derpmap-* captures).
func TestPolicyDERPMapReachesClient(t *testing.T) {
	srv := servertest.NewServer(t)
	client := servertest.NewClient(t, srv, "node", servertest.WithUser(srv.CreateUser(t, "derp")))

	waitRegions := func(desc string, want ...tailcfg.DERPRegionID) {
		t.Helper()

		client.WaitForCondition(t, desc, 10*time.Second, func(nm *netmap.NetworkMap) bool {
			return nm.DERPMap != nil &&
				slices.Equal(slices.Sorted(maps.Keys(nm.DERPMap.Regions)), want)
		})
	}

	setPolicy := func(pol string) {
		t.Helper()

		_, changes, err := srv.State().UpdatePolicy([]byte(pol))
		require.NoError(t, err)
		srv.App.Change(changes...)
	}

	const region901 = `"901": {"RegionID": 901, "RegionCode": "custom", "Nodes": [
		{"Name": "901a", "RegionID": 901, "HostName": "127.0.0.1", "DERPPort": -1}]}`

	waitRegions("configured map", 900)

	setPolicy(`{"derpMap": {"Regions": {` + region901 + `}}}`)
	waitRegions("policy region added", 900, 901)

	setPolicy(`{"derpMap": {"OmitDefaultRegions": true, "Regions": {` + region901 + `}}}`)
	waitRegions("configured regions omitted", 901)

	// A refresh of the configured map keeps the policy applied.
	srv.State().SetDERPMap(&tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		902: {RegionID: 902, Nodes: []*tailcfg.DERPNode{{Name: "902a", RegionID: 902, DERPPort: -1}}},
	}})
	srv.App.Change(change.DERPMap())

	setPolicy(`{"derpMap": {"Regions": {` + region901 + `}}}`)
	waitRegions("refreshed map with policy region", 901, 902)

	setPolicy(`{}`)
	waitRegions("policy derpMap removed", 902)
}

// A preference-only policy edit must reach running clients, including when
// dropping the last score. Keep both streams open throughout the edits.
func TestDERPNodePreferencesReachClients(t *testing.T) {
	srv := servertest.NewServer(t)
	user := srv.CreateUser(t, "derp")
	a := servertest.NewClient(t, srv, "first", servertest.WithUser(user))
	b := servertest.NewClient(t, srv, "second", servertest.WithUser(user))
	id := findNodeID(t, srv, "first")

	set := func(fields string) {
		t.Helper()
		pol := `{"derpMap":{"Regions":{"901":{"RegionID":901,"RegionCode":"second","Nodes":[
			{"Name":"901a","RegionID":901,"HostName":"127.0.0.1","DERPPort":-1}]}}}` + fields + `}`
		_, changes, err := srv.State().UpdatePolicy([]byte(pol))
		require.NoError(t, err)
		srv.App.Change(changes...)
	}
	wait := func(c *servertest.TestClient, desc string, scores map[tailcfg.DERPRegionID]float64) {
		t.Helper()
		c.WaitForCondition(t, desc, 10*time.Second, func(nm *netmap.NetworkMap) bool {
			dm := nm.DERPMap
			return dm != nil && dm.Regions[900] != nil && dm.Regions[901] != nil &&
				dm.HomeParams != nil && maps.Equal(dm.HomeParams.RegionScore, scores)
		})
	}

	const scores = `,"derpRegionScores":{"900":0.5}`
	prefer := func(region int) string {
		return fmt.Sprintf(`,"derpNodePreferences":{"%d":%d}`, id, region)
	}
	set(scores + prefer(901))
	wait(a, "preferred policy region", map[tailcfg.DERPRegionID]float64{900: 0.5, 901: 0.005})
	wait(b, "automatic client", map[tailcfg.DERPRegionID]float64{900: 0.5})
	set(scores + prefer(900))
	wait(a, "preference changed", map[tailcfg.DERPRegionID]float64{900: 0.01})
	set(scores)
	wait(a, "preference removed", map[tailcfg.DERPRegionID]float64{900: 0.5})
	set(prefer(901))
	wait(a, "only preference", map[tailcfg.DERPRegionID]float64{901: 0.01})
	wait(b, "global score reset", map[tailcfg.DERPRegionID]float64{900: 1})
	set("")
	wait(a, "automatic without global scores", map[tailcfg.DERPRegionID]float64{900: 1})
}
