// TODO(0.33): remove with /api/v1.

package apiv1

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/juanfont/headscale/hscontrol/derp"
	"tailscale.com/tailcfg"
	"tailscale.com/types/opt"
)

func init() {
	registrations = append(registrations, registerDERPLatency)
}

// Only expose connectivity checks on the authenticated management API.
// An absent result means the client did not report a boolean for that check.
type connectivity struct {
	MappingVariesByDestIP *bool `json:"MappingVariesByDestIP,omitempty"`
	WorkingIPv6           *bool `json:"WorkingIPv6,omitempty"`
	WorkingUDP            *bool `json:"WorkingUDP,omitempty"`
	UPnP                  *bool `json:"UPnP,omitempty"`
	PCP                   *bool `json:"PCP,omitempty"`
	PMP                   *bool `json:"PMP,omitempty"`
}

func reportedBool(b opt.Bool) *bool {
	v, ok := b.Get()
	if !ok {
		return nil
	}
	return &v
}

type derpLatencyNode struct {
	NetInfo             *connectivity        `json:"netInfo,omitempty"`
	Location            *mapLocation         `json:"location,omitempty"`
	NodeKey             string               `json:"nodeKey"`
	HomeDERP            tailcfg.DERPRegionID `json:"homeDerp"`
	PeerRelay           bool                 `json:"peerRelay,omitempty"`
	PeerRelayAuthorized bool                 `json:"peerRelayAuthorized,omitempty"`
	Latency             map[string]float64   `json:"latency,omitempty" doc:"Round-trip time in seconds by region and address family, e.g. 1-v4."`
	ReceivedAt          *time.Time           `json:"receivedAt,omitempty" doc:"Server receipt time of the last nonempty report."`
}

type derpLatencyRegion struct {
	Location  *mapLocation         `json:"location,omitempty"`
	ID        tailcfg.DERPRegionID `json:"id"`
	Code      string               `json:"code"`
	Name      string               `json:"name"`
	Latitude  float64              `json:"latitude"`
	Longitude float64              `json:"longitude"`
	Servers   int                  `json:"servers"`
	NoMeasure bool                 `json:"noMeasure"`
	CanPrefer bool                 `json:"canPrefer"`
}

type derpForward struct {
	SourceKey  string               `json:"sourceKey"`
	TargetKey  string               `json:"targetKey"`
	RegionID   tailcfg.DERPRegionID `json:"regionId"`
	Bytes      uint64               `json:"bytes"`
	ObservedAt time.Time            `json:"observedAt"`
}

type derpLatencyOutput struct {
	CacheControl string `header:"Cache-Control"`
	Body         struct {
		SupportsDERPPreferences bool                `json:"supportsDerpPreferences,omitempty"`
		PeerPing                bool                `json:"peerPing"`
		Forwarded               *[]derpForward      `json:"forwarded,omitempty" nullable:"false" doc:"Encrypted WireGuard data bytes written by the embedded DERP server per direction in the last minute."`
		Nodes                   []derpLatencyNode   `json:"nodes" nullable:"false"`
		Regions                 []derpLatencyRegion `json:"regions" nullable:"false"`
	}
}

func registerDERPLatency(api huma.API, b Backend) {
	huma.Register(api, huma.Operation{
		OperationID: "listDERPLatency",
		Method:      http.MethodGet,
		Path:        "/api/v1/derp-latency",
		Summary:     "List reported connectivity, DERP latency and home regions",
		Tags:        []string{"Nodes"},
		Security:    bearerAuth,
	}, func(ctx context.Context, _ *struct{}) (*derpLatencyOutput, error) {
		out := &derpLatencyOutput{CacheControl: "no-store"}
		out.Body.PeerPing = true
		out.Body.SupportsDERPPreferences = true
		geo := globeLocator()
		snap := b.State.NodeSnapshot()
		if b.Cfg != nil && b.Cfg.DERP.Server.Enabled {
			forwards := b.State.DERPForwards(snap)
			rows := make([]derpForward, 0, len(forwards))
			for _, f := range forwards {
				rows = append(rows, derpForward{
					SourceKey: f.Source.String(), TargetKey: f.Target.String(),
					RegionID: b.Cfg.DERP.Server.RegionID, Bytes: f.Bytes, ObservedAt: f.ObservedAt,
				})
			}
			out.Body.Forwarded = &rows
		}
		nodes := snap.ListNodes()
		out.Body.Nodes = make([]derpLatencyNode, 0, nodes.Len())
		for _, node := range nodes.All() {
			entry := derpLatencyNode{
				NodeKey:             node.NodeKey().String(),
				Location:            geo.device(node.Hostinfo(), node.Endpoints()),
				PeerRelayAuthorized: b.State.NodeIsRelayTarget(node),
			}
			if hi := node.Hostinfo(); hi.Valid() {
				entry.PeerRelay = hi.PeerRelay()
				if hi.NetInfo().Valid() {
					ni := hi.NetInfo()
					entry.NetInfo = &connectivity{
						MappingVariesByDestIP: reportedBool(ni.MappingVariesByDestIP()),
						WorkingIPv6:           reportedBool(ni.WorkingIPv6()),
						WorkingUDP:            reportedBool(ni.WorkingUDP()),
						UPnP:                  reportedBool(ni.UPnP()),
						PCP:                   reportedBool(ni.PCP()),
						PMP:                   reportedBool(ni.PMP()),
					}
					if home := ni.PreferredDERP(); home.IsValid() {
						entry.HomeDERP = home
					}
				}
			}
			if samples, received := b.State.DERPLatency(node); len(samples) != 0 {
				entry.Latency = samples
				entry.ReceivedAt = &received
			}
			out.Body.Nodes = append(out.Body.Nodes, entry)
		}

		out.Body.Regions = []derpLatencyRegion{}
		if dm := b.State.DERPMap(); dm.Valid() {
			dnsCtx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
			defer cancel()
			for id, region := range dm.Regions().All() {
				if !region.Valid() || !id.IsValid() {
					continue
				}
				out.Body.Regions = append(out.Body.Regions, derpLatencyRegion{
					ID: id, Code: region.RegionCode(), Name: region.RegionName(),
					Latitude: region.Latitude(), Longitude: region.Longitude(), Location: geo.relay(dnsCtx, region),
					Servers: region.Nodes().Len(), NoMeasure: region.NoMeasureNoHome(),
					CanPrefer: derp.CanPrefer(region),
				})
			}
			slices.SortFunc(out.Body.Regions, func(a, b derpLatencyRegion) int { return cmp.Compare(a.ID, b.ID) })
		}
		return out, nil
	})
}
