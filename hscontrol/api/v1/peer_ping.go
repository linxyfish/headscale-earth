// TODO(0.33): remove with /api/v1.

package apiv1

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/juanfont/headscale/hscontrol/state"
	"tailscale.com/tailcfg"
)

func init() {
	registrations = append(registrations, registerPeerPing)
}

type peerPingInput struct {
	SourceID string `format:"uint64" path:"sourceId"`
	TargetID string `format:"uint64" path:"targetId"`
}

type peerPingOutput struct {
	CacheControl string `header:"Cache-Control"`
	Body         struct {
		SourceID     string               `json:"sourceId"`
		TargetID     string               `json:"targetId"`
		Path         string               `json:"path" enum:"direct,derp,peer-relay,unknown"`
		LatencyMs    float64              `json:"latencyMs"`
		DERPRegionID tailcfg.DERPRegionID `json:"derpRegionId,omitempty"`
		MeasuredAt   time.Time            `json:"measuredAt" doc:"Server receipt time of the selected successful disco response."`
	}
}

func registerPeerPing(api huma.API, b Backend) {
	huma.Register(api, huma.Operation{
		OperationID: "pingPeer",
		Method:      http.MethodPost,
		Path:        "/api/v1/node/{sourceId}/ping/{targetId}",
		Summary:     "Measure the disco path between two authorized online nodes",
		Tags:        []string{"Nodes"},
		Security:    bearerAuth,
		Errors:      []int{400, 401, 403, 404, 409, 429, 502, 503, 504},
	}, func(ctx context.Context, in *peerPingInput) (*peerPingOutput, error) {
		src, err := parseNodeID(in.SourceID)
		if err != nil {
			return nil, err
		}
		dst, err := parseNodeID(in.TargetID)
		if err != nil {
			return nil, err
		}
		sample, err := b.State.PingPeer(ctx, src, dst, b.Change)
		if err != nil {
			switch {
			case errors.Is(err, state.ErrPeerPingInvalid):
				return nil, huma.Error400BadRequest(err.Error())
			case errors.Is(err, state.ErrPeerPingDenied):
				return nil, huma.Error403Forbidden(err.Error())
			case errors.Is(err, state.ErrNodeNotFound):
				return nil, huma.Error404NotFound(err.Error())
			case errors.Is(err, state.ErrPeerPingUnavailable):
				return nil, huma.Error409Conflict(err.Error())
			case errors.Is(err, state.ErrPeerPingBusy):
				return nil, huma.Error429TooManyRequests(err.Error())
			case errors.Is(err, state.ErrPeerPingFailed):
				return nil, huma.Error502BadGateway(err.Error())
			case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
				return nil, huma.Error504GatewayTimeout("peer ping timed out")
			default:
				return nil, huma.Error503ServiceUnavailable("peer ping unavailable")
			}
		}
		out := &peerPingOutput{CacheControl: "no-store"}
		out.Body.SourceID, out.Body.TargetID = src.String(), dst.String()
		out.Body.Path, out.Body.DERPRegionID = sample.Path, sample.DERPRegionID
		out.Body.LatencyMs = float64(sample.Latency) / float64(time.Millisecond)
		out.Body.MeasuredAt = sample.MeasuredAt
		return out, nil
	})
}
