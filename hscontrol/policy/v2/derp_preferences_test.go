package v2

import (
	"testing"

	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

func TestDERPPreferenceValidation(t *testing.T) {
	p, err := ParsePolicy([]byte(`{"derpNodePreferences":{"12":901},"derpRegionScores":{"900":0.5,"999":2}}`))
	require.NoError(t, err)
	require.Equal(t, tailcfg.DERPRegionID(901), p.DERPNodePreferences[12])
	require.Equal(t, 0.5, p.DERPRegionScores[900])
	require.Equal(t, 2.0, p.DERPRegionScores[999])

	for _, invalid := range []string{
		`{"derpNodePreferences":{"0":901}}`,
		`{"derpNodePreferences":{"-1":901}}`,
		`{"derpNodePreferences":{"host":901}}`,
		`{"derpNodePreferences":{"001":901}}`,
		`{"derpNodePreferences":{"1":0}}`,
		`{"derpNodePreferences":{"1":9007199254740992}}`,
		`{"derpNodePreferences":{"1":"901"}}`,
		`{"derpRegionScores":{"900":0}}`,
		`{"derpRegionScores":{"900":-1}}`,
		`{"derpRegionScores":{"900":1e999}}`,
		`{"derpRegionScores":{"0":1}}`,
	} {
		_, err := ParsePolicy([]byte(invalid))
		require.Error(t, err, invalid)
	}
}
