package emergencyban_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/emergencyban"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/crowdsecurity/crowdsec/pkg/types"
	"github.com/crowdsecurity/go-cs-lib/ptr"
)

func TestCandidateFromDecisionAndModelRoundTrip(t *testing.T) {
	duration := "1h0m0s"
	decision := &models.Decision{
		Duration: &duration,
		Origin:   ptr.Of(types.CscliOrigin),
		Scenario: new("emergency/test"),
		Scope:    ptr.Of(emergencyban.ScopeIP),
		Type:     ptr.Of(types.DecisionTypeBan),
		Value:    new("203.0.113.9"),
	}
	evidence := strongCandidate("203.0.113.9").Evidence
	candidate, err := emergencyban.CandidateFromDecision(decision, 0.999, evidence...)
	require.NoError(t, err)

	gate := testSafetyGate(t, emergencyban.DefaultSafetyConfig())
	admission, err := gate.Admit(candidate)
	require.NoError(t, err)

	order := emergencyban.Order{Seq: 1, ID: "decision-1", Candidate: admission.Candidate, IssuedAt: time.Now()}
	roundTripped := emergencyban.ModelDecisionFromOrder(order)
	require.NotNil(t, roundTripped)
	require.Equal(t, types.DecisionTypeBan, *roundTripped.Type)
	require.Equal(t, emergencyban.ScopeIP, *roundTripped.Scope)
	require.Equal(t, "203.0.113.9", *roundTripped.Value)
	require.Equal(t, "1h0m0s", *roundTripped.Duration)
	require.Equal(t, types.CrowdSecOrigin, *roundTripped.Origin)
}

func TestCandidateFromDecisionErrors(t *testing.T) {
	t.Run("nil decision", func(t *testing.T) {
		_, err := emergencyban.CandidateFromDecision(nil, 1)
		require.Error(t, err)
	})

	t.Run("missing value", func(t *testing.T) {
		decision := &models.Decision{Scope: ptr.Of(emergencyban.ScopeIP)}
		_, err := emergencyban.CandidateFromDecision(decision, 1)
		require.Error(t, err)
	})

	t.Run("invalid duration", func(t *testing.T) {
		badDuration := "not-a-duration"
		decision := &models.Decision{
			Duration: &badDuration,
			Scope:    ptr.Of(emergencyban.ScopeIP),
			Value:    new("203.0.113.1"),
		}
		_, err := emergencyban.CandidateFromDecision(decision, 1)
		require.Error(t, err)
	})
}
