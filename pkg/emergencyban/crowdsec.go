package emergencyban

import (
	"errors"
	"fmt"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/crowdsecurity/crowdsec/pkg/types"
)

// CandidateFromDecision converts a generated LAPI/CAPI decision into an
// emergency candidate. Confidence and evidence are not present in
// models.Decision, so callers supplying an emergency trigger must provide them.
func CandidateFromDecision(decision *models.Decision, confidence float64, evidence ...Evidence) (Candidate, error) {
	if decision == nil {
		return Candidate{}, errors.New("decision is nil")
	}
	if decision.Scope == nil || *decision.Scope == "" {
		return Candidate{}, errors.New("decision scope is empty")
	}
	if decision.Value == nil || *decision.Value == "" {
		return Candidate{}, errors.New("decision value is empty")
	}
	candidate := Candidate{
		Scope:      *decision.Scope,
		Value:      *decision.Value,
		Confidence: confidence,
		Evidence:   append([]Evidence(nil), evidence...),
	}
	if decision.Type != nil {
		candidate.Type = *decision.Type
	}
	if decision.Scenario != nil {
		candidate.Scenario = *decision.Scenario
	}
	if decision.Duration != nil && *decision.Duration != "" {
		duration, err := time.ParseDuration(*decision.Duration)
		if err != nil {
			return Candidate{}, fmt.Errorf("parse decision duration %q: %w", *decision.Duration, err)
		}
		candidate.Duration = duration
	}
	return candidate, nil
}

// ModelDecisionFromOrder converts an admitted order back to the LAPI payload
// shape used by CrowdSec decision APIs.
func ModelDecisionFromOrder(order Order) *models.Decision {
	scope := order.Candidate.Scope
	value := order.Candidate.Value
	decisionType := order.Candidate.Type
	if decisionType == "" {
		decisionType = types.DecisionTypeBan
	}
	scenario := order.Candidate.Scenario
	if scenario == "" {
		scenario = "emergency/network-wide-ban"
	}
	origin := types.CrowdSecOrigin
	duration := order.Candidate.Duration.String()
	return &models.Decision{
		Duration: &duration,
		Origin:   &origin,
		Scenario: &scenario,
		Scope:    &scope,
		Type:     &decisionType,
		Value:    &value,
	}
}
