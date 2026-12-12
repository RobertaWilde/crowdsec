package emergencyban_test

import (
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/emergencyban"
)

func strongCandidate(value string) emergencyban.Candidate {
	return emergencyban.Candidate{
		Scope:      emergencyban.ScopeIP,
		Value:      value,
		Type:       "ban",
		Scenario:   "emergency/ssh-burst",
		Duration:   time.Hour,
		Confidence: 0.999,
		Evidence: []emergencyban.Evidence{
			{Source: "failed-auth", Weight: 0.7, Count: 42},
			{Source: "recon", Weight: 0.6, Count: 8},
		},
	}
}

func testSafetyGate(t *testing.T, config emergencyban.SafetyConfig) *emergencyban.SafetyGate {
	t.Helper()
	gate, err := emergencyban.NewSafetyGate(config)
	require.NoError(t, err)
	return gate
}

func TestSafetyGateAdmit(t *testing.T) {
	t.Run("strong attack candidate admitted", func(t *testing.T) {
		gate := testSafetyGate(t, emergencyban.DefaultSafetyConfig())
		admission, err := gate.Admit(strongCandidate("203.0.113.10"))
		require.NoError(t, err)
		require.InDelta(t, 0.999, admission.AttackProbability, 1e-12)
		require.InDelta(t, 0.001, admission.FalsePositiveProbability, 1e-12)
		require.False(t, admission.Allowlisted)
	})

	t.Run("exact allowlist rejects high confidence candidate", func(t *testing.T) {
		gate := testSafetyGate(t, emergencyban.SafetyConfig{
			MaxFalseBanRate:   0.01,
			MinEvidenceCount:  2,
			MinEvidenceWeight: 1,
			Allowlist:         []string{"203.0.113.10"},
		})
		_, err := gate.Admit(strongCandidate("203.0.113.10"))
		require.ErrorIs(t, err, emergencyban.ErrUnsafeCandidate)
		var rejected *emergencyban.RejectedError
		require.ErrorAs(t, err, &rejected)
		require.Contains(t, err.Error(), `allowlist "203.0.113.10"`)
	})

	t.Run("cidr allowlist rejects contained address", func(t *testing.T) {
		gate := testSafetyGate(t, emergencyban.SafetyConfig{
			MaxFalseBanRate:   0.01,
			MinEvidenceCount:  2,
			MinEvidenceWeight: 1,
			Allowlist:         []string{"198.51.100.0/24"},
		})
		_, err := gate.Admit(strongCandidate("198.51.100.77"))
		require.ErrorIs(t, err, emergencyban.ErrUnsafeCandidate)
		require.Contains(t, err.Error(), "allowlist")
	})

	t.Run("default loopback protection", func(t *testing.T) {
		gate := testSafetyGate(t, emergencyban.DefaultSafetyConfig())
		_, err := gate.Admit(strongCandidate("127.0.0.1"))
		require.ErrorIs(t, err, emergencyban.ErrUnsafeCandidate)
	})

	t.Run("confidence below false ban threshold", func(t *testing.T) {
		gate := testSafetyGate(t, emergencyban.SafetyConfig{
			MaxFalseBanRate:   0.01,
			MinEvidenceCount:  2,
			MinEvidenceWeight: 1,
		})
		candidate := strongCandidate("203.0.113.20")
		candidate.Confidence = 0.98
		_, err := gate.Admit(candidate)
		require.ErrorIs(t, err, emergencyban.ErrUnsafeCandidate)
		require.Contains(t, err.Error(), "confidence")
	})

	t.Run("single evidence is insufficient", func(t *testing.T) {
		gate := testSafetyGate(t, emergencyban.SafetyConfig{
			MaxFalseBanRate:   0.01,
			MinEvidenceCount:  2,
			MinEvidenceWeight: 1,
		})
		candidate := strongCandidate("203.0.113.21")
		candidate.Evidence = candidate.Evidence[:1]
		_, err := gate.Admit(candidate)
		require.ErrorIs(t, err, emergencyban.ErrUnsafeCandidate)
		require.Contains(t, err.Error(), "evidence records")
	})

	t.Run("evidence weight below minimum", func(t *testing.T) {
		gate := testSafetyGate(t, emergencyban.SafetyConfig{
			MaxFalseBanRate:   0.01,
			MinEvidenceCount:  2,
			MinEvidenceWeight: 2,
		})
		candidate := strongCandidate("203.0.113.22")
		candidate.Evidence[0].Weight = 0.1
		candidate.Evidence[1].Weight = 0.1
		_, err := gate.Admit(candidate)
		require.ErrorIs(t, err, emergencyban.ErrUnsafeCandidate)
		require.Contains(t, err.Error(), "evidence weight")
	})

	t.Run("invalid ip scope value", func(t *testing.T) {
		gate := testSafetyGate(t, emergencyban.DefaultSafetyConfig())
		candidate := strongCandidate("not-an-ip")
		_, err := gate.Admit(candidate)
		require.ErrorIs(t, err, emergencyban.ErrUnsafeCandidate)
		require.Contains(t, err.Error(), "invalid Ip value")
	})

	t.Run("unsupported scope and decision type", func(t *testing.T) {
		gate := testSafetyGate(t, emergencyban.DefaultSafetyConfig())
		candidate := strongCandidate("203.0.113.23")
		candidate.Scope = "Country"
		candidate.Type = "captcha"
		_, err := gate.Admit(candidate)
		require.ErrorIs(t, err, emergencyban.ErrUnsafeCandidate)
		require.Contains(t, err.Error(), `unsupported scope "Country"`)
		require.Contains(t, err.Error(), `only supports "ban"`)
	})

	t.Run("invalid policy threshold", func(t *testing.T) {
		_, err := emergencyban.NewSafetyGate(emergencyban.SafetyConfig{MaxFalseBanRate: 1.5})
		require.Error(t, err)
	})
}

func TestEvaluateSafetyFalseBanRateBelowThreshold(t *testing.T) {
	gate := testSafetyGate(t, emergencyban.SafetyConfig{
		MaxFalseBanRate:   0.01,
		MinEvidenceCount:  2,
		MinEvidenceWeight: 1,
		Allowlist:         []string{"10.0.0.0/8"},
	})

	corpus := make([]emergencyban.LabeledCandidate, 0, 140)
	for i := 1; i <= 40; i++ {
		corpus = append(corpus, emergencyban.LabeledCandidate{
			Candidate: strongCandidate(formatTestIP(i)),
			Attack:    true,
		})
	}
	for i := 1; i <= 80; i++ {
		candidate := strongCandidate(formatTestIP(1000 + i))
		candidate.Confidence = 0.2
		candidate.Evidence = []emergencyban.Evidence{{Source: "normal-request", Weight: 0.1, Count: 1}}
		corpus = append(corpus, emergencyban.LabeledCandidate{Candidate: candidate, Attack: false})
	}
	for i := 1; i <= 10; i++ {
		corpus = append(corpus, emergencyban.LabeledCandidate{
			Candidate: strongCandidate(formatAllowlistedTestIP(i)),
			Attack:    false,
		})
	}
	for i := 1; i <= 10; i++ {
		candidate := strongCandidate(formatTestIP(2000 + i))
		candidate.Confidence = 0.98
		corpus = append(corpus, emergencyban.LabeledCandidate{Candidate: candidate, Attack: false})
	}

	report := emergencyban.EvaluateSafety(gate, corpus)
	require.Equal(t, 140, report.Samples)
	require.Equal(t, 40, report.AttackSamples)
	require.Equal(t, 100, report.NormalSamples)
	require.Equal(t, 40, report.Admitted)
	require.Zero(t, report.FalseBans)
	require.Zero(t, report.FalseBanRate)
	require.Zero(t, report.FalsePositiveRate)
	require.InDelta(t, 1.0, report.DetectionRecall, 1e-12)
	require.LessOrEqual(t, report.FalseBanRate, gate.Config().MaxFalseBanRate)
	require.True(t, report.MeetsFalseBanTarget)
}

func TestFeedbackLedgerRate(t *testing.T) {
	ledger := emergencyban.NewFeedbackLedger()
	for range 99 {
		ledger.Record(emergencyban.Feedback{OrderID: "ok", FalsePositive: false})
	}
	ledger.Record(emergencyban.Feedback{OrderID: "bad", FalsePositive: true})
	rate, reviewed, falseBans := ledger.Rate()
	require.Equal(t, 100, reviewed)
	require.Equal(t, 1, falseBans)
	require.InDelta(t, 0.01, rate, 1e-12)
}

func TestRejectedErrorIsUnsafeCandidate(t *testing.T) {
	err := &emergencyban.RejectedError{Reasons: []string{"blocked"}}
	require.ErrorIs(t, err, emergencyban.ErrUnsafeCandidate)
}

func formatTestIP(i int) string {
	return "203.0." + strconv.Itoa((i>>8)&255) + "." + strconv.Itoa(i&255)
}

func formatAllowlistedTestIP(i int) string {
	return "10." + strconv.Itoa(i) + ".0.1"
}
