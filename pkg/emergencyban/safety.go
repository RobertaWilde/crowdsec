package emergencyban

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/types"
)

var ErrUnsafeCandidate = errors.New("emergencyban: candidate failed safety admission")

// SafetyConfig controls the fast-path false-positive gate.
type SafetyConfig struct {
	// MaxFalseBanRate is the largest estimated probability that an admitted
	// candidate is a normal user. It must be in (0, 1).
	MaxFalseBanRate float64
	// MinConfidence is the detector confidence floor. Zero derives it from
	// MaxFalseBanRate as 1-MaxFalseBanRate.
	MinConfidence float64
	// MinEvidenceCount is the minimum number of evidence records.
	MinEvidenceCount int
	// MinEvidenceWeight is the minimum sum of evidence weights.
	MinEvidenceWeight float64
	// Allowlist contains exact values, IPs, or CIDRs that must never be banned.
	Allowlist []string
}

// DefaultSafetyConfig returns the conservative emergency policy: at most 1%
// estimated false-ban probability, at least two evidence records.
func DefaultSafetyConfig() SafetyConfig {
	return SafetyConfig{
		MaxFalseBanRate:   DefaultFalseBanRateThreshold,
		MinEvidenceCount:  2,
		MinEvidenceWeight: 1,
		Allowlist:         []string{"127.0.0.0/8", "::1/128"},
	}
}

// RejectedError explains why a candidate was not sequenced.
type RejectedError struct {
	Reasons []string
}

func (e *RejectedError) Error() string {
	return fmt.Sprintf("%s: %s", ErrUnsafeCandidate, strings.Join(e.Reasons, "; "))
}

func (*RejectedError) Unwrap() error { return ErrUnsafeCandidate }

// Admission is the normalized candidate plus the risk values used by the gate.
type Admission struct {
	Candidate                Candidate
	AttackProbability        float64
	FalsePositiveProbability float64
	RequiredConfidence       float64
	Allowlisted              bool
	AllowlistMatch           string
}

type allowEntry struct {
	exact   string
	network *net.IPNet
}

// Allowlist matches exact decision values and IP/CIDR entries.
type Allowlist struct {
	entries []allowEntry
}

// NewAllowlist parses allowlist entries.
func NewAllowlist(values []string) (*Allowlist, error) {
	result := &Allowlist{entries: make([]allowEntry, 0, len(values))}
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		entry := allowEntry{exact: value}
		if strings.Contains(value, "/") {
			_, network, err := net.ParseCIDR(value)
			if err != nil {
				return nil, fmt.Errorf("parse allowlist CIDR %q: %w", value, err)
			}
			entry.network = network
		} else if ip := net.ParseIP(value); ip != nil {
			entry.network = &net.IPNet{IP: ip, Mask: net.CIDRMask(ipToBits(ip), ipToBits(ip))}
		}
		result.entries = append(result.entries, entry)
	}
	return result, nil
}

func ipToBits(ip net.IP) int {
	if ip.To4() != nil {
		return 32
	}
	return 128
}

// Contains reports whether a decision scope/value is protected.
func (a *Allowlist) Contains(scope, value string) (bool, string) {
	if a == nil {
		return false, ""
	}
	trimmed := strings.TrimSpace(value)
	for _, entry := range a.entries {
		if entry.exact == trimmed {
			return true, entry.exact
		}
		if entry.network == nil {
			continue
		}
		if ip := net.ParseIP(trimmed); ip != nil {
			if entry.network.Contains(ip) {
				return true, entry.exact
			}
			continue
		}
		if _, candidateNetwork, err := net.ParseCIDR(trimmed); err == nil {
			if networkContainsNetwork(entry.network, candidateNetwork) {
				return true, entry.exact
			}
		}
	}
	return false, ""
}

func networkContainsNetwork(outer, inner *net.IPNet) bool {
	outerOnes, outerBits := outer.Mask.Size()
	innerOnes, innerBits := inner.Mask.Size()
	if outerBits != innerBits || innerOnes < outerOnes {
		return false
	}
	return outer.Contains(inner.IP)
}

// SafetyGate applies the emergency false-positive policy.
type SafetyGate struct {
	config    SafetyConfig
	allowlist *Allowlist
}

// NewSafetyGate validates configuration and builds the matcher.
func NewSafetyGate(config SafetyConfig) (*SafetyGate, error) {
	if config.MaxFalseBanRate <= 0 || config.MaxFalseBanRate >= 1 {
		return nil, fmt.Errorf("MaxFalseBanRate must be in (0,1), got %v", config.MaxFalseBanRate)
	}
	if config.MinEvidenceCount < 0 {
		return nil, errors.New("MinEvidenceCount must not be negative")
	}
	if config.MinEvidenceWeight < 0 {
		return nil, errors.New("MinEvidenceWeight must not be negative")
	}
	requiredConfidence := 1 - config.MaxFalseBanRate
	if config.MinConfidence == 0 {
		config.MinConfidence = requiredConfidence
	}
	if config.MinConfidence < 0 || config.MinConfidence > 1 {
		return nil, fmt.Errorf("MinConfidence must be in [0,1], got %v", config.MinConfidence)
	}
	if config.MinConfidence < requiredConfidence {
		config.MinConfidence = requiredConfidence
	}
	allowlist, err := NewAllowlist(config.Allowlist)
	if err != nil {
		return nil, err
	}
	return &SafetyGate{config: config, allowlist: allowlist}, nil
}

// Config returns the normalized policy.
func (g *SafetyGate) Config() SafetyConfig { return g.config }

// Admit normalizes and checks a candidate. It returns a RejectedError (wrapping
// ErrUnsafeCandidate) when the fast path must not issue the ban.
func (g *SafetyGate) Admit(input Candidate) (Admission, error) {
	candidate := input
	candidate.Scope = strings.TrimSpace(candidate.Scope)
	candidate.Value = strings.TrimSpace(candidate.Value)
	candidate.Scenario = strings.TrimSpace(candidate.Scenario)
	candidate.Reason = strings.TrimSpace(candidate.Reason)
	if candidate.Type == "" {
		candidate.Type = types.DecisionTypeBan
	}
	if candidate.Duration == 0 {
		candidate.Duration = DefaultBanDuration
	}
	if candidate.CreatedAt.IsZero() {
		candidate.CreatedAt = time.Now()
	}

	admission := Admission{Candidate: candidate, RequiredConfidence: g.config.MinConfidence}
	var reasons []string

	switch candidate.Scope {
	case ScopeIP, ScopeIPRange:
		if net.ParseIP(candidate.Value) == nil {
			if _, _, err := net.ParseCIDR(candidate.Value); err != nil {
				reasons = append(reasons, fmt.Sprintf("invalid %s value %q", candidate.Scope, candidate.Value))
			}
		}
	case ScopeUsername:
		if candidate.Value == "" {
			reasons = append(reasons, "username value is empty")
		}
	default:
		reasons = append(reasons, fmt.Sprintf("unsupported scope %q", candidate.Scope))
	}

	if candidate.Type != types.DecisionTypeBan {
		reasons = append(reasons, fmt.Sprintf("emergency dispatch only supports %q decisions, got %q", types.DecisionTypeBan, candidate.Type))
	}
	if candidate.Duration <= 0 {
		reasons = append(reasons, "duration must be positive")
	}
	if candidate.Confidence < 0 || candidate.Confidence > 1 {
		reasons = append(reasons, fmt.Sprintf("confidence must be in [0,1], got %v", candidate.Confidence))
	} else {
		admission.AttackProbability = candidate.Confidence
		admission.FalsePositiveProbability = 1 - candidate.Confidence
		if candidate.Confidence < g.config.MinConfidence {
			reasons = append(reasons, fmt.Sprintf("confidence %.4f below required %.4f", candidate.Confidence, g.config.MinConfidence))
		}
		if admission.FalsePositiveProbability > g.config.MaxFalseBanRate {
			reasons = append(reasons, fmt.Sprintf("estimated false-ban rate %.4f exceeds threshold %.4f", admission.FalsePositiveProbability, g.config.MaxFalseBanRate))
		}
	}

	weight := 0.0
	for _, evidence := range candidate.Evidence {
		if evidence.Weight < 0 || evidence.Weight > 1 {
			reasons = append(reasons, fmt.Sprintf("evidence weight for %q must be in [0,1]", evidence.Source))
		}
		weight += evidence.Weight
	}
	if len(candidate.Evidence) < g.config.MinEvidenceCount {
		reasons = append(reasons, fmt.Sprintf("need at least %d evidence records, got %d", g.config.MinEvidenceCount, len(candidate.Evidence)))
	}
	if weight < g.config.MinEvidenceWeight {
		reasons = append(reasons, fmt.Sprintf("evidence weight %.3f below required %.3f", weight, g.config.MinEvidenceWeight))
	}

	if allowed, match := g.allowlist.Contains(candidate.Scope, candidate.Value); allowed {
		admission.Allowlisted = true
		admission.AllowlistMatch = match
		reasons = append(reasons, fmt.Sprintf("value matches allowlist %q", match))
	}

	if len(reasons) > 0 {
		return Admission{}, &RejectedError{Reasons: reasons}
	}
	admission.Candidate = candidate
	return admission, nil
}

// LabeledCandidate pairs a candidate with ground truth for quality checks.
type LabeledCandidate struct {
	Candidate Candidate
	// Attack is true for a confirmed attacker and false for a normal user.
	Attack bool
}

// QualityReport is the measured safety outcome on a labeled corpus.
type QualityReport struct {
	Samples             int     `json:"samples"`
	AttackSamples       int     `json:"attack_samples"`
	NormalSamples       int     `json:"normal_samples"`
	Admitted            int     `json:"admitted"`
	FalseBans           int     `json:"false_bans"`
	MissedAttacks       int     `json:"missed_attacks"`
	FalseBanRate        float64 `json:"false_ban_rate"`
	FalsePositiveRate   float64 `json:"false_positive_rate"`
	DetectionRecall     float64 `json:"detection_recall"`
	Threshold           float64 `json:"threshold"`
	MeetsFalseBanTarget bool    `json:"meets_false_ban_target"`
}

// EvaluateSafety runs the gate over labeled samples. FalseBanRate is false
// bans divided by admitted bans; FalsePositiveRate is blocked normal users
// divided by all normal samples.
func EvaluateSafety(gate *SafetyGate, corpus []LabeledCandidate) QualityReport {
	report := QualityReport{Threshold: gate.config.MaxFalseBanRate}
	for i := range corpus {
		sample := &corpus[i]
		report.Samples++
		if sample.Attack {
			report.AttackSamples++
		} else {
			report.NormalSamples++
		}
		_, err := gate.Admit(sample.Candidate)
		admitted := err == nil
		if admitted {
			report.Admitted++
		}
		if admitted && !sample.Attack {
			report.FalseBans++
		}
		if !admitted && sample.Attack {
			report.MissedAttacks++
		}
	}
	if report.Admitted > 0 {
		report.FalseBanRate = float64(report.FalseBans) / float64(report.Admitted)
	}
	if report.NormalSamples > 0 {
		report.FalsePositiveRate = float64(report.FalseBans) / float64(report.NormalSamples)
	}
	if report.AttackSamples > 0 {
		report.DetectionRecall = float64(report.AttackSamples-report.MissedAttacks) / float64(report.AttackSamples)
	}
	report.MeetsFalseBanTarget = report.FalseBanRate <= report.Threshold
	return report
}

// Feedback is post-hoc ground truth for an issued emergency order.
type Feedback struct {
	OrderID       string    `json:"order_id"`
	Value         string    `json:"value"`
	FalsePositive bool      `json:"false_positive"`
	RecordedAt    time.Time `json:"recorded_at"`
}

// FeedbackLedger keeps review outcomes used to observe the real false-ban rate.
type FeedbackLedger struct {
	mu       sync.RWMutex
	feedback []Feedback
}

// NewFeedbackLedger creates an empty ledger.
func NewFeedbackLedger() *FeedbackLedger { return &FeedbackLedger{} }

// Record appends one feedback outcome.
func (l *FeedbackLedger) Record(feedback Feedback) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if feedback.RecordedAt.IsZero() {
		feedback.RecordedAt = time.Now()
	}
	l.feedback = append(l.feedback, feedback)
}

// Rate returns false bans, reviewed count, and the false-ban ratio.
func (l *FeedbackLedger) Rate() (rate float64, reviewed int, falseBans int) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, item := range l.feedback {
		reviewed++
		if item.FalsePositive {
			falseBans++
		}
	}
	if reviewed > 0 {
		rate = float64(falseBans) / float64(reviewed)
	}
	return rate, reviewed, falseBans
}
