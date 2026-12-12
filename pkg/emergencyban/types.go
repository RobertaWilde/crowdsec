package emergencyban

import (
	"time"
)

const (
	// ScopeIP is the CrowdSec IP decision scope.
	ScopeIP = "Ip"
	// ScopeIPRange is the CrowdSec CIDR/range decision scope.
	ScopeIPRange = "IpRange"
	// ScopeUsername is the CrowdSec username decision scope.
	ScopeUsername = "Username"

	DefaultPropagationBudget = 5 * time.Second

	DefaultFalseBanRateThreshold = 0.01

	DefaultBanDuration = time.Hour
)

// Evidence is one independent signal supporting an emergency ban.
type Evidence struct {
	Source string  `json:"source"`
	Weight float64 `json:"weight"`
	Count  int     `json:"count"`
}

// Candidate is a ban request before safety admission and sequence assignment.
type Candidate struct {
	RequestID  string        `json:"request_id,omitempty"`
	Scope      string        `json:"scope"`
	Value      string        `json:"value"`
	Type       string        `json:"type,omitempty"`
	Scenario   string        `json:"scenario,omitempty"`
	Reason     string        `json:"reason,omitempty"`
	Duration   time.Duration `json:"duration,omitempty"`
	Confidence float64       `json:"confidence"`
	Evidence   []Evidence    `json:"evidence,omitempty"`
	CreatedAt  time.Time     `json:"created_at,omitempty"`
}

// Order is the immutable, sequenced unit delivered to nodes.
type Order struct {
	Seq       int64     `json:"seq"`
	ID        string    `json:"id"`
	Candidate Candidate `json:"candidate"`
	IssuedAt  time.Time `json:"issued_at"`
}

// NodeConfig describes a registered enforcement node.
type NodeConfig struct {
	ID       string
	Endpoint string
	Online   bool
}

// NodeStatus is a point-in-time view of one node's delivery cursor.
type NodeStatus struct {
	ID              string    `json:"id"`
	Endpoint        string    `json:"endpoint,omitempty"`
	Online          bool      `json:"online"`
	AckSequence     int64     `json:"ack_sequence"`
	Delivered       int64     `json:"delivered"`
	Pending         int       `json:"pending"`
	LastError       string    `json:"last_error,omitempty"`
	LastDeliveredAt time.Time `json:"last_delivered_at,omitempty"`
}

// DeliveryRecord measures one successful ordered delivery to one node.
type DeliveryRecord struct {
	NodeID      string        `json:"node_id"`
	Sequence    int64         `json:"sequence"`
	Latency     time.Duration `json:"latency"`
	DeliveredAt time.Time     `json:"delivered_at"`
}
