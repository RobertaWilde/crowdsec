package emergencyban

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// MemorySender records orders per node and can inject delays or failures.
// It is the deterministic transport used by unit and acceptance tests.
type MemorySender struct {
	mu        sync.Mutex
	delivered map[string][]Order
	delays    map[string]time.Duration
	failures  map[string]int
}

// NewMemorySender creates an empty in-memory sender.
func NewMemorySender() *MemorySender {
	return &MemorySender{
		delivered: make(map[string][]Order),
		delays:    make(map[string]time.Duration),
		failures:  make(map[string]int),
	}
}

// SetDelay adds a send delay for one node.
func (s *MemorySender) SetDelay(nodeID string, delay time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delays[nodeID] = delay
}

// FailNext makes the next n Send calls for a node fail before recording.
func (s *MemorySender) FailNext(nodeID string, calls int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures[nodeID] = calls
}

// Send implements Sender.
func (s *MemorySender) Send(ctx context.Context, nodeID string, order Order) error {
	s.mu.Lock()
	delay := s.delays[nodeID]
	if remaining := s.failures[nodeID]; remaining > 0 {
		s.failures[nodeID] = remaining - 1
		s.mu.Unlock()
		return fmt.Errorf("memory sender: simulated failure for node %s seq %d", nodeID, order.Seq)
	}
	s.mu.Unlock()

	if delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.delivered[nodeID] = append(s.delivered[nodeID], order)
	return nil
}

// Orders returns a copy of orders successfully sent to one node.
func (s *MemorySender) Orders(nodeID string) []Order {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := make([]Order, len(s.delivered[nodeID]))
	copy(result, s.delivered[nodeID])
	return result
}

// BanSet is an in-memory enforcement state used by HTTP node tests and as an
// example DecisionApplier.
type BanSet struct {
	mu   sync.RWMutex
	bans map[string]Order
}

// NewBanSet creates an empty ban set.
func NewBanSet() *BanSet {
	return &BanSet{bans: make(map[string]Order)}
}

// ApplyEmergencyOrder upserts the order keyed by scope and value. Sequence
// numbers make retries idempotent at the same target.
func (b *BanSet) ApplyEmergencyOrder(_ context.Context, order Order) error {
	if order.Candidate.Scope == "" || order.Candidate.Value == "" {
		return errors.New("ban order has empty scope or value")
	}
	key := order.Candidate.Scope + "\x00" + order.Candidate.Value
	b.mu.Lock()
	defer b.mu.Unlock()
	b.bans[key] = order
	return nil
}

// Contains reports whether a scope/value is currently banned.
func (b *BanSet) Contains(scope, value string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	_, ok := b.bans[scope+"\x00"+value]
	return ok
}

// Len returns the number of distinct banned targets.
func (b *BanSet) Len() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.bans)
}
