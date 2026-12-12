package emergencyban

import (
	"fmt"
	"sync"
)

// SequenceLog is the append-only source of truth for emergency orders.
type SequenceLog struct {
	mu     sync.RWMutex
	orders []Order
}

// NewSequenceLog creates an empty sequence log.
func NewSequenceLog() *SequenceLog {
	return &SequenceLog{}
}

// Append stores an order. Sequence numbers must start at one and be contiguous.
func (l *SequenceLog) Append(order Order) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	expected := int64(len(l.orders) + 1)
	if order.Seq != expected {
		return fmt.Errorf("sequence gap: got %d, want %d", order.Seq, expected)
	}
	l.orders = append(l.orders, order)
	return nil
}

// After returns a copy of orders with sequence greater than after.
func (l *SequenceLog) After(after int64) []Order {
	l.mu.RLock()
	defer l.mu.RUnlock()
	start := max(int(after), 0)
	if start >= len(l.orders) {
		return nil
	}
	result := make([]Order, len(l.orders)-start)
	copy(result, l.orders[start:])
	return result
}

// Get returns one order by sequence.
func (l *SequenceLog) Get(sequence int64) (Order, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if sequence < 1 || int(sequence) > len(l.orders) {
		return Order{}, false
	}
	return l.orders[sequence-1], true
}

// Len returns the number of stored orders.
func (l *SequenceLog) Len() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.orders)
}
