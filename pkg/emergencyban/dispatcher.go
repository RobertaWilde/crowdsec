package emergencyban

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrNodeNotFound = errors.New("emergencyban: node not found")
	ErrNodeExists   = errors.New("emergencyban: node already registered")
	ErrClosed       = errors.New("emergencyban: dispatcher is closed")
)

// Sender delivers one ordered order to one node. Implementations must be safe
// for concurrent use across nodes; the dispatcher serializes calls per node.
type Sender interface {
	Send(ctx context.Context, nodeID string, order Order) error
}

// SenderFunc adapts a function to Sender.
type SenderFunc func(ctx context.Context, nodeID string, order Order) error

// Send implements Sender.
func (f SenderFunc) Send(ctx context.Context, nodeID string, order Order) error {
	return f(ctx, nodeID, order)
}

// Config configures a Dispatcher.
type Config struct {
	Safety *SafetyGate
	Sender Sender
	Now    func() time.Time

	// SendTimeout bounds one delivery attempt. Defaults to 2s.
	SendTimeout time.Duration
	// RetryInterval is the initial failure backoff. Defaults to 20ms.
	RetryInterval time.Duration
	// MaxRetryInterval caps exponential backoff. Defaults to 1s.
	MaxRetryInterval time.Duration
	// PollInterval controls acknowledgement polling. Defaults to 2ms.
	PollInterval time.Duration
}

func (c *Config) withDefaults() {
	if c.Safety == nil {
		c.Safety, _ = NewSafetyGate(DefaultSafetyConfig())
	}
	if c.Sender == nil {
		c.Sender = SenderFunc(func(context.Context, string, Order) error { return nil })
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.SendTimeout <= 0 {
		c.SendTimeout = 2 * time.Second
	}
	if c.RetryInterval <= 0 {
		c.RetryInterval = 20 * time.Millisecond
	}
	if c.MaxRetryInterval <= 0 {
		c.MaxRetryInterval = time.Second
	}
	if c.PollInterval <= 0 {
		c.PollInterval = 2 * time.Millisecond
	}
}

type nodeState struct {
	config NodeConfig
	wake   chan struct{}
	cancel context.CancelFunc

	ack       atomic.Int64
	online    atomic.Bool
	delivered atomic.Int64
	lastAt    atomic.Int64

	errorMu   sync.RWMutex
	lastError string

	recordsMu sync.Mutex
	records   []DeliveryRecord
}

// Dispatcher sequences emergency orders and fans them out to registered nodes.
type Dispatcher struct {
	config Config
	log    *SequenceLog

	wg        sync.WaitGroup
	closeOnce sync.Once

	mu         sync.RWMutex
	nodes      map[string]*nodeState
	requestIDs map[string]int64
	nextSeq    int64
	closed     bool
}

// NewDispatcher creates a dispatcher and its sequence log.
func NewDispatcher(config Config) *Dispatcher {
	config.withDefaults()
	return &Dispatcher{
		config:     config,
		log:        NewSequenceLog(),
		nodes:      make(map[string]*nodeState),
		requestIDs: make(map[string]int64),
	}
}

// Log exposes the append-only sequence log for pull-based catch-up.
func (d *Dispatcher) Log() *SequenceLog { return d.log }

// RegisterNode starts the per-node ordered delivery worker.
func (d *Dispatcher) RegisterNode(config NodeConfig) error {
	if config.ID == "" {
		return errors.New("node id is required")
	}
	nodeCtx, cancel := context.WithCancel(context.Background())
	state := &nodeState{
		config: config,
		wake:   make(chan struct{}, 1),
		cancel: cancel,
	}
	state.online.Store(config.Online)

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		cancel()
		return ErrClosed
	}
	if _, exists := d.nodes[config.ID]; exists {
		cancel()
		return fmt.Errorf("%w: %s", ErrNodeExists, config.ID)
	}
	d.nodes[config.ID] = state
	d.wg.Add(1)
	go d.runNode(nodeCtx, state)
	return nil
}

// SetNodeOnline changes a node's connectivity state and wakes its worker.
func (d *Dispatcher) SetNodeOnline(nodeID string, online bool) error {
	state, err := d.nodeState(nodeID)
	if err != nil {
		return err
	}
	state.online.Store(online)
	if online {
		kickNode(state)
	}
	return nil
}

// ConnectNode marks a node online and triggers catch-up.
func (d *Dispatcher) ConnectNode(nodeID string) error {
	return d.SetNodeOnline(nodeID, true)
}

// DisconnectNode marks a node offline without dropping its cursor or log.
func (d *Dispatcher) DisconnectNode(nodeID string) error {
	return d.SetNodeOnline(nodeID, false)
}

// Publish admits, sequences, stores, and fans out one emergency ban.
func (d *Dispatcher) Publish(ctx context.Context, candidate Candidate) (Order, error) {
	if err := ctx.Err(); err != nil {
		return Order{}, err
	}
	admission, err := d.config.Safety.Admit(candidate)
	if err != nil {
		return Order{}, err
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return Order{}, ErrClosed
	}
	if candidate.RequestID != "" {
		if sequence, exists := d.requestIDs[candidate.RequestID]; exists {
			order, ok := d.log.Get(sequence)
			d.mu.Unlock()
			if !ok {
				return Order{}, fmt.Errorf("request %q maps to missing sequence %d", candidate.RequestID, sequence)
			}
			return order, nil
		}
	}

	d.nextSeq++
	sequence := d.nextSeq
	now := d.config.Now()
	orderID := candidate.RequestID
	if orderID == "" {
		orderID = fmt.Sprintf("emergency-%d", sequence)
	}
	order := Order{
		Seq:       sequence,
		ID:        orderID,
		Candidate: admission.Candidate,
		IssuedAt:  now,
	}
	if err := d.log.Append(order); err != nil {
		d.nextSeq--
		d.mu.Unlock()
		return Order{}, err
	}
	if candidate.RequestID != "" {
		d.requestIDs[candidate.RequestID] = sequence
	}
	states := make([]*nodeState, 0, len(d.nodes))
	for _, state := range d.nodes {
		states = append(states, state)
	}
	d.mu.Unlock()

	for _, state := range states {
		kickNode(state)
	}
	return order, nil
}

// PublishAndWait publishes an order and waits for the named nodes to acknowledge
// it within budget. A zero budget uses DefaultPropagationBudget. With no node
// IDs it waits for every currently registered node.
func (d *Dispatcher) PublishAndWait(ctx context.Context, candidate Candidate, budget time.Duration, nodeIDs ...string) (Order, error) {
	if budget <= 0 {
		budget = DefaultPropagationBudget
	}
	order, err := d.Publish(ctx, candidate)
	if err != nil {
		return Order{}, err
	}
	waitCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	if err := d.WaitForAck(waitCtx, order.Seq, nodeIDs...); err != nil {
		return order, err
	}
	return order, nil
}

// WaitForAck waits until the named nodes have acknowledged at least sequence.
// With no node IDs it waits for every currently registered node.
func (d *Dispatcher) WaitForAck(ctx context.Context, sequence int64, nodeIDs ...string) error {
	states, err := d.nodeStates(nodeIDs)
	if err != nil {
		return err
	}
	ticker := time.NewTicker(d.config.PollInterval)
	defer ticker.Stop()

	for {
		ready := true
		for _, state := range states {
			if state.ack.Load() < sequence {
				ready = false
				break
			}
		}
		if ready {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for sequence %d acknowledgements: %w", sequence, ctx.Err())
		case <-ticker.C:
		}
	}
}

// AckNode records a pull-mode node's applied cursor.
func (d *Dispatcher) AckNode(nodeID string, sequence int64) error {
	state, err := d.nodeState(nodeID)
	if err != nil {
		return err
	}
	for {
		current := state.ack.Load()
		if sequence <= current {
			return nil
		}
		if state.ack.CompareAndSwap(current, sequence) {
			return nil
		}
	}
}

// NodeStatus returns a copy of one node's status.
func (d *Dispatcher) NodeStatus(nodeID string) (NodeStatus, error) {
	state, err := d.nodeState(nodeID)
	if err != nil {
		return NodeStatus{}, err
	}
	state.errorMu.RLock()
	lastError := state.lastError
	state.errorMu.RUnlock()

	lastAt := state.lastAt.Load()
	status := NodeStatus{
		ID:              state.config.ID,
		Endpoint:        state.config.Endpoint,
		Online:          state.online.Load(),
		AckSequence:     state.ack.Load(),
		Delivered:       state.delivered.Load(),
		Pending:         len(d.log.After(state.ack.Load())),
		LastError:       lastError,
		LastDeliveredAt: time.Unix(0, lastAt),
	}
	if lastAt == 0 {
		status.LastDeliveredAt = time.Time{}
	}
	return status, nil
}

// NodeStatuses returns statuses for all registered nodes in map iteration order.
func (d *Dispatcher) NodeStatuses() []NodeStatus {
	d.mu.RLock()
	ids := make([]string, 0, len(d.nodes))
	for id := range d.nodes {
		ids = append(ids, id)
	}
	d.mu.RUnlock()

	statuses := make([]NodeStatus, 0, len(ids))
	for _, id := range ids {
		status, err := d.NodeStatus(id)
		if err == nil {
			statuses = append(statuses, status)
		}
	}
	return statuses
}

// DeliveryRecords returns successful delivery latencies for one node.
func (d *Dispatcher) DeliveryRecords(nodeID string) ([]DeliveryRecord, error) {
	state, err := d.nodeState(nodeID)
	if err != nil {
		return nil, err
	}
	state.recordsMu.Lock()
	defer state.recordsMu.Unlock()
	result := make([]DeliveryRecord, len(state.records))
	copy(result, state.records)
	return result, nil
}

// Close stops all node workers and waits for their in-flight attempts.
func (d *Dispatcher) Close() error {
	d.closeOnce.Do(func() {
		d.mu.Lock()
		d.closed = true
		cancels := make([]context.CancelFunc, 0, len(d.nodes))
		for _, state := range d.nodes {
			cancels = append(cancels, state.cancel)
		}
		d.mu.Unlock()
		for _, cancel := range cancels {
			cancel()
		}
		d.wg.Wait()
	})
	return nil
}

func (d *Dispatcher) nodeState(nodeID string) (*nodeState, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	state, exists := d.nodes[nodeID]
	if !exists {
		return nil, fmt.Errorf("%w: %s", ErrNodeNotFound, nodeID)
	}
	return state, nil
}

func (d *Dispatcher) nodeStates(nodeIDs []string) ([]*nodeState, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if len(nodeIDs) == 0 {
		states := make([]*nodeState, 0, len(d.nodes))
		for _, state := range d.nodes {
			states = append(states, state)
		}
		return states, nil
	}
	states := make([]*nodeState, 0, len(nodeIDs))
	for _, id := range nodeIDs {
		state, exists := d.nodes[id]
		if !exists {
			return nil, fmt.Errorf("%w: %s", ErrNodeNotFound, id)
		}
		states = append(states, state)
	}
	return states, nil
}

func kickNode(state *nodeState) {
	select {
	case state.wake <- struct{}{}:
	default:
	}
}

func (d *Dispatcher) runNode(ctx context.Context, state *nodeState) {
	defer d.wg.Done()
	for {
		d.drainNode(ctx, state)
		select {
		case <-ctx.Done():
			return
		case <-state.wake:
		}
	}
}

func (d *Dispatcher) drainNode(ctx context.Context, state *nodeState) {
	for {
		if !state.online.Load() || ctx.Err() != nil {
			return
		}
		orders := d.log.After(state.ack.Load())
		if len(orders) == 0 {
			return
		}
		for i := range orders {
			order := &orders[i]
			if err := d.deliverWithRetry(ctx, state, order); err != nil {
				return
			}
			deliveredAt := d.config.Now()
			state.ack.Store(order.Seq)
			state.delivered.Add(1)
			state.lastAt.Store(deliveredAt.UnixNano())
			record := DeliveryRecord{
				NodeID:      state.config.ID,
				Sequence:    order.Seq,
				Latency:     deliveredAt.Sub(order.IssuedAt),
				DeliveredAt: deliveredAt,
			}
			state.recordsMu.Lock()
			state.records = append(state.records, record)
			state.recordsMu.Unlock()
		}
	}
}

func (d *Dispatcher) deliverWithRetry(ctx context.Context, state *nodeState, order *Order) error {
	backoff := d.config.RetryInterval
	for {
		sendCtx, cancel := context.WithTimeout(ctx, d.config.SendTimeout)
		err := d.config.Sender.Send(sendCtx, state.config.ID, *order)
		cancel()
		if err == nil {
			state.errorMu.Lock()
			state.lastError = ""
			state.errorMu.Unlock()
			return nil
		}
		state.errorMu.Lock()
		state.lastError = err.Error()
		state.errorMu.Unlock()

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		if backoff < d.config.MaxRetryInterval {
			backoff *= 2
			if backoff > d.config.MaxRetryInterval {
				backoff = d.config.MaxRetryInterval
			}
		}
	}
}
