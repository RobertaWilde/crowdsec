package emergencyban_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/emergencyban"
)

func newTestDispatcher(t *testing.T, sender emergencyban.Sender) *emergencyban.Dispatcher {
	t.Helper()
	gate, err := emergencyban.NewSafetyGate(emergencyban.SafetyConfig{
		MaxFalseBanRate:   emergencyban.DefaultFalseBanRateThreshold,
		MinEvidenceCount:  2,
		MinEvidenceWeight: 1,
		Allowlist:         nil,
	})
	require.NoError(t, err)
	dispatcher := emergencyban.NewDispatcher(emergencyban.Config{
		Safety:           gate,
		Sender:           sender,
		SendTimeout:      2 * time.Second,
		RetryInterval:    time.Millisecond,
		MaxRetryInterval: 10 * time.Millisecond,
		PollInterval:     time.Millisecond,
	})
	t.Cleanup(func() { require.NoError(t, dispatcher.Close()) })
	return dispatcher
}

func testIP(i int) string {
	return fmt.Sprintf("10.%d.%d.%d", (i>>16)&255, (i>>8)&255, i&255)
}

func testCandidate(i int) emergencyban.Candidate {
	return emergencyban.Candidate{
		Scope:      emergencyban.ScopeIP,
		Value:      testIP(i),
		Type:       "ban",
		Scenario:   "emergency/automated",
		Duration:   time.Hour,
		Confidence: 0.999,
		Evidence: []emergencyban.Evidence{
			{Source: "auth-failure", Weight: 0.7, Count: 20 + i%10},
			{Source: "scan", Weight: 0.6, Count: 3},
		},
	}
}

func registerNodes(t *testing.T, dispatcher *emergencyban.Dispatcher, ids ...string) {
	t.Helper()
	for _, id := range ids {
		require.NoError(t, dispatcher.RegisterNode(emergencyban.NodeConfig{ID: id, Online: true}))
	}
}

func TestEmergencyPropagationWithinFiveSeconds(t *testing.T) {
	sender := emergencyban.NewMemorySender()
	dispatcher := newTestDispatcher(t, sender)
	nodeIDs := []string{"node-1", "node-2", "node-3", "node-4", "node-5", "node-6", "node-7", "node-8"}
	registerNodes(t, dispatcher, nodeIDs...)

	ctx, cancel := context.WithTimeout(t.Context(), emergencyban.DefaultPropagationBudget)
	defer cancel()

	started := time.Now()
	var lastOrder emergencyban.Order
	for i := range 100 {
		order, err := dispatcher.Publish(t.Context(), testCandidate(i))
		require.NoError(t, err)
		lastOrder = order
	}
	require.Equal(t, int64(100), lastOrder.Seq)
	require.NoError(t, dispatcher.WaitForAck(ctx, lastOrder.Seq, nodeIDs...))
	elapsed := time.Since(started)
	t.Logf("100 emergencies to %d nodes completed in %s", len(nodeIDs), elapsed)
	require.Less(t, elapsed, emergencyban.DefaultPropagationBudget)
	require.Equal(t, 100, dispatcher.Log().Len())

	for _, nodeID := range nodeIDs {
		orders := sender.Orders(nodeID)
		require.Len(t, orders, 100, nodeID)
		for i, order := range orders {
			require.Equal(t, int64(i+1), order.Seq, nodeID)
			require.Equal(t, testIP(i), order.Candidate.Value, nodeID)
		}

		records, err := dispatcher.DeliveryRecords(nodeID)
		require.NoError(t, err)
		require.Len(t, records, 100)
		var maxLatency time.Duration
		for _, record := range records {
			if record.Latency > maxLatency {
				maxLatency = record.Latency
			}
			require.Less(t, record.Latency, emergencyban.DefaultPropagationBudget,
				"node %s seq %d latency %s", nodeID, record.Sequence, record.Latency)
		}
		t.Logf("node %s max order latency %s", nodeID, maxLatency)

		status, err := dispatcher.NodeStatus(nodeID)
		require.NoError(t, err)
		require.True(t, status.Online)
		require.Equal(t, int64(100), status.AckSequence)
		require.Zero(t, status.Pending)
	}
}

func TestConcurrentPublishHasNoRaceAndContiguousSequence(t *testing.T) {
	sender := emergencyban.NewMemorySender()
	dispatcher := newTestDispatcher(t, sender)
	nodeIDs := []string{"race-node-1", "race-node-2", "race-node-3", "race-node-4"}
	registerNodes(t, dispatcher, nodeIDs...)

	const goroutines = 64
	const perGoroutine = 25
	const total = goroutines * perGoroutine

	var wg sync.WaitGroup
	errCh := make(chan error, goroutines)
	for goroutine := range goroutines {
		wg.Add(1)
		go func(goroutine int) {
			defer wg.Done()
			for iteration := range perGoroutine {
				index := goroutine*perGoroutine + iteration
				if _, err := dispatcher.Publish(t.Context(), testCandidate(index)); err != nil {
					errCh <- err
					return
				}
			}
		}(goroutine)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	require.NoError(t, dispatcher.WaitForAck(ctx, int64(total), nodeIDs...))

	logOrders := dispatcher.Log().After(0)
	require.Len(t, logOrders, total)
	for i, order := range logOrders {
		require.Equal(t, int64(i+1), order.Seq)
	}

	for _, nodeID := range nodeIDs {
		orders := sender.Orders(nodeID)
		require.Len(t, orders, total)
		for i, order := range orders {
			require.Equal(t, int64(i+1), order.Seq)
		}
	}
}

func TestOfflineNodeCatchesUpAfterReconnect(t *testing.T) {
	sender := emergencyban.NewMemorySender()
	dispatcher := newTestDispatcher(t, sender)
	require.NoError(t, dispatcher.RegisterNode(emergencyban.NodeConfig{ID: "online-node", Online: true}))
	require.NoError(t, dispatcher.RegisterNode(emergencyban.NodeConfig{ID: "offline-node", Online: false}))

	for i := range 5 {
		_, err := dispatcher.Publish(t.Context(), testCandidate(i))
		require.NoError(t, err)
	}
	onlineCtx, onlineCancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer onlineCancel()
	require.NoError(t, dispatcher.WaitForAck(onlineCtx, 5, "online-node"))
	require.Empty(t, sender.Orders("offline-node"))
	onlineOrders := sender.Orders("online-node")
	require.Len(t, onlineOrders, 5)

	require.NoError(t, dispatcher.ConnectNode("offline-node"))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, dispatcher.WaitForAck(ctx, 5, "offline-node"))

	offlineOrders := sender.Orders("offline-node")
	require.Len(t, offlineOrders, 5)
	for i, order := range offlineOrders {
		require.Equal(t, int64(i+1), order.Seq)
		require.Equal(t, testIP(i), order.Candidate.Value)
	}

	status, err := dispatcher.NodeStatus("offline-node")
	require.NoError(t, err)
	require.True(t, status.Online)
	require.Equal(t, int64(5), status.AckSequence)
	require.Zero(t, status.Pending)
}

func TestFailedDeliveryRetriesInOrder(t *testing.T) {
	sender := emergencyban.NewMemorySender()
	sender.FailNext("flaky-node", 3)
	dispatcher := newTestDispatcher(t, sender)
	registerNodes(t, dispatcher, "flaky-node")

	for i := range 2 {
		_, err := dispatcher.Publish(t.Context(), testCandidate(100+i))
		require.NoError(t, err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, dispatcher.WaitForAck(ctx, 2, "flaky-node"))
	orders := sender.Orders("flaky-node")
	require.Len(t, orders, 2)
	require.Equal(t, int64(1), orders[0].Seq)
	require.Equal(t, int64(2), orders[1].Seq)

	status, err := dispatcher.NodeStatus("flaky-node")
	require.NoError(t, err)
	require.Empty(t, status.LastError)
}

func TestRequestIDDeduplicatesConcurrentPublishes(t *testing.T) {
	sender := emergencyban.NewMemorySender()
	dispatcher := newTestDispatcher(t, sender)
	registerNodes(t, dispatcher, "dedup-node")

	const callers = 24
	var wg sync.WaitGroup
	errCh := make(chan error, callers)
	sequences := make(chan int64, callers)
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			candidate := testCandidate(0)
			candidate.RequestID = "same-emergency-request"
			order, err := dispatcher.Publish(t.Context(), candidate)
			if err != nil {
				errCh <- err
				return
			}
			sequences <- order.Seq
		}()
	}
	wg.Wait()
	close(errCh)
	close(sequences)
	for err := range errCh {
		require.NoError(t, err)
	}
	for sequence := range sequences {
		require.Equal(t, int64(1), sequence)
	}
	require.Len(t, dispatcher.Log().After(0), 1)
	require.Len(t, sender.Orders("dedup-node"), 1)
}

func TestDispatcherNodeLifecycleErrors(t *testing.T) {
	dispatcher := newTestDispatcher(t, emergencyban.NewMemorySender())
	err := dispatcher.WaitForAck(t.Context(), 1, "missing-node")
	require.ErrorIs(t, err, emergencyban.ErrNodeNotFound)

	require.NoError(t, dispatcher.RegisterNode(emergencyban.NodeConfig{ID: "node"}))
	err = dispatcher.RegisterNode(emergencyban.NodeConfig{ID: "node"})
	require.ErrorIs(t, err, emergencyban.ErrNodeExists)

	require.NoError(t, dispatcher.Close())
	err = dispatcher.RegisterNode(emergencyban.NodeConfig{ID: "after-close"})
	require.ErrorIs(t, err, emergencyban.ErrClosed)
}

func TestPublishAndWaitAcknowledgesWithinBudget(t *testing.T) {
	sender := emergencyban.NewMemorySender()
	dispatcher := newTestDispatcher(t, sender)
	registerNodes(t, dispatcher, "wait-node")

	order, err := dispatcher.PublishAndWait(
		t.Context(),
		testCandidate(0),
		emergencyban.DefaultPropagationBudget,
		"wait-node",
	)
	require.NoError(t, err)
	require.Equal(t, int64(1), order.Seq)
	require.Len(t, sender.Orders("wait-node"), 1)
}
