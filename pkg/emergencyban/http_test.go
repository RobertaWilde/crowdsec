package emergencyban_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/emergencyban"
)

type failingApplier struct{}

func (failingApplier) ApplyEmergencyOrder(context.Context, emergencyban.Order) error {
	return context.DeadlineExceeded
}

func TestHTTPSenderAndHandlerRoundTrip(t *testing.T) {
	banSet := emergencyban.NewBanSet()
	server := httptest.NewServer(emergencyban.NewHTTPHandler(banSet))
	t.Cleanup(server.Close)

	sender := emergencyban.NewHTTPSender(map[string]string{"http-node": server.URL}, server.Client())
	dispatcher := newTestDispatcher(t, sender)
	require.NoError(t, dispatcher.RegisterNode(emergencyban.NodeConfig{
		ID:       "http-node",
		Endpoint: server.URL,
		Online:   true,
	}))

	for i := range 10 {
		_, err := dispatcher.Publish(t.Context(), testCandidate(i))
		require.NoError(t, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, dispatcher.WaitForAck(ctx, 10, "http-node"))

	require.Equal(t, 10, banSet.Len())
	for i := range 10 {
		require.True(t, banSet.Contains(emergencyban.ScopeIP, testIP(i)))
	}
	records, err := dispatcher.DeliveryRecords("http-node")
	require.NoError(t, err)
	require.Len(t, records, 10)
	for _, record := range records {
		require.Less(t, record.Latency, emergencyban.DefaultPropagationBudget)
	}
}

func TestHTTPHandlerValidation(t *testing.T) {
	handler := emergencyban.NewHTTPHandler(emergencyban.NewBanSet())

	t.Run("method not allowed", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, emergencyban.DefaultEmergencyPath, http.NoBody)
		handler.ServeHTTP(recorder, request)
		require.Equal(t, http.StatusMethodNotAllowed, recorder.Code)
	})

	t.Run("invalid json", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, emergencyban.DefaultEmergencyPath, strings.NewReader("{not-json"))
		handler.ServeHTTP(recorder, request)
		require.Equal(t, http.StatusBadRequest, recorder.Code)
	})

	t.Run("missing sequence", func(t *testing.T) {
		body, err := json.Marshal(emergencyban.Order{ID: "x"})
		require.NoError(t, err)
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, emergencyban.DefaultEmergencyPath, bytesReader(body))
		handler.ServeHTTP(recorder, request)
		require.Equal(t, http.StatusBadRequest, recorder.Code)
	})

	t.Run("applier failure", func(t *testing.T) {
		failingHandler := emergencyban.NewHTTPHandler(failingApplier{})
		body, err := json.Marshal(emergencyban.Order{
			Seq:       1,
			ID:        "order-1",
			IssuedAt:  time.Now(),
			Candidate: testCandidate(0),
		})
		require.NoError(t, err)
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, emergencyban.DefaultEmergencyPath, bytesReader(body))
		failingHandler.ServeHTTP(recorder, request)
		require.Equal(t, http.StatusInternalServerError, recorder.Code)
	})

	t.Run("accepted order", func(t *testing.T) {
		banSet := emergencyban.NewBanSet()
		validHandler := emergencyban.NewHTTPHandler(banSet)
		body, err := json.Marshal(emergencyban.Order{
			Seq:       7,
			ID:        "order-7",
			IssuedAt:  time.Now(),
			Candidate: testCandidate(7),
		})
		require.NoError(t, err)
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, emergencyban.DefaultEmergencyPath, bytesReader(body))
		validHandler.ServeHTTP(recorder, request)
		require.Equal(t, http.StatusAccepted, recorder.Code)
		require.True(t, banSet.Contains(emergencyban.ScopeIP, testIP(7)))
	})
}

func bytesReader(body []byte) *strings.Reader {
	return strings.NewReader(string(body))
}

func TestHTTPNetworkHundredEmergenciesWithinFiveSeconds(t *testing.T) {
	const nodeCount = 4
	const orderCount = 100

	bans := make([]*emergencyban.BanSet, nodeCount)
	endpoints := make(map[string]string, nodeCount)
	nodeIDs := make([]string, 0, nodeCount)
	for i := range nodeCount {
		nodeID := fmt.Sprintf("http-fleet-%d", i)
		bans[i] = emergencyban.NewBanSet()
		server := httptest.NewServer(emergencyban.NewHTTPHandler(bans[i]))
		t.Cleanup(server.Close)
		endpoints[nodeID] = server.URL
		nodeIDs = append(nodeIDs, nodeID)
	}

	sender := emergencyban.NewHTTPSender(endpoints, nil)
	dispatcher := newTestDispatcher(t, sender)
	for _, nodeID := range nodeIDs {
		require.NoError(t, dispatcher.RegisterNode(emergencyban.NodeConfig{ID: nodeID, Online: true}))
	}

	ctx, cancel := context.WithTimeout(t.Context(), emergencyban.DefaultPropagationBudget)
	defer cancel()
	started := time.Now()
	var lastOrder emergencyban.Order
	for i := range orderCount {
		order, err := dispatcher.Publish(t.Context(), testCandidate(i))
		require.NoError(t, err)
		lastOrder = order
	}
	require.NoError(t, dispatcher.WaitForAck(ctx, lastOrder.Seq, nodeIDs...))
	elapsed := time.Since(started)
	t.Logf("HTTP fleet: %d orders to %d nodes completed in %s", orderCount, nodeCount, elapsed)
	require.Less(t, elapsed, emergencyban.DefaultPropagationBudget)

	for nodeIndex, nodeID := range nodeIDs {
		require.Equal(t, orderCount, bans[nodeIndex].Len())
		for i := range orderCount {
			require.True(t, bans[nodeIndex].Contains(emergencyban.ScopeIP, testIP(i)))
		}
		records, err := dispatcher.DeliveryRecords(nodeID)
		require.NoError(t, err)
		require.Len(t, records, orderCount)
		for _, record := range records {
			require.Less(t, record.Latency, emergencyban.DefaultPropagationBudget)
		}
	}
}
