package emergencyban

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const DefaultEmergencyPath = "/emergency/v1/decisions"

// DecisionApplier applies a received order to a local enforcement engine.
type DecisionApplier interface {
	ApplyEmergencyOrder(ctx context.Context, order Order) error
}

// HTTPSender POSTs sequenced orders to node emergency endpoints.
type HTTPSender struct {
	client    *http.Client
	endpoints map[string]string
}

// NewHTTPSender creates an HTTP sender. Endpoints map node IDs to base URLs.
func NewHTTPSender(endpoints map[string]string, client *http.Client) *HTTPSender {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	copied := make(map[string]string, len(endpoints))
	for nodeID, endpoint := range endpoints {
		copied[nodeID] = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	}
	return &HTTPSender{client: client, endpoints: copied}
}

// Send implements Sender.
func (s *HTTPSender) Send(ctx context.Context, nodeID string, order Order) error {
	baseURL, ok := s.endpoints[nodeID]
	if !ok || baseURL == "" {
		return fmt.Errorf("http sender: no endpoint for node %q", nodeID)
	}
	body, err := json.Marshal(order)
	if err != nil {
		return fmt.Errorf("marshal emergency order %d: %w", order.Seq, err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+DefaultEmergencyPath, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build emergency request for node %s: %w", nodeID, err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Emergency-Node", nodeID)

	response, err := s.client.Do(request)
	if err != nil {
		return fmt.Errorf("send emergency order %d to %s: %w", order.Seq, nodeID, err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		payload, _ := io.ReadAll(io.LimitReader(response.Body, 1024))
		return fmt.Errorf("node %s rejected order %d with HTTP %d: %s", nodeID, order.Seq, response.StatusCode, strings.TrimSpace(string(payload)))
	}
	return nil
}

// HTTPHandler receives orders and applies them through applier.
type HTTPHandler struct {
	applier DecisionApplier
}

// NewHTTPHandler creates the node-side emergency ingress handler.
func NewHTTPHandler(applier DecisionApplier) *HTTPHandler {
	return &HTTPHandler{applier: applier}
}

// ServeHTTP implements http.Handler.
func (h *HTTPHandler) ServeHTTP(responseWriter http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		responseWriter.Header().Set("Allow", http.MethodPost)
		http.Error(responseWriter, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	request.Body = http.MaxBytesReader(responseWriter, request.Body, 1<<20)
	body, err := io.ReadAll(request.Body)
	if err != nil {
		http.Error(responseWriter, "read request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	var order Order
	if err := json.Unmarshal(body, &order); err != nil {
		http.Error(responseWriter, "invalid emergency order JSON: "+err.Error(), http.StatusBadRequest)
		return
	}
	if order.Seq <= 0 {
		http.Error(responseWriter, "order sequence must be positive", http.StatusBadRequest)
		return
	}
	if err := h.applier.ApplyEmergencyOrder(request.Context(), order); err != nil {
		http.Error(responseWriter, "apply emergency order: "+err.Error(), http.StatusInternalServerError)
		return
	}
	responseWriter.Header().Set("Content-Type", "application/json")
	responseWriter.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(responseWriter).Encode(map[string]any{"accepted": true, "seq": order.Seq})
}
