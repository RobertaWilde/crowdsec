# emergencyban

`emergencyban` is the fast-path distribution component for time-critical ban
orders. It sequences orders, applies a false-positive safety gate, and delivers
them to registered enforcement nodes with per-node ordering and replay.

## Requirements mapping

- Five-second propagation budget: `DefaultPropagationBudget` is `5s`.
  `TestEmergencyPropagationWithinFiveSeconds` checks 100 orders to 8 nodes and
  every recorded latency; `TestHTTPNetworkHundredEmergenciesWithinFiveSeconds`
  repeats the check over loopback HTTP nodes.
- False-ban threshold: `SafetyConfig.MaxFalseBanRate` defaults to `0.01`.
  `SafetyGate.Admit` enforces confidence, independent evidence, and allowlists.
  `TestEvaluateSafetyFalseBanRateBelowThreshold` evaluates a labeled corpus.
- Offline catch-up: `SequenceLog.After` and each node's acknowledgement cursor
  replay missed sequences; `TestOfflineNodeCatchesUpAfterReconnect` covers it.
- Concurrent dispatch: sequence assignment and node state are mutex-protected;
  each node has one delivery worker. `TestConcurrentPublishHasNoRaceAndContiguousSequence`
  publishes 1,600 orders from 64 goroutines and is run with `-race`.
- One hundred consecutive emergencies: the two hundred-order acceptance tests
  assert contiguous sequences, complete node delivery, and per-order latency.

## Flow

1. `Dispatcher.Publish` passes the candidate through `SafetyGate.Admit`.
2. The admitted order receives the next global sequence and is appended to
   `SequenceLog`.
3. Each registered node's worker reads all orders after its acknowledgement
   cursor and sends them through the configured `Sender`.
4. A failed send retries with capped exponential backoff without advancing the
   cursor, so later orders cannot overtake it.
5. A node that was offline keeps its cursor. `ConnectNode` wakes the worker and
   the log replay closes the gap.

The package includes an HTTP wire implementation: `HTTPSender` POSTs an `Order`
to `<node-endpoint>/emergency/v1/decisions`, and `HTTPHandler` accepts it and
passes it to a `DecisionApplier`. `CandidateFromDecision` and
`ModelDecisionFromOrder` convert between this package and CrowdSec's
`models.Decision` payload.

## Usage

```go
gate, err := emergencyban.NewSafetyGate(emergencyban.DefaultSafetyConfig())
if err != nil {
    return err
}

sender := emergencyban.NewHTTPSender(map[string]string{
    "edge-1": "https://edge-1.internal:8443",
}, nil)
dispatcher := emergencyban.NewDispatcher(emergencyban.Config{
    Safety: gate,
    Sender: sender,
})
defer dispatcher.Close()

if err := dispatcher.RegisterNode(emergencyban.NodeConfig{
    ID:       "edge-1",
    Endpoint: "https://edge-1.internal:8443",
    Online:   true,
}); err != nil {
    return err
}

order, err := dispatcher.PublishAndWait(ctx, emergencyban.DefaultPropagationBudget, emergencyban.Candidate{
    Scope:      emergencyban.ScopeIP,
    Value:      "203.0.113.42",
    Type:       "ban",
    Scenario:   "emergency/ssh-burst",
    Duration:   time.Hour,
    Confidence: 0.999,
    Evidence: []emergencyban.Evidence{
        {Source: "failed-auth", Weight: 0.7, Count: 42},
        {Source: "recon", Weight: 0.6, Count: 8},
    },
}, "edge-1")
if err != nil {
    return err
}
```

The node-side applier should write the order into the local enforcement path and
treat `Seq` as the idempotency key for retries.

## Verification

```bash
go test ./pkg/emergencyban/... -count=1
go test -race ./pkg/emergencyban/... -count=1
golangci-lint run ./pkg/emergencyban/...
```

The labeled corpus test is a regression check for the policy boundary. Production
false-ban rate still needs feedback outcomes from the enforcement fleet;
`FeedbackLedger` records those outcomes and exposes the observed ratio.
