// Package emergencyban delivers time-critical ban orders to a fleet of
// enforcement nodes.
//
// The dispatcher keeps one append-only sequence log. Each registered node has
// a single sender worker, so orders reach a node in sequence without concurrent
// writes. Nodes that are offline keep their acknowledgement cursor; when they
// reconnect the worker replays every sequence after that cursor.
//
// The safety gate is the fast-path false-positive control: trusted values are
// rejected before an order is sequenced, and a candidate must clear the
// configured false-ban probability and evidence minimum.
package emergencyban
