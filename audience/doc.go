// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

// Package audience implements token-audience convergence for Hydra.
//
// # The problem
//
// A bearer token whose audience claim only names service A must not be
// accepted by service B. When every resource server trusts the same
// introspection endpoint without checking the token's audience against its
// own identity, one token becomes a universal key: a token minted for A is
// presented at B and passes.
//
// # The convergence table
//
// The package keeps a concurrency-safe table with one row per issued token:
//
//	令牌 (token key)  ->  允许受众集 (declared allowed audience set)
//
// At introspection the actual requesting resource server supplies its own
// audience identity (the "实际请求方"). The validator computes the intersection
//
//	allowed(token) ∩ requester(actual caller)
//
// and permits the introspection only when the intersection is non-empty, with
// two explicit escape hatch semantics:
//
//   - an empty declared audience set fails closed (no audience was converged);
//   - the literal wildcard "*" (and glob patterns containing "*") matches any
//     identified requester.
//
// Rows are immutable snapshots once published: [Table.UpdateAudiences] replaces
// a row with a new revision instead of mutating it in place, so concurrent
// readers always observe a consistent allowed set.
//
// The hot path is a map lookup plus set intersection and is engineered for the
// acceptance gate of 100,000 checks within 300 milliseconds.
package audience
