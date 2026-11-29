# Wallet continuity and node recovery plan

**Status: proposed.** The first milestone is a wallet that keeps its last
known data, can read from an approved second node, and resynchronizes safely
after losing the first one. The host should also be able to recover a signed
release and restore a tested database backup. The initial design uses two
independent nodes and leaves each node's store under one writer.

## What exists today

- Node OS verifies and starts a signed release, keeps a pre-update database
  backup, and restores the previous **executable** on an automatic rollback.
  It keeps the current database to preserve writes acknowledged by the
  candidate. An explicit restore is a separate operation that replaces the
  database. The previous executable must be able to read anything its
  successor can write during the rollback window.
- Device bearers, account watches and sync journals are local to a node.
  A sync cursor is an opaque position in that journal. A request without a
  cursor gets the current head and can return no changes. It does not load
  a wallet's history or prove that its watched accounts have been registered.
- A persistent Node OS volume preserves the DID across restarts. The
  database backup and the key service directory are separate. Portable,
  encrypted DID backup and recovery are planned.

[Node release operations](releases.md) · [Database backup](backup.md) ·
[Key service status](fortis-did.md#19-status)

## Proposed architecture

| Owner | Responsibility |
| --- | --- |
| FortisWallet | Store a primary and optional fallback HTTPS origin per wallet profile. Scope credentials, sync checkpoints, and pending revocations to the origin and profile. Keep last known data with its observation time and source. |
| Node | Continue using versioned service discovery and device enrollment. Specify how a client establishes watched-account scope, bootstraps authoritative reads, and catches up its new journal. Add a persistent journal generation so restoring an older database invalidates stale checkpoints, including checkpoints whose sequence still exists. |
| Node OS | Back up and restore data, track recovery state, verify compatibility before activation, and execute restore drills. Keep the release-selection mechanism separate from database and identity restoration. |

A configured origin represents an operator trusted by the wallet user. A
fallback must be explicitly configured or approved before the app sends a
wallet address, a fresh enrollment request, or other private data there.
HTTPS must verify for each origin. A dashboard DID is informative until
endpoint binding ships. Follow no redirects to another origin with device
credentials. Treat host aliases as separate trust choices unless the app
already has a verified mapping.

### Read failover

1. Probe the fallback's service directory on the same HTTPS origin. Check
   the required version and service, then enroll a fresh device there if
   needed. Do this lazily when the app needs that node.
2. On a connectivity failure or a transient service error, try at most
   one approved fallback inside the original request deadline. Respect
   `Retry-After` and set a cooldown so requests do not bounce between
   nodes. Rotate an expired credential on its own origin. A permission
   refusal or failed certificate check must never cause the app to replay
   that request on another origin.
3. Start with explicitly classified read-only catalog, price and wallet
   reads. If both nodes fail, keep cached results visible with their
   timestamp and stale state. Exclude trade submissions, AI message
   creation, and other writes from cross-node replay.

### Switching wallet sync

1. Enroll on the approved target. Re-register account watches through the
   supported read paths, and confirm the target sees the desired account
   scope before using its journal.
2. Establish a **target-local** sync checkpoint before fetching the
   baseline. Check whether the existing read paths can guarantee scope
   registration and provide a consistent boundary with the journal. If
   they cannot, add a small bootstrap operation that binds account scope,
   baseline revision, and starting cursor. An empty first cursor response
   alone fails this check.
3. Read and stage the baseline for the watched accounts. Apply target
   changes idempotently from its starting cursor, including deletes and
   reorg corrections. Advance the local checkpoint in the same
   transaction as the changes. Publish the refreshed view once the
   baseline and catch-up are complete for that scope. Keep incomplete
   account coverage visible as incomplete.
4. A reset, changed journal generation, or new origin triggers a new
   bootstrap for the affected scope. Keep wallet-owned settings and local
   history. A recovered primary can serve reads again after its cooldown,
   with the same checks before it resumes sync.

The journal generation must survive ordinary restart and binary rollback.
On database recovery, advance it through a crash-safe restore journal
before admitting traffic. Keep the active generation outside the
restored database so an older backup cannot reinstate a previous one.

For older nodes, use ordinary reads and keep the currently selected sync
session until the user accepts a fresh sync or the target can complete a
safe bootstrap. Existing cursor and API contracts keep working during the
transition.

## Delivery order

1. **Release and restore baseline.** Add a repeatable two-host test with a
   signed install, a successful candidate, a failed candidate, and a backup
   restore on a fresh volume. Check a write acknowledged during candidate
   observation after rollback. For a storage-format change, prove old
   and new binaries can read the same data during rollback, or block
   unattended activation until a compatible migration exists. Use
   bounded wallet-compatible synthetic requests for quiet-host trials
   so observation has meaningful evidence even with no live clients.
   Find observation switches and defaults in `Configure` in
   [native_update.cpp](../orchestrator/native_update.cpp). Record update
   interruption, elapsed restore time, and the newest item recoverable
   from the backup.
2. **Read failover.** Keep the configured primary as the default and ship
   optional fallback for a small allowlist. Verify timeouts, expired
   credentials, disabled services, origin-scoped bearer headers, and
   behavior with both nodes offline. Verify that writes stay on their
   original node.
3. **Sync resumption.** Test an event during bootstrap, interrupted
   pagination, duplicate events, tombstones, overlapping sequence numbers
   on different nodes, and restoring a backup with a previously valid
   cursor. The final local wallet view should match an uninterrupted
   reference run for the same accounts.
4. **Identity recovery.** Specify an authenticated encrypted export and
   import using `fortis-keyd`, offline custody of the recovery material,
   and a single active signer. A recovery drill must quiesce the old signer
   or record that it was lost and assess compromise before using the
   restored identity. Verify the DID on a fresh host and create a new
   machine record for the replacement. Start with a single-operator
   workflow. A plain database restore cannot demonstrate this milestone.

Publish pilot measurements before promising recovery targets. The first
release is ready when an operator can install, update, roll back, and
restore a wallet-serving node using the documented commands, and the
wallet can tolerate one configured node going offline without replaying
writes or leaking credentials.
