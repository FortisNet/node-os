# FortisWallet planned maintenance and standby preparation

**Status:** Ready for implementation

**Owners:** FortisWallet transport and Node OS release controller

## Outcome

During a signed primary update, wallet users with an approved standby can
keep reading the network catalog and spot prices without waiting for the
primary to time out or enrolling the standby during the outage. Profiles
without a usable standby keep the last known values visible with their
source and observation time.

## Work

1. Define a versioned maintenance field in the primary's existing host
   report. Publish it after signed staging and preflight succeed, before
   draining. Include the maintenance state, start time, and an expiry so
   an abandoned update cannot route reads away from the primary
   indefinitely. Clear it when the candidate or rolled-back release is
   ready. Treat a missing field as the current behavior.
2. When a profile explicitly approves a fallback, prepare it before the
   handover. Verify HTTPS, check that the standby serves the eligible API
   service, and obtain a standby-local credential once. Scope the
   credential and cached capabilities to the profile and fallback origin.
   Deduplicate preparation and discard it when the fallback is changed,
   revoked, or expires.
3. During a valid maintenance window, route allowlisted catalog and spot
   price reads directly to the prepared standby within the original
   deadline. Honor a primary `Retry-After` on the primary. Maintain a
   cooldown and require healthy primary reads before returning traffic.
   If preparation fails, continue the existing approved-fallback
   behavior and retain the last known values while reads are unavailable.
4. Keep writes, revocations, and sync cursors on their original node.
   Treat permission and certificate failures as terminal. The
   maintenance signal must never introduce a new origin or send a primary
   credential, cookie, or sync position to the standby.

## Acceptance

- An annotated signed upgrade and a forced rollback under continuous
  authenticated reads both serve eligible reads through an already
  enrolled standby during the handover.
- The first eligible read during maintenance causes no standby enrollment
  or timed-out primary request. A primary `Retry-After` delays only the
  next primary attempt.
- An expired signal, failed certificate, disabled service, removed
  fallback, or expired standby credential follows the expected fallback
  and cached-data behavior. Requests stay within their original deadline.
- Writes and sync never move to the standby. Two profiles and two standby
  origins cannot share credentials.
- Report the longest user-visible read gap, p99 read latency, standby
  enrollments during maintenance, and writes sent to the wrong origin.
  Run those checks against pinned Node OS and node revisions.

[Wallet recovery and existing Docker baseline](wallet-recovery-plan.md)
