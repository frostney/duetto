# ADR 0008 — Connection identity and publication

Date: 2026-12-15
Status: accepted

Amends [ADR 0001](0001-completion-shaped-backend-seam.md) and
[ADR 0005](0005-session-clock-sweeper-and-close-drain-budget.md).

## Decision

A transport allocates each nonzero `NativeUInt` connection ID at most once
during its lifetime. An application can hold an ID after a close. Reusing
it could deliver a late post to a different peer even if the live map
checked for collisions. We keep the public ID width and reserve zero.
After the last ID, the next allocation stops acceptance and makes `Run`
raise `EWSTransport` on this and subsequent calls.

A registered session can have a clock due before the transport can
receive posts for it. A due clock keeps its original deadline. The
sweeper marks a check pending only once the transport can route it.
On macOS this requires membership in the transport's live map, published
after the accept callback. The state handler is installed before startup.
Registration and startup hold the live-map lock together. A clock can
then cancel a connection as soon as it appears without losing the
cancellation callback that releases it during shutdown.

## Consequences

On a 32-bit build an application accepting 1,000 connections per second
can use up the ID space in about 50 days. Rotate long-running listeners
before that point or use a 64-bit build. IDs belong to one listener.
Applications must retire outstanding work for that listener before routing
events to a replacement.
