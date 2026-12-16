# ADR 0009 — One-shot output drain notifications

Date: 2026-12-15
Status: accepted

Amends [ADR 0001](0001-completion-shaped-backend-seam.md) and
[ADR 0003](0003-transport-execution-context.md).

Producers that stop writing to a slow peer need a way to resume without
polling. A transport may accept a whole write and keep it in flight. A
callback limited to short writes can therefore miss the last completion.

While a request is armed, the transport reports send progress through
`OnSendReady`. The session includes both protocol and transport bytes in
the count. TLS counts a retained write until the backend credits its
plaintext, even if part of the encrypted record has already drained.
This conservative count keeps zero meaningful during a retry. It is
separate from the ready ciphertext that drives socket writes.

The session posts delivery on the connection's execution context to
avoid re-entering a producer from its own send. At delivery it checks the
current request and byte count again, then disarms before calling the
producer. A close cancels pending delivery.

The host chooses the threshold and decides which frames to keep.
Connections without a waiting producer need no new timer, worker or
per-write post.
