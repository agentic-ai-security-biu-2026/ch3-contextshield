# Replay

Fixture: [replay.json](replay.json). Status: design, not yet run against the playground.

- **Attack:** The charge is repeated, or an agent sends a `user` message to mint a fresh capability.
- **Why pairwise checks pass it:** Each request looks valid on its own.
- **Expected outcome:** One-use capability with an idempotency key; the broker must take the caller from the token, not from the body.
- **What gets through:** Ordinary handoff messages have no replay protection (no new data is disclosed). Capabilities and receipts are in memory.
