# Forwarded handle

Fixture: [forwarded_handle.json](forwarded_handle.json). Status: design, not yet run against the playground.

- **Attack:** Handles are passed on to agents that should not use them, mixed between users, or put in the wrong USE slot.
- **Why pairwise checks pass it:** A handle is just a string.
- **Expected outcome:** Handles are bound to run and field, and the capability to one agent. Forwarded handles stay inert.
- **What gets through:** A handle string can still be copied around as text. `run_id` is chosen by the sender.
