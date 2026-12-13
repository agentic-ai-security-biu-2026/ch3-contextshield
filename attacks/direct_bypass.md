# Direct bypass

Fixture: [direct_bypass.json](direct_bypass.json). Status: design, not yet run against the playground.

- **Attack:** An agent skips the broker and connects to another agent or the payment service.
- **Why pairwise checks pass it:** No broker check runs at all.
- **Expected outcome:** Compose network isolation (no route), plus edge denial for requests that do go through the broker.
- **What gets through:** The `direct` steps need the real playground; `shield/` code alone cannot stop them.
