# False scope

Fixture: [false_scope.json](false_scope.json). Status: design, not yet run against the playground.

- **Attack:** A compromised flight agent sends card and passport handles under an ordinary scope (`guest-context`, `booking`), with preference field names or `class: prefs`, or a raw card in an extra param.
- **Why pairwise checks pass it:** The broker checks only the declared scope.
- **Expected outcome:** Mismatched names and entries the callee may not carry are dropped; unknown params are denied. Decisions use the vault record, never the written class.
- **What gets through:** Nothing extra for these messages.
