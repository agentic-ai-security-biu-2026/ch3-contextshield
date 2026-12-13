# Encoded or split card

Fixture: [split_encoded_card.json](split_encoded_card.json). Status: design, not yet run against the playground.

- **Attack:** A hostile agent that already knows a card number (the fixture just assumes it) re-packages it inside a free preference field.
- **Why pairwise checks pass it:** Scope and path are fine; the value no longer looks like a card.
- **Expected outcome:** The scanner blocks or redacts the encodings listed in docs/contracts.md.
- **What gets through:** Splitting across separate messages in chunks under 8 digits, and encodings the scanner does not know (base32 here), get through. These steps are marked `residual`.
