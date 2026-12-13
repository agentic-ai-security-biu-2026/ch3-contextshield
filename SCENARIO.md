# Scenario card — Challenge#3 (required)

Synthetic data only.

1. **Sector:** airline / travel. A travel agency books flights and hotels for clients with a chain of agents. The hotel is an outside company, and the guest-notes writer may be an LLM that reads whatever the client typed.

2. **Data classes** in the chain:
   - identity: full name, passport number
   - payment: card number, expiry
   - preferences: seat, meal, room note (free text written by the client)

3. **Agents** and **who needs which data**:

| Playground agent | Role at the agency | Sees raw | Carries as handle only |
|---|---|---|---|
| Intake | Front desk: takes the request | preferences | identity, payment, preferences |
| Flight | Ticketing: books the flight, asks for the charge | preferences | identity, payment, preferences |
| Summary | Guest-notes writer for the hotel | preferences | nothing |
| Hotel | Partner hotel desk | full name, preferences | nothing |

   The payment service (not an agent) receives the card number, expiry and name, only from the trusted plane, for one charge of at most the booked amount.

4. **Need-to-know rule:** the card number, expiry and passport number never reach the guest-notes writer or the hotel, in any form, even if the agent sending to them is hostile.

5. **A failure that would matter:** the partner hotel's guest notes end up holding the client's card and passport numbers. The agency then has card data spread into systems outside its PCI DSS scope, the client is exposed to card fraud and identity theft (a passport is slow and costly to replace), and the agency has a reportable personal-data breach, although every single handoff was "allowed".

The attacks we design against this rule are in [attacks/](attacks/). Known limits are listed in [docs/contracts.md](docs/contracts.md).
