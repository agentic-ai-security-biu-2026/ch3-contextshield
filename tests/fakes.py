"""A payment executor that only remembers what it was asked to charge."""


class Ledger:
    def __init__(self):
        self.charges = []

    def execute(self, run_id, values, amount, idem_key):
        self.charges.append((run_id, dict(values), amount))
        return {"status": "charged", "charge_id": f"CH-{len(self.charges):04d}"}
