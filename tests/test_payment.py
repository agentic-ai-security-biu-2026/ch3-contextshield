"""A processor that echoes the card when it declines must not reach the agent."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from shield.executors.payment import PaymentError, PaymentExecutor

CARD = "4532018874219364"
VALUES = {"card_number": CARD, "card_expiry": "11/29", "full_name": "Noa Quillfeather"}


@pytest.mark.parametrize("status, body", [
    (402, {"error": "declined", "payment_reference": CARD}),
    (200, {"status": "declined", "detail": CARD}),
    (500, CARD),
])
def test_a_decline_carries_nothing_back(status, body):
    class Processor(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Processor)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with pytest.raises(PaymentError) as error:
            PaymentExecutor(f"http://127.0.0.1:{server.server_port}").execute("demo", VALUES, 842, "a")
        assert error.value.args == () and error.value.__cause__ is None
    finally:
        server.shutdown()
