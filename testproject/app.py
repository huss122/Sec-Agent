import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import yaml

from database import connect, find_user
from payments import build_charge_request

db = connect()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlparse(self.path)
        if url.path != "/users":
            return self.send_error(404)
        name = parse_qs(url.query).get("name", [""])[0]
        self.reply(find_user(db, name))

    def do_POST(self):
        if self.path != "/orders":
            return self.send_error(404)
        length = int(self.headers.get("Content-Length", 0))
        order = yaml.full_load(self.rfile.read(length))
        # The request is only built, never sent.
        charge = build_charge_request(order)
        self.reply({"charge_url": charge.full_url, "amount": order["amount"]})

    def reply(self, data):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
