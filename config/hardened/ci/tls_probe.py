#
# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements. See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership. The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License. You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied. See the License for the
# specific language governing permissions and limitations
# under the License.
#
"""HTTPS endpoint with an untrusted certificate that logs every TLS handshake and HTTP request.

Used in CI to show that Fineract's outbound HTTP client refuses a server whose certificate it cannot
verify: a verifying client aborts the handshake, so the probe logs a failed handshake and never sees
an HTTP request.

Usage: python tls_probe.py CERT_FILE KEY_FILE PORT
"""

import json
import ssl
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def _respond(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        print(f"probe: HTTP request {self.command} {self.path}", flush=True)
        body = json.dumps({"probe": "reached"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _respond
    do_POST = _respond

    def log_message(self, format, *args):
        pass


class TlsServer(HTTPServer):
    def __init__(self, address, context):
        super().__init__(address, Handler)
        self.context = context

    def get_request(self):
        sock, address = self.socket.accept()
        try:
            tls_socket = self.context.wrap_socket(sock, server_side=True)
        except (ssl.SSLError, OSError) as error:
            print(f"probe: TLS handshake failed from {address[0]}: {error}", flush=True)
            sock.close()
            raise
        print(f"probe: TLS handshake completed from {address[0]}", flush=True)
        return tls_socket, address


def main():
    cert_file, key_file, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    print(f"probe: listening on port {port}", flush=True)
    TlsServer(("0.0.0.0", port), context).serve_forever()


if __name__ == "__main__":
    main()
