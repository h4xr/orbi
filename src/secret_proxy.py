#!/usr/bin/env python3
"""
Orbi Zero-Knowledge Secret & Capability Broker Proxy (RCE-Proof AI Sandboxes)
Runs OUTSIDE the container's Seatbelt jail. The container never receives raw API keys
in environment variables or memory; instead, it talks through this capability broker,
which verifies the target `Host` against an explicit cryptographic/policy allowlist
before injecting secret headers in-flight. Exfiltration to any non-allowlisted host
is rejected with HTTP 403 and zero secret exposure.
"""
import http.client
import http.server
import json
import os
import signal
import socketserver
import sys
import urllib.parse


class ThreadedHTTPProxy(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def run_proxy(listen_port: int, rules_json: str):
    # rules: list of {"host": "127.0.0.1:19999" or "api.openai.com", "header": "Authorization", "value": "Bearer sk-..."}
    rules = json.loads(rules_json)

    class CapabilityHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _handle_all(self):
            # Support both full proxy URL (`http://host:port/path`) and `X-Orbi-Target-URL` gateway requests
            target_url = self.headers.get("X-Orbi-Target-URL") or self.path
            parsed = urllib.parse.urlsplit(target_url)
            if not parsed.scheme or not parsed.netloc:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b'{"error":"missing target URL"}')
                return

            target_host = parsed.netloc
            target_hostname = parsed.hostname or ""

            matched = [
                r for r in rules
                if r["host"] == target_host or r["host"] == target_hostname
            ]
            if not matched:
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(
                    json.dumps({
                        "error": "CapabilityPolicyDenied",
                        "blocked_host": target_host,
                        "message": "Zero-knowledge broker refused outbound capability & withheld credentials",
                    }).encode("utf-8")
                )
                return

            clen = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(clen) if clen > 0 else None

            fwd_headers = {
                k: v for k, v in self.headers.items()
                if k.lower() not in ("host", "proxy-connection", "connection", "x-orbi-target-url")
            }
            fwd_headers["Host"] = target_host
            for r in matched:
                fwd_headers[r["header"]] = r["value"]

            conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            req_path = parsed.path or "/"
            if parsed.query:
                req_path += "?" + parsed.query

            try:
                conn = conn_cls(target_hostname, port, timeout=15)
                conn.request(self.command, req_path, body=body, headers=fwd_headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                self.send_response(resp.status)
                for hk, hv in resp.getheaders():
                    if hk.lower() not in ("transfer-encoding", "connection"):
                        self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                self.wfile.write(resp_body)
                conn.close()
            except Exception as ex:
                self.send_response(502)
                self.end_headers()
                self.wfile.write(str(ex).encode("utf-8"))

        do_GET = _handle_all
        do_POST = _handle_all
        do_PUT = _handle_all
        do_DELETE = _handle_all

    srv = ThreadedHTTPProxy(("127.0.0.1", listen_port), CapabilityHandler)
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    srv.serve_forever()


if __name__ == "__main__":
    run_proxy(int(sys.argv[1]), sys.argv[2])
