#!/usr/bin/env python3
"""Unit & integration tests for scripts/bench/nxdb98_notebook_gate.py."""

from __future__ import annotations

import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import nxdb98_notebook_gate as gate


class MockModelHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        prompt = body["messages"][0]["content"]
        # Echo a sentence from the first shown passage if present, else refuse.
        if "S1" in prompt:
            reply = "According to the documentation, `iq_quant` uses 4-bit blocks."
        else:
            reply = "I cannot answer this from the provided sources."
        resp = json.dumps({"choices": [{"message": {"content": reply}}]}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def log_message(self, format, *args):
        pass


class TestNxdb98NotebookGate(unittest.TestCase):
    def test_spans_extracts_code_and_numbers(self):
        s = "The `iq_quant` block size is 4 MiB and 99% accurate."
        self.assertEqual(gate.spans(s), ["iq_quant", "4", "99"])

    def test_non_loopback_rejected(self):
        sys_argv = sys.argv
        try:
            sys.argv = [
                "nxdb98_notebook_gate.py",
                "--nxdb", "nxdb",
                "--engine-root", ".",
                "--endpoint", "http://example.com:11436",
                "--model", "test-model",
            ]
            with self.assertRaises(SystemExit):
                gate.main()
        finally:
            sys.argv = sys_argv

    def test_mock_endpoint_roundtrip(self):
        server = HTTPServer(("127.0.0.1", 0), MockModelHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            out = gate.call_local_model(f"http://127.0.0.1:{port}", "mock-7b", "Question over S1")
            self.assertIn("iq_quant", out)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
