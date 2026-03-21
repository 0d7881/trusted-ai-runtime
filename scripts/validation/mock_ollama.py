#!/usr/bin/env python3
"""Minimal Ollama-compatible stub for deterministic validation replay."""

from __future__ import annotations

import argparse
import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class OllamaStubHandler(BaseHTTPRequestHandler):
    model = "qwen3.5:9b"
    response_text = "trusted confirmation replay completed"

    def _write_json(self, payload: dict[str, object], status: HTTPStatus = HTTPStatus.OK) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path != "/api/tags":
            self._write_json({"error": "not found"}, status=HTTPStatus.NOT_FOUND)
            return
        self._write_json(
            {
                "models": [
                    {
                        "name": self.model,
                        "model": self.model,
                    }
                ]
            }
        )

    def do_POST(self) -> None:
        if self.path != "/api/generate":
            self._write_json({"error": "not found"}, status=HTTPStatus.NOT_FOUND)
            return
        content_length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(content_length) if content_length else b"{}"
        payload = json.loads(raw_body.decode("utf-8"))
        model = str(payload.get("model") or self.model)
        self._write_json(
            {
                "model": model,
                "created_at": "2026-03-24T00:00:00Z",
                "response": self.response_text,
                "done": True,
                "done_reason": "stop",
            }
        )

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--model", default="qwen3.5:9b")
    parser.add_argument("--response-text", default="trusted confirmation replay completed")
    args = parser.parse_args()

    OllamaStubHandler.model = args.model
    OllamaStubHandler.response_text = args.response_text

    server = ThreadingHTTPServer((args.host, args.port), OllamaStubHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return 0
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
