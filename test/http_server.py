"""A small MCP server over HTTP without authentication, for the test of `url`. Listens on 127.0.0.1 only."""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

TOOL = {"name": "add", "description": "Add two numbers.", "inputSchema": {"type": "object", "properties": {"a": {"type": "number"}, "b": {"type": "number"}}, "required": ["a", "b"]}}
ANSWERS = {
    "initialize": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "test", "version": "1.0.0"}},
    "tools/list": {"tools": [TOOL]},
    "ping": {},
}


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body=None):
        data = json.dumps(body).encode() if body is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        try:
            message = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
            method, number = message["method"], message.get("id")
        except (ValueError, KeyError, TypeError):
            return self.reply(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
        if number is None:
            return self.reply(202)
        if method in ANSWERS:
            return self.reply(200, {"jsonrpc": "2.0", "id": number, "result": ANSWERS[method]})
        return self.reply(200, {"jsonrpc": "2.0", "id": number, "error": {"code": -32601, "message": "Method not found"}})

    def do_GET(self):
        self.reply(405)

    do_DELETE = do_GET

    def log_message(self, *args):
        pass


HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
