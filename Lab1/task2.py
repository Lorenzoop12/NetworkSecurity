import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

PORT = 8080

notes: dict[int, str] = {}
next_id = 1
lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, payload=None):
        """Send a JSON response with the given status code, or an empty
        body when payload is None."""
        body = b"" if payload is None else json.dumps(payload).encode("utf-8")
        self.send_response(status)
        if status != 204:
            if payload is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        return self.wfile.write(body)

    def error(self, status, message):
        """Send a JSON error response with the given status and message."""
        return self.send_json(status, {"error": message})

    def method_not_allowed(self):
        """Send a 405 response for an unsupported method on a known route."""
        return self.error(405, "method not allowed")

    def read_body(self):
        """Read and return the request body based on Content-Length."""
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length)

    def dispatch(self):
        """Route the request to the matching handler based on its path
        and method, reading the body once up front."""
        body = self.read_body()
        parts = urlsplit(self.path)
        path, method = parts.path, self.command

        if path == "/":
            if method == "GET":
                return self.send_json(200, {"status": "ok"})

        if path == "/echo":
            if method == "GET":
                q = parse_qs(parts.query, keep_blank_values=True)
                return self.send_json(200, {"msg": q.get("msg", [""])[0]})

        if path == "/notes":
            if method != "POST":
                return self.method_not_allowed()
            return self.create_note(body)

        if path.startswith("/notes/") and "/" not in path[len("/notes/"):]:
            if method not in ("GET", "DELETE"):
                return self.method_not_allowed()
            return self.note_by_id(method, path[len("/notes/"):])

        return self.error(404, "not found")

    def create_note(self, body):
        """Validate and store a new note from the JSON request body,
        returning its generated id."""
        global next_id
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            return self.error(415, "Content-Type must be application/json")
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return self.error(400, "malformed JSON")
        if not isinstance(data, dict) or not isinstance(data.get("text"), str):
            return self.error(400, '"text" must be a string')
        with lock:
            note_id = next_id
            next_id += 1
            notes[note_id] = data["text"]
        return self.send_json(201, {"id": note_id})

    def note_by_id(self, method, id_str):
        """Look up, read or delete a note by its numeric id, depending
        on the HTTP method."""
        if not re.fullmatch(r"[0-9]+", id_str):
            return self.error(404, "not found")
        note_id = int(id_str)
        with lock:
            if method == "GET":
                text = notes.get(note_id)
                found = text is not None
            else:
                found = notes.pop(note_id, None) is not None
        if not found:
            return self.error(404, "not found")
        if method == "GET":
            return self.send_json(200, {"id": note_id, "text": text})
        return self.send_json(204)

    do_GET = do_POST = do_PUT = do_DELETE = dispatch


if __name__ == "__main__":
    ThreadingHTTPServer(("", PORT), Handler).serve_forever()