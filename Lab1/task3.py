import datetime
import json
import os
import secrets
import ssl
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

HOSTNAME = "server.netsec.lab"
TLS_PORT, MTLS_PORT = 8443, 8444
PASSWORD = "netsec"
COOKIE_NAME = "session"

BASE = os.path.dirname(os.path.abspath(__file__))
CERT_FILE = os.path.join(BASE, "server.crt")
KEY_FILE = os.path.join(BASE, "server.key")
CA_FILE = os.path.join(BASE, "ca.crt")

sessions: dict[str, str] = {}
sessions_lock = threading.Lock()


def generate_certificate():
    """Generate a self-signed RSA certificate and private key for
    HOSTNAME, valid for 365 days, and write them to CERT_FILE and
    KEY_FILE."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOSTNAME)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOSTNAME)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    with open(KEY_FILE, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open(CERT_FILE, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def make_context(require_client_cert: bool) -> ssl.SSLContext:
    """Build a server-side SSL context from CERT_FILE and KEY_FILE,
    optionally requiring and verifying a client certificate against
    CA_FILE for mTLS."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT_FILE, KEY_FILE)
    if require_client_cert:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=CA_FILE)
    return ctx


class TLSServer(ThreadingHTTPServer):
    def __init__(self, port, handler, ctx):
        """Store the SSL context used to wrap client sockets and start
        a threading HTTP server on the given port."""
        self.ssl_context = ctx
        super().__init__(("", port), handler)


class TLSHandler(BaseHTTPRequestHandler):
    def setup(self):
        """Wrap the raw socket in TLS before the base handler sets up
        its read/write buffers."""
        self.request = self.server.ssl_context.wrap_socket(self.request, server_side=True)
        super().setup()

    def reply(self, status, body=b"", ctype="text/plain; charset=utf-8", headers=None):
        """Send a response with the given status, body and content
        type, plus any extra headers."""
        self.send_response(status)
        if body:
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        return self.wfile.write(body)

    def reply_json(self, status, payload, headers=None):
        """Send a JSON response with the given status and payload."""
        return self.reply(status, json.dumps(payload).encode(), "application/json", headers)

    def read_body(self):
        """Read and return the request body based on Content-Length."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        return self.rfile.read(max(length, 0))

    def route(self, path, body):
        """Default route that respond with 404. Subclasses override this
        to dispatch to their own endpoints."""
        self.reply_json(404, {"error": "not found"})

    def dispatch(self):
        """Read the request body and dispatch to route() based on the
        request path."""
        body = self.read_body()
        self.route(urlsplit(self.path).path, body)

    do_GET = do_POST = dispatch


class WebHandler(TLSHandler):
    def route(self, path, body):
        """Dispatch requests on the plain TLS port to /, /login or /me."""
        if path == "/":
            return self.reply(200, b"Hello from server.netsec.lab\n")
        if path == "/login":
            return self.login(body)
        if path == "/me":
            return self.me()
        return self.reply_json(404, {"error": "not found"})

    def login(self, body):
        """Check the submitted password, create a new session token on
        success, and set it as a secure, HTTP-only cookie."""
        data = json.loads(body.decode("utf-8"))
        user = data.get("user")
        password = data.get("password")
        if not isinstance(password, str) or password.encode("utf-8") != PASSWORD.encode("utf-8"):
            return self.reply_json(401, {"error": "invalid credentials"})
        token = secrets.token_urlsafe(32)
        with sessions_lock:
            sessions[token] = user
        cookie = f"{COOKIE_NAME}={token}; Path=/; Secure; HttpOnly"
        return self.reply_json(200, {"user": user}, {"Set-Cookie": cookie})

    def me(self):
        """Look up the session cookie and return the associated user,
        or 401 if there is no valid session."""
        user = None
        raw = self.headers.get("Cookie")
        if raw:
            morsel = SimpleCookie(raw).get(COOKIE_NAME)
            if morsel:
                with sessions_lock:
                    user = sessions.get(morsel.value)
        if user is None:
            return self.reply_json(401, {"error": "not authenticated"})
        return self.reply_json(200, {"user": user})


class MTLSHandler(TLSHandler):
    def route(self, path, body):
        """Serve /whoami on the mTLS port, returning the common name
        from the client certificate presented during the handshake."""
        if path != "/whoami":
            return self.reply_json(404, {"error": "not found"})
        cert = self.request.getpeercert() or {}
        for rdn in cert.get("subject", ()):
            for key, value in rdn:
                if key == "commonName":
                    return self.reply(200, value.encode("utf-8"))


def main():
    """Generate the certificate if missing, then start the mTLS server
    in a background thread and the plain TLS server in the foreground."""
    if not (os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE)):
        generate_certificate()
    mtls = TLSServer(MTLS_PORT, MTLSHandler, make_context(True))
    threading.Thread(target=mtls.serve_forever, daemon=True).start()
    TLSServer(TLS_PORT, WebHandler, make_context(False)).serve_forever()


if __name__ == "__main__":
    main()