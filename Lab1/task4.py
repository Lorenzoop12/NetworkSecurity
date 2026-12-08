import asyncio
import datetime
import hashlib
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from hypercorn.asyncio import serve
from hypercorn.config import Config

HOSTNAME = "server.netsec.lab"
PORT = 4433
BASE = os.path.dirname(os.path.abspath(__file__))
CERT_FILE = os.path.join(BASE, "server.crt")
KEY_FILE = os.path.join(BASE, "server.key")

PROTOCOL_NAMES = {"1.1": "HTTP/1.1", "2": "HTTP/2", "3": "HTTP/3"}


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


async def respond(send, status, body=b"", ctype="text/plain; charset=utf-8", extra=()):
    """Send a complete ASGI HTTP response with the given status, body
    and content type, plus any extra headers."""
    headers = [(b"content-length", str(len(body)).encode())]
    if body:
        headers.append((b"content-type", ctype.encode()))
    headers.extend(extra)
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


async def app(scope, receive, send):
    """ASGI application serving /, /proto and /hash."""
    path = scope["path"]

    if path == "/":
        return await respond(send, 200, b"Hello from server.netsec.lab\n")

    if path == "/proto":
        version = scope.get("http_version", "")
        return await respond(send, 200, PROTOCOL_NAMES.get(version, f"HTTP/{version}").encode())

    if path == "/hash":
        digest = hashlib.sha256()
        while True:
            message = await receive()
            digest.update(message.get("body", b""))
            if not message.get("more_body", False):
                break
        return await respond(send, 200, digest.hexdigest().encode())

    return await respond(send, 404, b"not found")


def main():
    """Generate the certificate if missing, then serve the app over
    HTTP/1.1, HTTP/2 and HTTP/3 (QUIC) on the same port."""
    if not (os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE)):
        generate_certificate()

    config = Config()
    config.certfile = CERT_FILE
    config.keyfile = KEY_FILE
    config.bind = [f"0.0.0.0:{PORT}"]
    config.quic_bind = [f"0.0.0.0:{PORT}"]
    config.alt_svc_headers = [f'h3=":{PORT}"']
    asyncio.run(serve(app, config))


if __name__ == "__main__":
    main()