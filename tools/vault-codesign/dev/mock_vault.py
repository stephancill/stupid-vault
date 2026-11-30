"""A stand-in for a stupid vault developer-id release session, for testing vault-codesign.

It holds a self-signed RSA "Developer ID Application" certificate and key (generated on first
run into --state), serves the session endpoints vault-codesign uses, signs whatever it is asked
to, and prints the OIDs of every signed-attributes SET it signs. The notary endpoints answer with
fake data, so `notarize` gets as far as the S3 upload and then fails.

    uv run --with cryptography dev/mock_vault.py --state /tmp/mock-vault --port 8787
    export VAULT_RELEASE_SESSION=http://localhost:8787/v1/release/session/mock/rs_mock
    vault-codesign sign --allow-untrusted-certificate "Some.app"
"""

import argparse
import base64
import datetime
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PREFIX = "/v1/release/session/mock/rs_mock"
TEAM = "MOCKTEAM01"


def load_or_create(state):
    os.makedirs(state, exist_ok=True)
    key_path = os.path.join(state, "key.pem")
    cert_path = os.path.join(state, "cert.der")
    if os.path.exists(key_path) and os.path.exists(cert_path):
        key = serialization.load_pem_private_key(open(key_path, "rb").read(), None)
        return key, open(cert_path, "rb").read()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.USER_ID, TEAM),
            x509.NameAttribute(
                NameOID.COMMON_NAME, f"Developer ID Application: Mock ({TEAM})"
            ),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, TEAM),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Mock"),
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        ]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=True
        )
        .sign(key, hashes.SHA256())
    )
    open(key_path, "wb").write(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    open(cert_path, "wb").write(der)
    return key, der


def der_read(data, offset):
    """Returns (tag, content_start, content_end) of the DER element at offset."""
    tag = data[offset]
    length = data[offset + 1]
    start = offset + 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[start : start + n], "big")
        start += n
    return tag, start, start + length


def oid_text(content):
    first = content[0]
    parts = [first // 40, first % 40]
    value = 0
    for b in content[1:]:
        value = (value << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(value)
            value = 0
    return ".".join(map(str, parts))


def attribute_oids(signed_attributes):
    tag, start, end = der_read(signed_attributes, 0)
    assert tag == 0x31, f"not a SET (tag {tag:#x})"
    oids = []
    offset = start
    while offset < end:
        _, a_start, a_end = der_read(signed_attributes, offset)
        _, o_start, o_end = der_read(signed_attributes, a_start)
        oids.append(oid_text(signed_attributes[o_start:o_end]))
        offset = a_end
    return oids


class Handler(BaseHTTPRequestHandler):
    key = None
    cert_der = None
    signatures = 0

    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def route(self):
        if not self.path.startswith(PREFIX + "/"):
            self.reply(404, {"error": "not_found"})
            return None
        return self.path[len(PREFIX) + 1 :]

    def do_GET(self):
        path = self.route()
        if path is None:
            return
        if path == "info":
            self.reply(
                200,
                {
                    "kind": "developer-id",
                    "teamId": TEAM,
                    "certificate": base64.b64encode(self.cert_der).decode(),
                    "bundleIds": ["net.stupidtech.stupidsimulator"],
                },
            )
        elif path.startswith("notary/v2/submissions/") and path.endswith("/logs"):
            self.reply(200, {"data": {"attributes": {"developerLogUrl": "http://localhost:1/none"}}})
        elif path.startswith("notary/v2/submissions/"):
            self.reply(200, {"data": {"attributes": {"status": "In Progress"}}})
        else:
            self.reply(404, {"error": "not_found"})

    def do_POST(self):
        path = self.route()
        if path is None:
            return
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if path == "developer-id/sign":
            attributes = base64.b64decode(body["signedAttributes"])
            Handler.signatures += 1
            print(
                f"sign #{Handler.signatures}: {len(attributes)} bytes, attributes {attribute_oids(attributes)}",
                flush=True,
            )
            signature = self.key.sign(attributes, padding.PKCS1v15(), hashes.SHA256())
            self.reply(200, {"signature": base64.b64encode(signature).decode()})
        elif path == "notary/v2/submissions":
            print(f"notary submission: {body}", flush=True)
            self.reply(
                200,
                {
                    "data": {
                        "id": "00000000-0000-0000-0000-000000000000",
                        "attributes": {
                            "awsAccessKeyId": "mock",
                            "awsSecretAccessKey": "mock",
                            "awsSessionToken": "mock",
                            "bucket": "mock-bucket",
                            "object": "mock-object",
                        },
                    }
                },
            )
        else:
            self.reply(404, {"error": "not_found"})

    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", required=True)
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    Handler.key, Handler.cert_der = load_or_create(args.state)
    print(f"mock vault on http://localhost:{args.port}{PREFIX}", flush=True)
    HTTPServer(("127.0.0.1", args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
