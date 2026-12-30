import hashlib
import shutil
import sqlite3
import threading
from contextlib import closing
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from conftest import run
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from rfc3161_client import VerificationError
from rfc3161_client._rust import parse_timestamp_request

from evault import crypto

DIGICERT = Path(__file__).parent / "data" / "digicert"  # A real reply, saved 2026-12-30.
SIGNED_AT = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def der(tag, *parts):
    body = b"".join(parts)
    if len(body) < 0x80:
        return bytes([tag, len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8)
    return bytes([tag, 0x80 | len(size)]) + size + body


def integer(n):
    return der(0x02, n.to_bytes(n.bit_length() // 8 + 1))


def oid(dotted):
    first, second, *rest = map(int, dotted.split("."))
    out = [first * 40 + second]
    for n in rest:
        chunk = [n & 0x7F]
        while n := n >> 7:
            chunk.insert(0, n & 0x7F | 0x80)
        out += chunk
    return der(0x06, bytes(out))


SHA256 = der(0x30, oid("2.16.840.1.101.3.4.2.1"))
TST_INFO = oid("1.2.840.113549.1.9.16.1.4")


class LocalTsa:
    """A minimal RFC 3161 authority with its own root, as FreeTSA has."""

    def __init__(self, root_pem):
        self.requests = []
        self.replies = []
        self.root_pem = root_pem
        root_key, self.key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
        root_name = x509.Name.from_rfc4514_string("CN=Test Root")

        def certificate(subject, key, *extensions):
            builder = x509.CertificateBuilder(
                issuer_name=root_name,
                subject_name=x509.Name.from_rfc4514_string(subject),
                public_key=key.public_key(),
                serial_number=x509.random_serial_number(),
                not_valid_before=SIGNED_AT - timedelta(days=1),
                not_valid_after=SIGNED_AT + timedelta(days=1),
            )
            for extension in extensions:
                builder = builder.add_extension(extension, critical=True)
            return builder.sign(root_key, hashes.SHA256())

        ca = x509.BasicConstraints(ca=True, path_length=None)
        eku = x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.TIME_STAMPING])
        root = certificate("CN=Test Root", root_key, ca)
        self.cert = certificate("CN=Test TSA", self.key, eku)
        root_pem.write_bytes(root.public_bytes(serialization.Encoding.PEM))
        # Deliberately not in DER order, because DigiCert's are not.
        encoded = [c.public_bytes(serialization.Encoding.DER) for c in (root, self.cert)]
        self.certificates = der(0xA0, *sorted(encoded, reverse=True))

    def reply(self, body, *, nonce_offset=0):
        request = parse_timestamp_request(body)
        info = der(
            0x30,
            integer(1),
            oid("1.2.3.4"),
            der(0x30, SHA256, der(0x04, request.message_imprint.message)),
            integer(1),
            der(0x18, SIGNED_AT.strftime("%Y%m%d%H%M%SZ").encode()),
            integer(request.nonce + nonce_offset),
        )
        attributes = sorted(
            [
                der(0x30, oid("1.2.840.113549.1.9.3"), der(0x31, TST_INFO)),
                der(
                    0x30,
                    oid("1.2.840.113549.1.9.4"),
                    der(0x31, der(0x04, hashlib.sha256(info).digest())),
                ),
            ]
        )
        signature = self.key.sign(der(0x31, *attributes), ec.ECDSA(hashes.SHA256()))
        signer = der(
            0x30,
            integer(1),
            der(0x30, self.cert.issuer.public_bytes(), integer(self.cert.serial_number)),
            SHA256,
            der(0xA0, *attributes),
            der(0x30, oid("1.2.840.10045.4.3.2")),
            der(0x04, signature),
        )
        signed_data = der(
            0x30,
            integer(3),
            der(0x31, SHA256),
            der(0x30, TST_INFO, der(0xA0, der(0x04, info))),
            self.certificates,
            der(0x31, signer),
        )
        token = der(0x30, oid("1.2.840.113549.1.7.2"), der(0xA0, signed_data))
        return der(0x30, der(0x30, integer(0)), token)


@pytest.fixture
def tsa(tmp_path):
    authority = LocalTsa(tmp_path / "root.pem")

    class Handler(BaseHTTPRequestHandler):
        def respond(self, body):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self.respond(b"<title>page</title>captured page")

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            authority.requests.append((self.headers["Content-Type"], body))
            reply = authority.break_reply(body) or authority.reply(body)
            authority.replies.append(reply)
            self.respond(reply)

        def log_message(self, *args):
            pass

    authority.break_reply = lambda body: None
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    authority.url = f"http://127.0.0.1:{server.server_port}/"
    yield authority
    server.shutdown()
    server.server_close()


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "clip.mp4"
    path.write_bytes(b"original")
    return path


def only_artifact(case):
    [folder] = (case / "artifacts").iterdir()
    return folder


@pytest.mark.parametrize("command", ["ingest-file", "capture-url"])
def test_timestamp_is_saved_raw_and_verifies(case, source, tsa, command):
    result = run(command, case, source if command == "ingest-file" else tsa.url, "--tsa", tsa.url)
    assert result.exit_code == 0
    assert "WARNING" not in result.output

    folder = only_artifact(case)
    [(content_type, body)] = tsa.requests
    assert content_type == "application/timestamp-query"
    manifest = (folder / "manifest.json").read_bytes()
    assert parse_timestamp_request(body).message_imprint.message == hashlib.sha256(manifest).digest()
    assert [(folder / "manifest.json.tsr").read_bytes()] == tsa.replies

    result = run("verify", case, "--ca-bundle", tsa.root_pem)
    assert result.exit_code == 0
    assert result.output.splitlines() == [
        f"TIMESTAMPED 2026-01-02T03:04:05+00:00 {folder}",
        "OK: 1 artifact(s) verified, 1 timestamped",
    ]


def test_private_tsa_is_not_trusted_without_its_root(case, source, tsa):
    assert run("ingest-file", case, source, "--tsa", tsa.url).exit_code == 0
    result = run("verify", case)
    assert result.exit_code == 1
    assert f"BAD_TIMESTAMP {only_artifact(case) / 'manifest.json.tsr'}\n" in result.stdout
    assert "certificate" in result.stderr


def test_forging_file_manifest_and_database_together_is_caught(case, source, tsa):
    assert run("ingest-file", case, source, "--tsa", tsa.url).exit_code == 0
    folder = only_artifact(case)
    file, manifest = folder / "raw_media" / "clip.mp4", folder / "manifest.json"
    file.chmod(0o644)
    manifest.chmod(0o644)
    file.write_bytes(b"forged")
    forged = manifest.read_bytes().replace(
        hashlib.sha256(b"original").hexdigest().encode(),
        hashlib.sha256(b"forged").hexdigest().encode(),
    )
    manifest.write_bytes(forged)
    with closing(sqlite3.connect(case / "case.db")) as conn, conn:
        conn.execute("UPDATE artifacts SET manifest_sha256 = ?", [hashlib.sha256(forged).hexdigest()])

    result = run("verify", case, "--ca-bundle", tsa.root_pem)
    assert result.exit_code == 1
    assert result.stdout.splitlines() == [
        f"BAD_TIMESTAMP {folder / 'manifest.json.tsr'}",
        "FAILED: 1 problem(s)",
    ]


def assert_saved_without_timestamp(case, result, tsa_url):
    assert result.exit_code == 0
    assert f"WARNING: no timestamp from {tsa_url}" in result.stderr
    assert not (only_artifact(case) / "manifest.json.tsr").exists()
    result = run("verify", case)
    assert (result.exit_code, result.output) == (0, "OK: 1 artifact(s) verified, 0 timestamped\n")


def test_unreachable_default_tsa_warns_and_keeps_the_artifact(case, source):
    result = run("ingest-file", case, source)
    assert_saved_without_timestamp(case, result, "http://timestamp.digicert.com")


@pytest.mark.parametrize("reply", ["html", "refused", "truncated", "replayed"])
def test_useless_tsa_reply_is_not_saved(case, source, tsa, reply):
    tsa.break_reply = {
        "html": lambda body: b"<html>log in to the wifi</html>",
        "refused": lambda body: der(0x30, der(0x30, integer(2))),
        "truncated": lambda body: tsa.reply(body)[:200],
        "replayed": lambda body: tsa.reply(body, nonce_offset=1),
    }[reply]
    assert_saved_without_timestamp(case, run("ingest-file", case, source, "--tsa", tsa.url), tsa.url)


def test_no_tsa_sends_nothing(case, source, tsa):
    result = run("ingest-file", case, source, "--tsa", tsa.url, "--no-tsa")
    assert (result.exit_code, result.stderr, tsa.requests) == (0, "", [])
    assert not (only_artifact(case) / "manifest.json.tsr").exists()


def test_bad_options_are_refused(case, source):
    assert run("ingest-file", case, source, "--tsa", "timestamp.example").exit_code == 2
    assert list((case / "artifacts").iterdir()) == []
    assert run("verify", case, "--ca-bundle", source).exit_code == 2


def test_corrupt_timestamp_does_not_hide_other_problems(case, source):
    for _ in range(2):
        assert run("ingest-file", case, source, "--no-tsa").exit_code == 0
    first, second = sorted((case / "artifacts").iterdir())
    raw = bytearray((DIGICERT / "manifest.json.tsr").read_bytes())
    raw[3697] ^= 0x01  # An embedded certificate's version, which raises InvalidVersion.
    (first / "manifest.json.tsr").write_bytes(raw)
    (second / "manifest.json.tsr").write_bytes(b"garbage")
    result = run("verify", case)
    assert result.exit_code == 1
    assert result.stdout.splitlines() == [
        f"BAD_TIMESTAMP {first / 'manifest.json.tsr'}",
        f"BAD_TIMESTAMP {second / 'manifest.json.tsr'}",
        "FAILED: 2 problem(s)",
    ]


def test_real_digicert_reply_verifies_against_certifi(tmp_path):
    roots = crypto.load_roots(None)
    assert crypto.verify_timestamp(DIGICERT, roots) == datetime(2026, 12, 30, 9, 1, 28, tzinfo=UTC)

    changed = shutil.copytree(DIGICERT, tmp_path / "changed")
    (changed / "manifest.json").write_bytes(b'{"probe":2}')
    with pytest.raises(VerificationError, match="Mismatch between messages"):
        crypto.verify_timestamp(changed, roots)
