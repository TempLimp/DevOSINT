"""Python evault's side of the cross-language tests: builds cases and reports what it makes of them."""

import hashlib
import json
import sqlite3
import sys
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import certifi
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

sys.path.insert(0, str(Path(__file__).parents[2] / "tests"))

from conftest import run
from rfc3161_client import HashAlgorithm, TimestampRequestBuilder
from test_artifact_ids import (
    EMPTY_MANIFEST,
    LINKS,
    PLAIN_NAMES,
    UNSAFE_IDS,
    forge,
    replace_with_link,
)
from test_timestamp import SIGNED_AT, TST_INFO, LocalTsa, der, integer, oid
from test_web import (
    add_synthetic_web_artifact,
    add_video_with_keyframes_artifact,
    make_exif_jpeg,
    make_png,
)

from evault import crypto, db, web


def make_rich_case(out: Path) -> None:
    """A valid case with every kind of artifact, Arabic names, and two private timestamps."""
    case = out / "قضية 7"
    assert run("init", case).exit_code == 0
    when = datetime(2026, 12, 28, 9, 30, tzinfo=UTC)
    title = "بيان صحفي <b>رسمي</b> — Press & Statement"
    pages = [
        add_synthetic_web_artifact(case, when, "https://a.example/?q=1&x='", title, "ملاحظة", ["عاجل"]),
        add_synthetic_web_artifact(case, when, "https://b.example/", "", None, ["osint", "عاجل"]),
    ]
    add_video_with_keyframes_artifact(case, when + timedelta(days=1), "شهادة", ["فيديو", "field"])

    tsa = LocalTsa(out / "roots.pem")
    for page in pages:
        manifest = (page / "manifest.json").read_bytes()
        request = TimestampRequestBuilder(data=manifest, hash_algorithm=HashAlgorithm.SHA256).build()
        (page / "manifest.json.tsr").write_bytes(tsa.reply(request.as_bytes()))

    text_chunk = b"tEXtComment\x00caf\xc3\xa9"
    text_chunk = (len(text_chunk) - 4).to_bytes(4) + text_chunk + b"\0\0\0\0"
    png = make_png()
    for name, data in {
        "دليل #1 & 50%.jpg": make_exif_jpeg(),
        "تقرير.txt": "وثيقة رسمية".encode(),
        "with text.png": png[:33] + text_chunk + png[33:],
        "voice.mp3": b"ID3",
        "no extension": b"x" * 1500,
        "UPPER.JPG": make_exif_jpeg()[:150],
    }.items():
        (out / name).write_bytes(data)
        args = ["--source-url", "https://x.example/ا", "--note", "ملاحظة", "--tags", "exif, دليل,"]
        assert run("ingest-file", case, out / name, *args, "--no-tsa").exit_code == 0

    folder = case / "artifacts" / db.new_artifact_id(when)
    (folder / "raw_media").mkdir(parents=True)
    exif = {"Make": "Sony", "Zoom": 1.5, "Big": 12345678, "Flash": False, "List": [1], "GPSLatitude": 23.5}
    exif |= {"GPSLongitude": 58, "Artist": "", "FileSize": "1 MB", "Rating": 5}
    info = {"width": 1920, "height": 1080, "duration": 61, "vcodec": "h264", "acodec": "none"}
    for name, data in {
        "raw_media/interview.mp4": b"mp4",
        "raw_media/interview.info.json": json.dumps(info).encode(),
        "thumbnail.png": png,
        "exif.json": json.dumps([exif]).encode(),
    }.items():
        (folder / name).write_bytes(data)
    meta = {"title": "مقابلة", "size_bytes": 3_500_000, "original_mtime_utc": "2026-01-02T03:04:05.5+04:00"}
    db.add_artifact(folder, when, "interview.mp4", None, None, ["interview"], meta, {"exiftool": "13.0"})


def make_forged_cases(out: Path) -> None:
    """One case that points at a real folder outside it, and one with every kind of odd ID."""
    outside = out / "outside"
    outside.mkdir()
    (outside / "manifest.json").write_bytes(EMPTY_MANIFEST)
    db.init_case(out / "outside only")
    forge(out / "outside only", str(outside))
    db.init_case(out / "odd ids")
    for artifact_id in (*UNSAFE_IDS, *PLAIN_NAMES):
        forge(out / "odd ids", artifact_id)


def make_linked_cases(out: Path) -> None:
    """One case with each kind of link, and one whose whole artifacts folder is a link.

    Prints a URL past each link.
    """
    for case in ("some", "all"):
        db.init_case(out / case)
    urls = []
    for number, (place, kind) in enumerate(LINKS):
        case = "all" if place == "artifacts" else "some"
        try:
            urls.append(replace_with_link(out / case, out / f"outside {number}", place, kind)[1])
        except OSError:
            assert kind == "symlink", "only symlinks need a Windows permission"
    print(json.dumps(urls))


def forge_case(case: Path, network_path: Path) -> None:
    """A case that names network_path in case.db and, where Windows allows, in a link."""
    db.init_case(case)
    forge(case, str(network_path))
    forge(case, "link")
    try:
        (case / "artifacts" / "link").symlink_to(network_path)
    except OSError:
        pass


# Everything below builds timestamps from authorities that are flawed or unusual in one way each.

HASHES = {
    "sha1": (oid("1.3.14.3.2.26"), hashes.SHA1()),
    "sha256": (oid("2.16.840.1.101.3.4.2.1"), hashes.SHA256()),
    "sha384": (oid("2.16.840.1.101.3.4.2.2"), hashes.SHA384()),
    "sha512": (oid("2.16.840.1.101.3.4.2.3"), hashes.SHA512()),
}
KEYS = {
    "p256": lambda: ec.generate_private_key(ec.SECP256R1()),
    "p384": lambda: ec.generate_private_key(ec.SECP384R1()),
    "p521": lambda: ec.generate_private_key(ec.SECP521R1()),
    "rsa": lambda: rsa.generate_private_key(65537, 2048),
}
TIME_STAMPING = x509.ExtendedKeyUsageOID.TIME_STAMPING
CODE_SIGNING = x509.ExtendedKeyUsageOID.CODE_SIGNING
UNKNOWN = x509.ObjectIdentifier("1.2.3.4.5")
PAST = (SIGNED_AT - timedelta(9), SIGNED_AT - timedelta(5))
FUTURE = (SIGNED_AT + timedelta(5), SIGNED_AT + timedelta(9))
VALID = (SIGNED_AT - timedelta(1), SIGNED_AT + timedelta(1))
MANIFEST = b'{"files":{}}'


def usage(*names):
    fields = "digital_signature content_commitment key_encipherment data_encipherment key_agreement"
    fields += " key_cert_sign crl_sign encipher_only decipher_only"
    return x509.KeyUsage(**{name: name in names for name in fields.split()})


def ca(is_ca=True, path_length=None):
    return x509.BasicConstraints(is_ca, path_length)


def eku(*usages):
    return x509.ExtendedKeyUsage(usages)


def certificate(name, key, issuer, issuer_key, extensions, valid=VALID, critical=True):
    builder = x509.CertificateBuilder(
        x509.Name.from_rfc4514_string(issuer),
        x509.Name.from_rfc4514_string(name),
        key.public_key(),
        x509.random_serial_number(),
        *valid,
    )
    for extension in extensions:
        builder = builder.add_extension(extension, critical)
    return builder.sign(issuer_key, hashes.SHA256())


def reply(
    key, leaf, certificates, *, hash="sha256", imprint="sha256", time=b"20260102030405Z",
    attributes=True, reorder=False, declared=None, digest=None, status=0, signers=1,
):  # fmt: skip
    def algorithm(name):
        return der(0x30, HASHES[name][0])

    def hashed(name, data):
        return der(0x04, hashlib.new(name, data).digest())

    info = der(
        0x30,
        integer(1),
        oid("1.2.3.4"),
        der(0x30, algorithm(imprint), hashed(imprint, MANIFEST)),
        integer(1),
        der(0x18, time),
    )
    signed = [
        der(0x30, oid("1.2.840.113549.1.9.3"), der(0x31, TST_INFO)),
        der(0x30, oid("1.2.840.113549.1.9.4"), der(0x31, hashed(hash, digest or info))),
    ]
    message = der(0x31, *sorted(signed)) if attributes else info
    if isinstance(key, rsa.RSAPrivateKey):
        signature = key.sign(message, padding.PKCS1v15(), HASHES[hash][1])
        scheme = der(0x30, oid("1.2.840.113549.1.1.1"), b"\x05\x00")
    else:
        signature = key.sign(message, ec.ECDSA(HASHES[hash][1]))
        scheme = der(0x30, oid("1.2.840.10045.4.3.2"))
    signer = der(
        0x30,
        integer(1),
        der(0x30, leaf.issuer.public_bytes(), integer(leaf.serial_number)),
        algorithm(hash),
        *([der(0xA0, *sorted(signed, reverse=reorder))] if attributes else []),
        scheme,
        der(0x04, signature),
    )
    encoded = sorted(c.public_bytes(serialization.Encoding.DER) for c in certificates)
    signed_data = der(
        0x30,
        integer(3),
        der(0x31, algorithm(declared or hash)),
        der(0x30, TST_INFO, der(0xA0, der(0x04, info))),
        *([der(0xA0, *encoded)] if encoded else []),
        der(0x31, *[signer] * signers),
    )
    token = der(0x30, oid("1.2.840.113549.1.7.2"), der(0xA0, signed_data))
    return der(0x30, der(0x30, integer(status)), token)


def make_odd_authorities(out: Path) -> None:
    trusted, replies = [], {}

    def add(
        name, leaf=(eku(TIME_STAMPING),), root=(ca(),), middle=None, *, key="p256", root_key="p256",
        leaf_valid=VALID, root_valid=VALID, middle_valid=VALID, critical=True, trust="root",
        send=("leaf", "middle"), **options,
    ):  # fmt: skip
        keys = {"root": KEYS[root_key](), "middle": KEYS["p256"](), "leaf": KEYS[key]()}
        names = {part: f"CN={name} {part}" for part in keys}
        above = "root" if middle is None else "middle"
        if trust == "leaf":
            above = "leaf"
        certs = {
            "root": certificate(
                names["root"], keys["root"], names["root"], keys["root"], root, root_valid
            ),
            "middle": certificate(
                names["middle"], keys["middle"], names["root"], keys["root"], middle or (), middle_valid
            ),
            "leaf": certificate(
                names["leaf"], keys["leaf"], names[above], keys[above], leaf, leaf_valid, critical
            ),
        }
        trusted.extend(certs[part] for part in trust.split())
        sent = [certs[part] for part in send if part != "middle" or middle is not None]
        replies[name] = reply(keys["leaf"], certs["leaf"], sent, **options)

    stamping, second = eku(TIME_STAMPING), timedelta(seconds=1)
    unknown = x509.UnrecognizedExtension(UNKNOWN, b"\x05\x00")

    add("good")
    add("leaf without usage", ())
    add("leaf usage not critical", critical=False)
    add("leaf also signs code", (eku(TIME_STAMPING, CODE_SIGNING),))
    add("leaf also has an unknown usage", (eku(TIME_STAMPING, UNKNOWN),))
    add("leaf signs code", (eku(CODE_SIGNING),))
    add("leaf key usage signature", (stamping, usage("digital_signature")))
    add("leaf key usage commitment", (stamping, usage("content_commitment")))
    add("leaf key usage too wide", (stamping, usage("digital_signature", "key_encipherment")))
    add("leaf key usage wrong", (stamping, usage("key_cert_sign")))
    add("leaf unknown critical extension", (stamping, unknown))
    add("leaf expired", leaf_valid=PAST)
    add("leaf not yet valid", leaf_valid=FUTURE)
    add("leaf expires at that second", leaf_valid=(PAST[0], SIGNED_AT))
    add("leaf expired a second before", leaf_valid=(PAST[0], SIGNED_AT - second))
    add("leaf starts at that second", leaf_valid=(SIGNED_AT, FUTURE[1]))

    add("root expired", root_valid=PAST)
    add("root not yet valid", root_valid=FUTURE)
    add("root is not a CA", root=(ca(False),))
    add("root without constraints", root=())
    add("root with only key usage", root=(usage("key_cert_sign"),))
    add("root may not sign", root=(ca(), usage("crl_sign")))
    add("root for another usage", root=(ca(), eku(CODE_SIGNING)))
    add("root unknown critical extension", root=(ca(), unknown))
    add("root path limit kept", root=(ca(True, 1),), middle=(ca(),))
    add("root path limit broken", root=(ca(True, 0),), middle=(ca(),))
    add("root not trusted", trust="")

    add("middle", middle=(ca(), usage("key_cert_sign")))
    add("middle is not a CA", middle=(ca(False),))
    add("middle without constraints", middle=())
    add("middle may not sign", middle=(ca(), usage("crl_sign")))
    add("middle for another usage", middle=(ca(), eku(CODE_SIGNING)))
    add("middle unknown critical extension", middle=(ca(), unknown))
    add("middle expired", middle=(ca(),), middle_valid=PAST)
    add("middle not sent", middle=(ca(),), send=("leaf",))
    add("middle only in the bundle", middle=(ca(),), send=("leaf",), trust="root middle")
    add("middle trusted without its root", middle=(ca(),), trust="middle")

    add("self-signed", trust="leaf")
    add("self-signed and expired", trust="leaf", leaf_valid=PAST)
    add("no certificates sent", send=())

    for key in ("p384", "p521", "rsa"):
        add(f"root key {key}", root_key=key)
    for key in KEYS:
        for name in HASHES:
            add(f"signed with {key} and {name}", key=key, hash=name)
    for name in ("sha1", "sha384", "sha512"):
        add(f"imprint {name}", imprint=name)

    add("no signed attributes", attributes=False)
    add("attributes out of order", reorder=True)
    add("undeclared hash", declared="sha512")
    add("wrong digest", digest=b"something else")
    add("two signers", signers=2)
    add("no signer", signers=0)
    add("refused", status=2)
    add("granted with changes", status=1)
    for time in ("05.5Z", "05.123456789Z", "05.50Z", "05", "05+0400", "Z", "60Z"):
        name = time.replace("+", " plus ")
        add(f"time ends in {name}", time=f"202601020304{time}".encode())

    db.init_case(out / "case")
    rows = []
    for name, tsr in replies.items():
        folder = out / "case" / "artifacts" / name
        folder.mkdir()
        (folder / "manifest.json").write_bytes(MANIFEST)
        (folder / "manifest.json.tsr").write_bytes(tsr)
        rows.append((name, "", "", None, None, "", hashlib.sha256(MANIFEST).hexdigest()))
    with closing(sqlite3.connect(out / "case" / "case.db")) as conn, conn:
        conn.executemany("INSERT INTO artifacts VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
    pem = serialization.Encoding.PEM
    (out / "roots.pem").write_bytes(b"".join(c.public_bytes(pem) for c in trusted))


def show_viewer_data(case: Path, ca_bundle: Path) -> None:
    print(json.dumps(web.build_case_data(case, crypto.load_roots(ca_bundle))))


def show_certifi() -> None:
    print(certifi.where())


if __name__ == "__main__":
    name, *paths = sys.argv[1:]
    globals()[name](*map(Path, paths))
