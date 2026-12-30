"""SHA-256 manifest builder, verifier, and RFC 3161 TSA client."""

import hashlib
import json
import ntpath
import re
import stat
import warnings
from datetime import datetime
from pathlib import Path
from typing import NamedTuple

import certifi
import requests
from cryptography import x509
from cryptography.utils import CryptographyDeprecationWarning
from rfc3161_client import (
    HashAlgorithm,
    PKIStatus,
    TimestampRequestBuilder,
    TimeStampResponse,
    VerificationError,
    VerifierBuilder,
    decode_timestamp_response,
)

MANIFEST = "manifest.json"
TSR = "manifest.json.tsr"
CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def sha256_file(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def is_link(path: Path) -> bool:
    """Whether path is a symlink or Windows junction. Looks at path itself, never at its target."""
    try:
        info = path.lstat()
    except (OSError, ValueError):
        return False
    # Windows sets this bit on every kind of link, but not on e.g. OneDrive files.
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_reparse_tag", 0) & 0x20000000)


def scan(folder: Path) -> tuple[list[Path], list[Path]]:
    """Return every file and every link under folder, folder included.

    Links are never followed: they could leave the case or make Windows log in to another server.
    """
    files, links, queue = [], [], [folder]
    for path in queue:
        if is_link(path):
            links.append(path)
        elif path.is_dir():
            queue.extend(path.iterdir())
        elif path.is_file():
            files.append(path)
    return files, links


def has_file(folder: Path, name: str) -> bool:
    """Whether folder itself holds a file called name. A link does not count."""
    return not (is_link(folder) or is_link(folder / name)) and (folder / name).is_file()


def hash_files(folder: Path) -> dict[str, str]:
    """Hash every file under folder except its own manifest and the timestamp of that manifest."""
    return {
        p.relative_to(folder).as_posix(): sha256_file(p)
        for p in scan(folder)[0]
        if p not in (folder, folder / MANIFEST, folder / TSR)
    }


def canonical_json(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def write_manifest(folder: Path, fields: dict) -> str:
    """Write the canonical manifest and return its own SHA-256."""
    data = canonical_json({**fields, "files": hash_files(folder)})
    path = folder / MANIFEST
    path.write_bytes(data)
    path.chmod(0o444)
    return hashlib.sha256(data).hexdigest()


def verify_artifact(folder: Path, manifest_sha256: str | None) -> dict[Path, str]:
    """Return {path: problem}, empty if intact. manifest_sha256 is the hash case.db recorded."""
    manifest = folder / MANIFEST
    problems = dict.fromkeys(scan(folder)[1], "TAMPERED")
    for path in (folder, manifest):
        if path in problems:
            return problems
        if not path.exists():
            return {**problems, path: "MISSING"}

    if manifest_sha256 and sha256_file(manifest) != manifest_sha256:
        problems[manifest] = "TAMPERED"
    try:
        expected = dict(json.loads(manifest.read_bytes())["files"])
    except (ValueError, KeyError, TypeError):
        return {**problems, manifest: "TAMPERED"}

    actual = hash_files(folder)
    for name in expected.keys() | actual.keys():
        if name not in actual:
            problems.setdefault(folder / name, "MISSING")
        elif name not in expected:
            problems[folder / name] = "UNEXPECTED"
        elif actual[name] != expected[name]:
            problems[folder / name] = "TAMPERED"
    return problems


def _der_span(data: bytes, pos: int) -> tuple[int, int]:
    """Return where the content of the DER element at pos starts and ends."""
    length, start = data[pos + 1], pos + 2
    if length & 0x80:
        size = length & 0x7F
        length, start = int.from_bytes(data[start : start + size]), start + size
    return start, start + length


def _decode_tsr(raw: bytes) -> TimeStampResponse:
    """Decode a TSA reply, first putting its embedded certificates in DER order.

    rfc3161-client rejects any other order, and DigiCert sends another order. The
    certificate list is not covered by the signature and its order carries no meaning.
    """
    try:
        pos = 0
        # Siblings to skip at each level: reply > token > content > SignedData > certificates.
        for skip in (1, 1, 0, 3):
            pos = _der_span(raw, pos)[0]
            for _ in range(skip):
                pos = _der_span(raw, pos)[1]
        if raw[pos] == 0xA0:
            start, end = _der_span(raw, pos)
            certificates = []
            pos = start
            while pos < end:
                cert_end = _der_span(raw, pos)[1]
                certificates.append(raw[pos:cert_end])
                pos = cert_end
            raw = raw[:start] + b"".join(sorted(certificates)) + raw[end:]
    except IndexError:
        pass  # Not a granted reply; the decoder reports what is wrong with it.
    return decode_timestamp_response(raw)


def request_timestamp(folder: Path, tsa_url: str) -> None:
    """Have a TSA sign folder's manifest and save its raw reply as manifest.json.tsr.

    Saves nothing and raises OSError (which covers requests' errors) or ValueError on failure.
    """
    data = (folder / MANIFEST).read_bytes()
    request = TimestampRequestBuilder().data(data).hash_algorithm(HashAlgorithm.SHA256).build()
    reply = requests.post(
        tsa_url,
        data=request.as_bytes(),
        headers={"Content-Type": "application/timestamp-query"},
        timeout=10,
    )
    reply.raise_for_status()
    tsr = _decode_tsr(reply.content)
    # Checked now because a useless reply, once saved, would fail every later verify.
    if tsr.status != PKIStatus.GRANTED:
        raise ValueError(f"TSA refused the request (status {tsr.status})")
    if (tsr.tst_info.nonce, tsr.tst_info.message_imprint.message) != (
        request.nonce,
        request.message_imprint.message,
    ):
        raise ValueError("TSA reply is for a different request")
    path = folder / TSR
    path.write_bytes(reply.content)
    path.chmod(0o444)


def load_roots(ca_bundle: Path | None) -> list[x509.Certificate]:
    """Load certifi's roots plus those in ca_bundle. Raises ValueError if that is not PEM."""
    roots = []
    with warnings.catch_warnings():
        # certifi ships a root whose serial number cryptography warns about.
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        for path in filter(None, (certifi.where(), ca_bundle)):
            roots += x509.load_pem_x509_certificates(Path(path).read_bytes())
    return roots


def verify_timestamp(folder: Path, roots: list[x509.Certificate]) -> datetime | None:
    """Return the time a TSA signed folder's manifest, or None if there is no timestamp.

    Works offline. Raises VerificationError if the timestamp is not valid.
    """
    if not (has_file(folder, TSR) and has_file(folder, MANIFEST)):
        return None
    raw, message = (folder / TSR).read_bytes(), (folder / MANIFEST).read_bytes()
    try:
        tsr = _decode_tsr(raw)
        VerifierBuilder(roots=roots).build().verify_message(tsr, message)
        return tsr.tst_info.gen_time
    except Exception as e:
        # Corrupt certificates raise assorted types; one bad file must not stop the whole verify.
        raise VerificationError(str(e)) from e


class Verdict(NamedTuple):
    """One artifact's state. It is intact if problems is empty."""

    problems: dict[Path, str]
    signed_at: datetime | None
    timestamp_error: str | None


def is_plain_name(name: str) -> bool:
    """Whether name can only mean a folder directly inside its parent. Never looks at the disk.

    Windows rules apply on every system, because cases move between them.
    """
    return not (
        name in ("", ".", "..")
        or set("/\\:").intersection(name)
        or CONTROL_CHARACTERS.search(name)
        or ntpath.isreserved(name)
    )


def verify_case(
    case_dir: Path, index: dict[str, str], roots: list[x509.Certificate]
) -> dict[Path, Verdict]:
    """Check every artifact known to index (id -> manifest SHA-256) or found on disk.

    The CLI, exporter and web viewer all use this, so their verdicts cannot differ.
    """
    root = case_dir / "artifacts"
    if is_link(root):
        return {root: Verdict({root: "TAMPERED"}, None, None)}
    on_disk = {p.name for p in root.iterdir()} if root.is_dir() else set()
    verdicts = {}
    # A forged ID could name any folder or server, so it must never become part of a path.
    if forged := sorted(name for name in index if not is_plain_name(name)):
        index = {name: sha256 for name, sha256 in index.items() if is_plain_name(name)}
        ids = ", ".join(f'"{CONTROL_CHARACTERS.sub("\ufffd", name)}"' for name in forged)
        database = case_dir / "case.db"
        problems = {database: f"TAMPERED (invalid artifact ID {ids})"}
        verdicts[database] = Verdict(problems, None, None)
    for name in sorted(index.keys() | on_disk):
        folder = root / name
        problems: dict[Path, str] = {}
        signed_at = timestamp_error = None
        try:
            problems = verify_artifact(folder, index.get(name))
            signed_at = verify_timestamp(folder, roots)
        except VerificationError as e:
            problems[folder / TSR] = "BAD_TIMESTAMP"
            timestamp_error = str(e)
        except OSError as e:
            # shortcut: hides other problems in the same artifact, go per-file once artifacts hold many files
            problems[Path(e.filename or folder)] = "UNREADABLE"
        if name not in index:
            problems.setdefault(folder, "UNINDEXED")
        verdicts[folder] = Verdict(problems, signed_at, timestamp_error)
    return verdicts
