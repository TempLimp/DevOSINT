import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import rows, run
from typer.testing import CliRunner

from evault import crypto
from evault.cli import app

CONTENT = b"original evidence bytes"


def overwrite(path, data):
    path.chmod(0o644)
    path.write_bytes(data)


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "clip.mp4"
    path.write_bytes(CONTENT)
    return path


@pytest.fixture
def artifact(case, source):
    result = run(
        "ingest-file", case, source,
        "--source-url", "https://example.com/v", "--note", "first", "--tags", "b, a,",
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    [folder] = (case / "artifacts").iterdir()
    return folder


def assert_fails_with(case, *problems):
    result = run("verify", case)
    assert result.exit_code == 1
    assert sorted(result.output.splitlines()[:-1]) == sorted(f"{p} {path}" for p, path in problems)


def test_init_creates_case(case):
    assert (case / "artifacts").is_dir()
    assert rows(case) == []


def test_init_again_keeps_existing_artifacts(case, artifact):
    assert run("init", case).exit_code == 0
    assert len(rows(case)) == 1
    assert run("verify", case).exit_code == 0


@pytest.mark.parametrize("command", ["ingest-file", "capture-media"])
def test_installed_command_takes_arguments_literally(case, tmp_path, command):
    # CliRunner skips Typer's Windows expansion, where "clip [1].txt" is a pattern for "clip 1.txt".
    meant, other = tmp_path / "clip [1].txt", tmp_path / "clip 1.txt"
    meant.write_bytes(b"meant")
    other.write_bytes(b"other")
    note = "$PATH %PATH% clip?1.txt"
    evault = Path(sys.executable).with_name("evault")
    args = [evault, command, case, meant, "--note", note, "--no-tsa"]
    subprocess.run(args, cwd=tmp_path, check=True)
    [row] = rows(case)
    assert (row["filename"], row["note"]) == (meant.name, note)
    [saved] = (case / "artifacts").glob("*/raw_media/*")
    assert (saved.name, saved.read_bytes()) == (meant.name, b"meant")


def test_ingest_copies_read_only_and_leaves_source_alone(case, source):
    os.utime(source, (-1_000_000, -1_000_000))  # pre-1970 mtime
    before = source.stat()
    assert run("ingest-file", case, source).exit_code == 0

    [copy] = case.glob("artifacts/*/raw_media/clip.mp4")
    assert re.fullmatch(r"\d{8}_\d{6}_[0-9a-f]{8}", copy.parent.parent.name)
    assert copy.read_bytes() == source.read_bytes() == CONTENT
    assert not copy.stat().st_mode & 0o222
    after = source.stat()
    assert (after.st_mode, after.st_mtime_ns) == (before.st_mode, before.st_mtime_ns)


def test_ingest_writes_canonical_manifest_and_db_row(case, artifact):
    raw = (artifact / "manifest.json").read_bytes()
    manifest = json.loads(raw)
    assert raw == json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    assert manifest["files"] == {"raw_media/clip.mp4": hashlib.sha256(CONTENT).hexdigest()}
    assert manifest["created_utc"].endswith("+00:00")
    assert manifest["tool_versions"].keys() == {"evault", "python"}
    assert manifest["metadata"]["source_url"] == "https://example.com/v"
    assert manifest["metadata"]["tags"] == ["b", "a"]
    assert rows(case) == [
        {
            "id": artifact.name,
            "created_utc": manifest["created_utc"],
            "filename": "clip.mp4",
            "source_url": "https://example.com/v",
            "note": "first",
            "tags": "b,a",
            "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        }
    ]


@pytest.mark.parametrize("command", ["ingest-file", "capture-media", "capture-url", "verify"])
def test_commands_refuse_a_folder_that_is_not_a_case(tmp_path, source, command):
    args = {"ingest-file": [source], "capture-media": [source], "capture-url": ["http://127.0.0.1"], "verify": []}[command]
    assert run(command, tmp_path, *args).exit_code == 2
    assert list(tmp_path.iterdir()) == [source]


def test_verify_passes_untouched_case(case, artifact):
    result = run("verify", case)
    assert result.exit_code == 0
    assert result.output == "OK: 1 artifact(s) verified, 0 timestamped\n"


def test_verify_detects_one_byte_tamper(case, source, artifact):
    assert run("ingest-file", case, source).exit_code == 0  # second artifact stays clean
    target = artifact / "raw_media" / "clip.mp4"
    overwrite(target, bytes([CONTENT[0] ^ 1]) + CONTENT[1:])
    assert_fails_with(case, ("TAMPERED", target))


def test_verify_detects_missing_file(case, artifact):
    target = artifact / "raw_media" / "clip.mp4"
    target.chmod(0o644)
    target.unlink()
    assert_fails_with(case, ("MISSING", target))


def test_verify_detects_missing_manifest(case, artifact):
    target = artifact / "manifest.json"
    target.chmod(0o644)
    target.unlink()
    assert_fails_with(case, ("MISSING", target))


def test_verify_detects_missing_artifact_folder(case, artifact, tmp_path):
    artifact.rename(tmp_path / "gone")
    assert_fails_with(case, ("MISSING", artifact))


def test_verify_detects_manifest_rewritten_to_hide_a_tamper(case, artifact):
    manifest = artifact / "manifest.json"
    overwrite(artifact / "raw_media" / "clip.mp4", b"forged")
    forged = manifest.read_bytes().replace(
        hashlib.sha256(CONTENT).hexdigest().encode(), hashlib.sha256(b"forged").hexdigest().encode()
    )
    overwrite(manifest, forged)
    assert_fails_with(case, ("TAMPERED", manifest))


@pytest.mark.parametrize("data", [b"not json", b"[]", b"{}", b'{"files":null}'])
def test_verify_reports_unparseable_manifest(case, artifact, data):
    overwrite(artifact / "manifest.json", data)
    assert_fails_with(case, ("TAMPERED", artifact / "manifest.json"))


def test_verify_detects_added_file_and_unindexed_folder(case, artifact):
    extra = artifact / "raw_media" / "planted.txt"
    extra.write_bytes(b"x")
    stray = case / "artifacts" / "stray"
    stray.mkdir()
    assert_fails_with(
        case, ("UNEXPECTED", extra), ("UNINDEXED", stray), ("MISSING", stray / "manifest.json")
    )


def test_verify_reports_unreadable_file_and_keeps_going(case, source, artifact, monkeypatch):
    assert run("ingest-file", case, source).exit_code == 0
    [other] = set((case / "artifacts").iterdir()) - {artifact}
    locked, tampered = (f / "raw_media" / "clip.mp4" for f in (artifact, other))
    overwrite(tampered, b"changed")
    real = crypto.sha256_file

    def sha256_file(path):
        if path == locked:
            raise PermissionError(13, "locked", str(path))
        return real(path)

    monkeypatch.setattr(crypto, "sha256_file", sha256_file)
    assert_fails_with(case, ("UNREADABLE", locked), ("TAMPERED", tampered))


def test_non_latin_filename_survives_legacy_codepage_output(case, tmp_path):
    source = tmp_path / "دليل.txt"
    source.write_bytes(CONTENT)
    assert run("ingest-file", case, source).exit_code == 0
    [copy] = case.glob("artifacts/*/raw_media/*")
    overwrite(copy, b"changed")
    result = CliRunner(charset="cp1252").invoke(app, ["verify", str(case)])
    assert result.exit_code == 1
    assert f"TAMPERED {copy}" in result.stdout_bytes.decode("utf-8")
