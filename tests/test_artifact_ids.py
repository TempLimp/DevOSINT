"""Neither an ID in case.db nor a link on disk may lead out of the case."""

import hashlib
import io
import os
import sqlite3
import subprocess
from contextlib import closing
from datetime import UTC, datetime
from urllib.parse import quote

import pytest
from conftest import run
from fastapi.testclient import TestClient
from test_web import add_synthetic_web_artifact

from evault import crypto, web

EMPTY_MANIFEST = b'{"files":{}}'
UNSAFE_IDS = [
    "\\\\attacker.invalid\\share\\ev",
    "//attacker.invalid/share/ev",
    "\\\\?\\UNC\\attacker.invalid\\share\\ev",
    "\\\\.\\pipe\\ev",
    "C:\\Windows",
    "C:",
    "Z:ev",
    "\\Windows",
    "",
    ".",
    "..",
    "a/b",
    "a\\b",
    "file:stream",
    "nul\0",
    "escape\x1b[2J",
    "c1\x9b2J",
    "NUL",
    "com1.txt",
    "LPT¹",
    "conin$",
    "dot.",
    "space ",
    "wild*",
]
PLAIN_NAMES = ["20261230_120000_0a1b2c3d", "قضية 7", "a..b", "control", "com10"]


def forge(case, artifact_id):
    """Index an artifact whose recorded hash is right for an empty manifest."""
    sha256 = hashlib.sha256(EMPTY_MANIFEST).hexdigest()
    with closing(sqlite3.connect(case / "case.db")) as conn, conn:
        conn.execute(
            "INSERT INTO artifacts VALUES (?, '', '', NULL, NULL, '', ?)", (artifact_id, sha256)
        )


@pytest.fixture
def looked_up(monkeypatch):
    """(function, path) of everything handed to the operating system. Only lstat follows no links."""
    paths = set()

    def spy_on(module, name):
        real = getattr(module, name)

        def spy(path, *args, **kwargs):
            assert "attacker.invalid" not in str(path), "stopped before the network"
            paths.add((name, str(path)))
            return real(path, *args, **kwargs)

        monkeypatch.setattr(module, name, spy)

    for name in ("exists", "isfile", "isdir", "realpath"):
        spy_on(os.path, name)
    for name in ("stat", "lstat", "listdir", "scandir"):
        spy_on(os, name)
    spy_on(io, "open")
    return paths


def test_real_folder_outside_the_case_is_not_accepted_as_evidence(case, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "manifest.json").write_bytes(EMPTY_MANIFEST)
    forge(case, str(outside))
    forge(case, "../../outside")

    result = run("verify", case)
    assert result.exit_code == 1
    problem = f'TAMPERED (invalid artifact ID "../../outside", "{outside}") {case / "case.db"}'
    assert result.stdout.splitlines() == [problem, "FAILED: 1 problem(s)"]


@pytest.mark.parametrize("artifact_id", UNSAFE_IDS)
def test_unsafe_id_is_refused_without_looking_it_up(case, tmp_path, looked_up, artifact_id):
    forge(case, artifact_id)
    result = run("verify", case)
    assert (result.exit_code, result.stdout.count("invalid artifact ID")) == (1, 1)
    assert not any(c in result.stdout for c in "\0\x1b\x9b"), "could control the terminal"

    refused = run("export", case, "--out", tmp_path / "refused")
    assert refused.exit_code == 1
    assert not (tmp_path / "refused").exists()
    assert run("export", case, "--out", tmp_path / "out", "--allow-unverified").exit_code == 0
    assert "invalid artifact ID" in (tmp_path / "out" / "index.html").read_text("utf-8")

    client = TestClient(web.create_app(case))
    assert client.get("/").status_code == 200
    [shown] = client.get("/api/case").json()["artifacts"]
    assert (shown["id"], shown["integrity"]["status"]) == ("case.db", "tampered")
    link = f"/artifacts/{quote(artifact_id, safe='')}/files/manifest.json"
    assert client.get(link).status_code == 404

    root = case / "artifacts"
    target = root / artifact_id
    paths = {path for _, path in looked_up}
    assert str(root) in paths
    assert not {str(target), str(target / "manifest.json")} & (paths - {str(root)})


@pytest.mark.parametrize("name", PLAIN_NAMES)
def test_plain_names_are_allowed(name):
    assert crypto.is_plain_name(name)


# What to replace by a link of which kind. "ID" stands for a web capture, "stray" does not exist.
LINKS = [
    ("artifacts", "junction"),
    ("artifacts/ID", "junction"),
    ("artifacts/ID/web_capture", "junction"),
    ("artifacts/stray", "junction"),
    ("artifacts/ID", "symlink"),
    ("artifacts/ID/web_capture", "symlink"),
    ("artifacts/ID/web_capture/page.mhtml", "symlink"),
    ("artifacts/ID/manifest.json", "symlink"),
    ("artifacts/ID/manifest.json.tsr", "symlink"),
]


def replace_with_link(case, outside, place, kind):
    """Move part of a new web capture out of the case, leaving a link. Return (link, URL past it)."""
    folder = add_synthetic_web_artifact(
        case, datetime(2026, 12, 30, tzinfo=UTC), "https://example.com/", "Title from meta.json"
    )
    link = case / place.replace("ID", folder.name)
    if link.exists():
        link.rename(outside)
    elif link.name == "stray":
        outside.mkdir()
        (outside / "manifest.json").write_bytes(EMPTY_MANIFEST)
    else:
        outside.write_bytes(b"not a timestamp")
    past_link = next((link / p.relative_to(outside) for p in outside.rglob("*.*") if p.is_file()), link)
    if kind == "junction":
        subprocess.run(["cmd", "/c", "mklink", "/J", link, outside], check=True, capture_output=True)
    else:
        link.symlink_to(outside, target_is_directory=outside.is_dir())
    artifact_id, *rest = past_link.relative_to(case / "artifacts").parts
    return link, f"/artifacts/{artifact_id}/files/{'/'.join(rest)}"


@pytest.mark.parametrize(("place", "kind"), LINKS)
def test_links_are_refused_without_following_them(case, tmp_path, looked_up, place, kind):
    if kind == "junction" and os.name != "nt":
        pytest.skip("only Windows has junctions")
    try:
        link, url = replace_with_link(case, tmp_path / "outside", place, kind)
    except OSError as e:
        pytest.skip(f"this account may not create symlinks: {e}")
    looked_up.clear()

    # The linked files are the originals, so only the link itself can fail the case.
    result = run("verify", case)
    assert result.exit_code == 1
    assert f"TAMPERED {link}" in result.stdout.splitlines()

    assert run("export", case, "--out", tmp_path / "refused").exit_code == 1
    assert not (tmp_path / "refused").exists()
    out = tmp_path / "out"
    assert run("export", case, "--out", out, "--allow-unverified", "--strip-har").exit_code == 0
    copy = out / link.relative_to(case)
    assert not (copy.exists() or copy.is_symlink())
    dossier = (out / "index.html").read_text("utf-8")
    assert f"<li>TAMPERED: {link.relative_to(case).as_posix()}</li>" in dossier
    has_title = any(out.glob("artifacts/*/web_capture/meta.json"))
    assert ("Title from meta.json" in dossier) == has_title

    client = TestClient(web.create_app(case))
    assert client.get("/").status_code == 200
    assert client.get("/api/case").json()["summary"]["tampered"] == 1
    assert client.get(url).status_code == 404

    followed = {path for name, path in looked_up if name != "lstat"}
    assert str(case / "case.db") in followed
    beyond = [f"{path}{os.sep}" for path in (link, tmp_path / "outside")]
    assert not [path for path in followed if f"{path}{os.sep}".startswith(tuple(beyond))]


def test_case_database_may_not_be_a_link(case, tmp_path):
    (case / "case.db").rename(tmp_path / "outside.db")
    try:
        (case / "case.db").symlink_to(tmp_path / "outside.db")
    except OSError as e:
        pytest.skip(f"this account may not create symlinks: {e}")
    assert run("verify", case).exit_code == 2
