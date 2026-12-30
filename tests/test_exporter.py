import hashlib
import os
import zipfile
from datetime import UTC, datetime
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit

import pytest
from conftest import run
from test_timestamp import tsa  # noqa: F401 - fixture: serves a page and timestamps
from test_web import add_synthetic_web_artifact

from evault import crypto


class Links(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.found = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.found += [value for name, value in attrs if name in ("href", "src")]


def files_in(folder):
    return {p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()}


def assert_links_are_complete(folder):
    """Every link is relative and resolves inside folder, and every file is linked."""
    html = (folder / "index.html").read_text(encoding="utf-8")
    links = Links(html).found
    assert not [link for link in links if urlsplit(link).scheme or urlsplit(link).netloc]
    targets = {unquote(urlsplit(link).path) for link in links}
    assert targets == files_in(folder) - {"index.html"}
    return html


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "دليل #1 & 50%.png"
    path.write_bytes(b"not really a picture")
    os.utime(path, (0, 0))  # 1970: before the earliest time ZIP can store
    return path


@pytest.fixture
def evidence(case, source):
    assert run("ingest-file", case, source, "--no-tsa").exit_code == 0
    [path] = case.glob("artifacts/*/raw_media/*")
    return path


def tamper(path):
    path.chmod(0o644)
    path.write_bytes(b"changed")


def test_extracted_zip_has_no_broken_links_and_still_verifies(case, source, tsa, tmp_path):  # noqa: F811
    hostile = ["--note", "<script>alert(1)</script>", "--source-url", "javascript:alert(1)"]
    assert run("ingest-file", case, source, "--tsa", tsa.url, *hostile).exit_code == 0
    assert run("capture-url", case, tsa.url, "--tsa", tsa.url).exit_code == 0
    exported = files_in(case)
    out = tmp_path / "new folder" / "dossier.zip"
    result = run("export", case, "--out", out, "--ca-bundle", tsa.root_pem)
    assert result.exit_code == 0, result.output
    assert list(out.parent.iterdir()) == [out]

    case.rename(tmp_path / "original case moved away")
    fresh = tmp_path / "fresh"
    with zipfile.ZipFile(out) as archive:
        archive.extractall(fresh)

    assert files_in(fresh) == exported | {"index.html"}
    names = {name.rsplit("/", 1)[-1] for name in exported}
    assert {"manifest.json", "manifest.json.tsr", "fullpage.png", source.name} <= names
    html = assert_links_are_complete(fresh)
    for name in exported:
        assert hashlib.sha256((fresh / name).read_bytes()).hexdigest() in html
    assert "<script" not in html
    assert "&lt;script&gt;alert(1)" in html
    assert "UNVERIFIED" not in html
    assert "FAILED" not in html
    assert html.count("Manifest signed by a trusted authority at 2026-01-02T03:04:05+00:00") == 2

    result = run("verify", fresh, "--ca-bundle", tsa.root_pem)
    assert result.exit_code == 0
    assert "OK: 2 artifact(s) verified, 2 timestamped" in result.output


def test_export_to_folder(case, evidence, tmp_path):
    out = tmp_path / "dossier"
    assert run("export", case, "--out", out).exit_code == 0
    assert files_in(out) == files_in(case) | {"index.html"}
    assert_links_are_complete(out)


def test_web_captures_are_headed_by_page_title(case, evidence, tmp_path):
    when = datetime(2026, 1, 2, tzinfo=UTC)
    add_synthetic_web_artifact(case, when, "https://a.example/", " Press <b>Statement</b> بيان ")
    add_synthetic_web_artifact(case, when, "https://b.example/", "")
    out = tmp_path / "out"
    assert run("export", case, "--out", out).exit_code == 0
    html = assert_links_are_complete(out)
    assert "<h2>Press &lt;b&gt;Statement&lt;/b&gt; بيان</h2>" in html
    assert html.count("<h2>page.mhtml</h2>") == 1  # Only the capture without a title.
    assert "<h2>دليل #1 &amp; 50%.png</h2>" in html


@pytest.mark.parametrize("name", ["out.zip", "out"])
def test_strip_har_leaves_recordings_out_and_says_so(case, tmp_path, tsa, name):  # noqa: F811
    capture = add_synthetic_web_artifact(
        case, datetime(2026, 1, 2, tzinfo=UTC), "https://a.example/", "Title"
    )
    crypto.request_timestamp(capture, tsa.url)
    own_file = tmp_path / "capture.har"  # Evidence that merely shares the name must stay.
    own_file.write_bytes(b"ingested evidence")
    assert run("ingest-file", case, own_file, "--no-tsa").exit_code == 0
    har = capture / "web_capture" / "capture.har"
    har_name = har.relative_to(case).as_posix()

    out = tmp_path / name
    result = run("export", case, "--out", out, "--strip-har", "--ca-bundle", tsa.root_pem)
    assert result.exit_code == 0
    assert result.stderr.startswith("NOTE: 1 capture.har file(s) left out")
    assert "MISSING web_capture/capture.har" in result.stderr
    if name.endswith(".zip"):
        with zipfile.ZipFile(out) as archive:
            archive.extractall(out := tmp_path / "fresh")
    assert files_in(out) == files_in(case) - {har_name} | {"index.html"}
    html = assert_links_are_complete(out)
    assert "Network recordings left out:</strong> 1 capture.har file(s)" in html
    assert "MISSING web_capture/capture.har" in html
    assert f"{har_name} (not included in this export)" in html
    assert hashlib.sha256(har.read_bytes()).hexdigest() in html

    # What both notices promise: only the recording is missing, and the timestamp still holds.
    assert run("verify", out, "--ca-bundle", tsa.root_pem).stdout.splitlines() == [
        f"TIMESTAMPED 2026-01-02T03:04:05+00:00 {out / capture.relative_to(case)}",
        f"MISSING {out / har_name}",
        "FAILED: 1 problem(s)",
    ]


def test_har_is_kept_without_the_flag(case, tmp_path):
    add_synthetic_web_artifact(case, datetime(2026, 1, 2, tzinfo=UTC), "https://a.example/", "T")
    assert run("export", case, "--out", tmp_path / "out").exit_code == 0
    assert files_in(tmp_path / "out") == files_in(case) | {"index.html"}
    assert "left out" not in assert_links_are_complete(tmp_path / "out")


def test_failing_case_is_refused(case, evidence, tmp_path):
    tamper(evidence)
    before = set(tmp_path.iterdir())
    result = run("export", case, "--out", tmp_path / "out.zip")
    assert result.exit_code == 1
    assert f"TAMPERED {evidence}" in result.stdout
    assert "Export refused" in result.stderr
    assert set(tmp_path.iterdir()) == before


def test_allow_unverified_stamps_a_banner_listing_every_problem(case, source, evidence, tmp_path):
    for _ in range(2):
        assert run("ingest-file", case, source, "--no-tsa").exit_code == 0
    broken_manifest, gone = (
        f for f in (case / "artifacts").iterdir() if f != evidence.parent.parent
    )
    tamper(evidence)
    tamper(broken_manifest / "manifest.json")
    gone.rename(tmp_path / "gone")
    unindexed = case / "artifacts" / "unindexed"
    unindexed.mkdir()
    (unindexed / "x.txt").write_bytes(b"x")

    out = tmp_path / "out"
    assert run("export", case, "--out", out, "--allow-unverified").exit_code == 0
    html = assert_links_are_complete(out)
    assert "WARNING: UNVERIFIED EXPORT" in html
    assert "Integrity check passed" not in html
    for problem in (
        f"TAMPERED: artifacts/{broken_manifest.name}/manifest.json",
        f"MISSING: artifacts/{gone.name}",
        "UNINDEXED: artifacts/unindexed",
    ):
        assert f"<li>{problem}</li>" in html
        assert f"FAILED: {problem.replace(':', '')}</dd>" in html
    assert f"<li>TAMPERED: artifacts/{evidence.parent.parent.name}/raw_media/" in html
    assert str(tmp_path) not in html


def test_export_that_fails_part_way_leaves_nothing(case, evidence, tmp_path, monkeypatch):
    def disk_full(*args):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(zipfile.ZipFile, "write", disk_full)
    before = set(tmp_path.iterdir())
    result = run("export", case, "--out", tmp_path / "out.zip")
    assert result.exit_code == 1
    assert "Export failed, nothing written" in result.stderr
    assert set(tmp_path.iterdir()) == before


def test_export_never_overwrites_or_writes_into_evidence(case, evidence, tmp_path):
    database = (case / "case.db").read_bytes()
    assert run("export", case, "--out", case / "case.db").exit_code == 2
    assert (case / "case.db").read_bytes() == database
    assert run("export", case, "--out", case / "artifacts" / "new" / "out.zip").exit_code == 2
    assert run("verify", case).exit_code == 0
