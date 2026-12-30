import hashlib
import json
import struct
import threading
from html import unescape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from conftest import rows, run
from fastapi.testclient import TestClient
from test_timestamp import tsa  # noqa: F401 - fixture: timestamps

from evault import capture_web, web

PAGE = """<!doctype html><title>Evidence é</title>
<body style="margin:0"><div style="height:3000px">visible text</div>
<script>setTimeout(() => fetch("/late"), 200)</script>"""
PAGES = {
    "/page": (200, PAGE),
    "/late": (200, "late data"),
    "/script-redirect": (200, "<script>setTimeout(() => location = '/gone', 50)</script>"),
    "/gone": (404, "<title>Gone</title>removed"),
    "/busy": (200, "<script>setInterval(() => fetch('/late'), 100)</script>"),
}


@pytest.fixture
def site():
    stop = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/hang":
                stop.wait()
                return
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/page")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            status, body = PAGES.get(self.path, (404, ""))
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body.encode())))
            self.end_headers()
            self.wfile.write(body.encode())

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    stop.set()
    server.shutdown()
    server.server_close()


def capture(case, url):
    result = run("capture-url", case, url)
    assert result.exit_code == 0, result.output
    [folder] = (case / "artifacts").iterdir()
    return folder, json.loads((folder / "web_capture" / "meta.json").read_bytes())


def test_capture_saves_hashes_and_indexes_everything(case, site):
    folder, meta = capture(case, f"{site}/redirect")
    out = folder / "web_capture"

    files = {f"web_capture/{n}" for n in ("capture.har", "fullpage.png", "page.mhtml", "meta.json")}
    manifest_bytes = (folder / "manifest.json").read_bytes()
    manifest = json.loads(manifest_bytes)
    assert manifest["files"] == {
        name: hashlib.sha256((folder / name).read_bytes()).hexdigest() for name in files
    }
    assert manifest["tool_versions"].keys() == {"evault", "python", "playwright", "chromium"}
    assert not any(f.stat().st_mode & 0o222 for f in out.iterdir())

    png = (out / "fullpage.png").read_bytes()
    assert png.startswith(b"\x89PNG")
    assert struct.unpack(">II", png[16:24]) == (1280, 3000)
    assert b"visible text" in (out / "page.mhtml").read_bytes()

    entries = json.loads((out / "capture.har").read_bytes())["log"]["entries"]
    traffic = {e["request"]["url"]: e for e in entries}
    # /late is only requested after load, so it proves the network-idle wait.
    assert {f"{site}/redirect", f"{site}/page", f"{site}/late"} <= traffic.keys()
    sent_headers = {h["name"].lower(): h["value"] for h in traffic[f"{site}/page"]["request"]["headers"]}

    assert meta == {
        "final_url": f"{site}/page",
        "http_status": 200,
        "title": "Evidence é",
        "viewport": {"width": 1280, "height": 720},
        "user_agent": sent_headers["user-agent"],
        "captured_utc": manifest["created_utc"],
    }
    assert rows(case) == [
        {
            "id": folder.name,
            "created_utc": manifest["created_utc"],
            "filename": "page.mhtml",
            "source_url": f"{site}/redirect",
            "note": None,
            "tags": "",
            "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        }
    ]
    assert run("verify", case).exit_code == 0
    assert {p.name for p in case.iterdir()} == {"case.db", "artifacts"}


def test_script_redirect_records_status_of_the_captured_page(case, site):
    _, meta = capture(case, f"{site}/script-redirect")
    assert (meta["final_url"], meta["http_status"], meta["title"]) == (f"{site}/gone", 404, "Gone")


def test_capture_never_uses_system_temp(case, site, tmp_path, monkeypatch):
    for name in ("TEMP", "TMP", "TMPDIR"):
        monkeypatch.setenv(name, str(tmp_path / "does-not-exist"))
    capture(case, f"{site}/gone")


@pytest.mark.parametrize("path", ["/hang", "/busy", None])
def test_failed_capture_leaves_nothing_behind(case, site, path):
    # Port 1 refuses connections; /hang never answers; /busy never goes network-idle.
    url = site + path if path else "http://127.0.0.1:1/"
    result = run("capture-url", case, url, "--timeout", "2")
    assert result.exit_code == 1
    assert "Capture failed, nothing saved" in result.output
    assert rows(case) == []
    assert list((case / "artifacts").iterdir()) == []
    assert {p.name for p in case.iterdir()} == {"case.db", "artifacts"}
    assert run("verify", case).exit_code == 0


@pytest.mark.parametrize("url", ["file:///C:/Windows/win.ini", "about:blank", "example.com"])
def test_non_web_urls_are_refused(case, url):
    assert run("capture-url", case, url).exit_code == 2
    assert list((case / "artifacts").iterdir()) == []


def test_no_har_capture_is_intact_after_export(case, site, tsa, tmp_path):  # noqa: F811
    result = run("capture-url", case, f"{site}/page", "--no-har", "--tsa", tsa.url)
    assert result.exit_code == 0, result.output
    [folder] = (case / "artifacts").iterdir()
    files = {"fullpage.png", "page.mhtml", "meta.json"}
    assert {p.name for p in (folder / "web_capture").iterdir()} == files
    manifest = json.loads((folder / "manifest.json").read_bytes())
    assert manifest["files"].keys() == {f"web_capture/{name}" for name in files}
    viewer = TestClient(web.create_app(case, tsa.root_pem))
    [item] = viewer.get("/api/case").json()["artifacts"]
    assert (item["artifact_type"], item["integrity"]["status"]) == ("Web", "timestamped")

    for flags in ([], ["--strip-har"]):
        out = tmp_path / f"out{len(flags)}"
        result = run("export", case, "--out", out, "--ca-bundle", tsa.root_pem, *flags)
        assert (result.exit_code, result.stderr) == (0, "")
        assert "left out" not in (out / "index.html").read_text("utf-8")
        result = run("verify", out, "--ca-bundle", tsa.root_pem)
        assert result.exit_code == 0
        assert "OK: 1 artifact(s) verified, 1 timestamped" in result.stdout


def test_every_capture_command_keeps_the_note_and_tags(case, site, tmp_path):
    note, file = "ملاحظة <b>1</b>", tmp_path / "clip.bin"
    file.write_bytes(b"x")
    sources = {"ingest-file": file, "capture-media": file, "capture-url": f"{site}/page"}
    for command, source in sources.items():
        result = run(command, case, source, "--note", note, "--tags", " عاجل, press ,", "--no-tsa")
        assert result.exit_code == 0, result.output

    manifests = [json.loads(p.read_bytes()) for p in case.glob("artifacts/*/manifest.json")]
    expected = [(note, ["عاجل", "press"])] * 3
    assert [(m["metadata"]["note"], m["metadata"]["tags"]) for m in manifests] == expected
    assert [(r["note"], r["tags"]) for r in rows(case)] == [(note, "عاجل,press")] * 3
    shown = TestClient(web.create_app(case)).get("/api/case").json()["artifacts"]
    assert [(a["note"], a["tags"]) for a in shown] == expected
    assert run("export", case, "--out", tmp_path / "out").exit_code == 0
    dossier = unescape((tmp_path / "out" / "index.html").read_text("utf-8"))
    assert (dossier.count(note), dossier.count("عاجل,press")) == (3, 3)


@pytest.mark.parametrize(
    ("chosen", "has_project_folder", "searched"),
    [("chosen", True, "chosen"), (None, True, ".browsers"), (None, False, "profile")],
)
def test_where_the_browser_is_looked_for(
    case, tmp_path, monkeypatch, chosen, has_project_folder, searched
):
    project = tmp_path / ".browsers"
    if has_project_folder:
        project.mkdir()
    monkeypatch.setattr(capture_web, "PROJECT_BROWSERS", project)
    for name in ("LOCALAPPDATA", "XDG_CACHE_HOME", "HOME"):
        monkeypatch.setenv(name, str(tmp_path / "profile"))
    if chosen:
        monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(tmp_path / chosen))
    else:
        monkeypatch.delenv("PLAYWRIGHT_BROWSERS_PATH", raising=False)
    # None of the folders holds a browser, and Playwright's error names the one it looked in.
    result = run("capture-url", case, "http://127.0.0.1:1/", "--no-tsa")
    assert result.exit_code == 1
    assert str(tmp_path / searched) in result.output
