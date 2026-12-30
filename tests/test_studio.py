import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from zipfile import ZipFile

import pytest
import requests
from conftest import rows, run
from fastapi.testclient import TestClient
from test_capture_web import site  # noqa: F401 - fixture
from test_timestamp import tsa  # noqa: F401 - fixture

from evault import studio, web

ADDRESS = "http://127.0.0.1:8765"
SHORTCUT_SCRIPT = Path(__file__).parents[1] / "scripts" / "create_studio_shortcut.ps1"


@pytest.fixture(autouse=True)
def local_timestamps(monkeypatch, tsa):
    """Jobs are processes of their own, so a proxy keeps the default timestamp server local."""
    monkeypatch.setenv("HTTP_PROXY", tsa.url)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")


@pytest.fixture
def answers(monkeypatch):
    """What the user picks in the next file dialogs. Any other dialog fails the test."""
    answers = []
    monkeypatch.setattr(studio, "ask_path", lambda dialog, **options: answers.pop(0))
    return answers


class Window:
    """The studio's page, as its script uses it."""

    def __init__(self, case=None):
        self.stopped = False
        self.app = studio.create_app(case, "127.0.0.1", lambda: setattr(self, "stopped", True))
        self.client = TestClient(self.app, base_url=ADDRESS)
        page = self.client.get("/studio")
        assert page.status_code == 200
        [token] = re.findall(r'data-token="([^"]+)"', page.text)
        self.headers = {"Origin": ADDRESS, "X-Evault-Token": token}

    def post(self, path, **body):
        return self.client.post(path, json=body, headers=self.headers)

    def finish(self, response):
        assert response.status_code == 200, response.text
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            job = self.client.get(f"/api/jobs/{response.json()}").json()
            if job["state"] in ("done", "failed"):
                return job
            time.sleep(0.05)
        pytest.fail(f"job did not finish: {job}")


def test_a_whole_case_without_the_terminal(tmp_path, answers, site, tsa):  # noqa: F811
    window = Window()
    assert "Export Dossier" not in window.client.get("/studio").text
    assert window.client.get("/").status_code == 404
    assert window.post("/api/capture", action="ingest-file", source="x").status_code == 409

    case = tmp_path / "قضية الميناء"
    answers += [None, case]
    assert window.post("/api/new-case").json() is False  # Cancelled.
    assert window.post("/api/new-case").json() is True
    assert {p.name for p in case.iterdir()} == {"case.db", "artifacts"}
    page = window.client.get("/studio").text
    assert case.name in page and "Export Dossier" in page

    # Typer on Windows takes the first name for a pattern that matches the second.
    meant, other = tmp_path / "clip [1].txt", tmp_path / "clip 1.txt"
    meant.write_bytes(b"meant")
    other.write_bytes(b"other")
    answers.append(meant)
    source = window.post("/api/pick-file").json()
    assert source == str(meant)
    note = "--ملاحظة %PATH% * \"quoted\""
    job = window.finish(
        window.post("/api/capture", action="ingest-file", source=source, note=note, tags="press, عاجل", no_tsa="true")
    )
    assert (job["title"], job["state"]) == (f"Ingest File: {meant}", "done"), job
    [row] = rows(case)
    assert (row["filename"], row["note"], row["tags"]) == ("clip [1].txt", note, "press,عاجل")
    assert (case / "artifacts" / row["id"] / "raw_media" / meant.name).read_bytes() == b"meant"
    assert tsa.requests == []

    job = window.finish(window.post("/api/capture", action="capture-url", source=f"{site}/page", no_har="true"))
    assert job["state"] == "done", job
    job = window.finish(window.post("/api/capture", action="capture-media", source=source))
    assert job["state"] == "done", job
    web_folder, media_folder = (case / "artifacts" / r["id"] for r in rows(case)[1:])
    assert (web_folder / "web_capture" / "page.mhtml").is_file()
    assert not (web_folder / "web_capture" / "capture.har").exists()
    assert (media_folder / "raw_media" / meant.name).read_bytes() == b"meant"
    for folder in (web_folder, media_folder):
        assert (folder / "manifest.json.tsr").is_file()
    assert "WARNING: no timestamp" not in job["output"]
    # The timeline is the viewer's own page.
    timeline = window.client.get("/").text
    assert "Evidence é" in timeline and "Read-Only" in timeline
    assert window.client.get("/api/case").json()["summary"]["total"] == 3

    assert window.post("/api/shutdown").status_code == 200
    assert window.stopped


def test_export_as_zip_and_as_folder(case, tmp_path, answers, site):  # noqa: F811
    window = Window(case)
    job = window.finish(window.post("/api/capture", action="capture-url", source=f"{site}/page", no_tsa="true"))
    assert job["state"] == "done", job

    archive, folder = tmp_path / "out.zip", tmp_path / "out"
    answers += [None, archive, archive, folder]
    assert window.post("/api/export", kind="zip").json() is None  # Cancelled.
    job = window.finish(window.post("/api/export", kind="zip"))
    assert (job["state"], job["title"]) == ("done", f"Export Dossier: {archive}"), job
    with ZipFile(archive) as exported:
        assert any(name.endswith("capture.har") for name in exported.namelist())
    before = archive.read_bytes()
    job = window.finish(window.post("/api/export", kind="zip"))
    assert job["state"] == "failed" and "already exists" in job["output"]
    assert archive.read_bytes() == before
    job = window.finish(window.post("/api/export", kind="folder", strip_har="true"))
    assert job["state"] == "done" and "1 capture.har file(s) left out" in job["output"], job
    assert (folder / "index.html").is_file() and not list(folder.rglob("capture.har"))


def test_problems_are_shown_and_do_not_stop_the_studio(case, tmp_path, answers):
    window = Window(case)
    missing = tmp_path / "missing.txt"
    for body, problem in (
        ({"action": "ingest-file", "source": str(missing)}, "does not exist"),
        ({"action": "capture-url", "source": "file:///C:/Windows/win.ini"}, "must start with http"),
        ({"action": "ingest-file", "source": "a\0b"}, "null"),
    ):
        job = window.finish(window.post("/api/capture", **body))
        assert job["state"] == "failed" and problem in job["output"], job
    assert rows(case) == []
    assert window.post("/api/capture", action="init", source="x").status_code == 422

    damaged, empty = tmp_path / "damaged", tmp_path / "empty"
    for folder in (damaged, empty):
        folder.mkdir()
    (damaged / "case.db").write_bytes(b"not a database" * 100)
    answers += [empty, damaged, damaged, case]
    for path, problem in (
        ("/api/open-case", "no case.db"),
        ("/api/open-case", "not a database"),
        ("/api/new-case", "not a database"),
    ):
        response = window.post(path)
        assert response.status_code == 400 and problem in response.json()["detail"]
        assert case.name in window.client.get("/studio").text  # Still open.
    assert list(empty.iterdir()) == []
    assert window.post("/api/open-case").json() is True


def test_only_the_studios_own_page_can_change_anything(case, answers):
    window = Window(case)
    paths = [r.path for r in window.app.routes if "POST" in (getattr(r, "methods", None) or ())]
    assert len(paths) == 6
    good, token = window.headers, window.headers["X-Evault-Token"]
    assert token != Window(case).headers["X-Evault-Token"]
    for path in paths:
        for headers in (
            {},
            {"Origin": ADDRESS},  # A form inside a captured page.
            {**good, "X-Evault-Token": token[:-1]},
            {**good, "X-Evault-Token": "é".encode()},
            {"X-Evault-Token": token},
            {**good, "Origin": "http://attacker.example"},
            {**good, "Origin": "http://127.0.0.1:8766"},
            {**good, "Origin": "null"},
        ):
            response = window.client.post(path, json={}, headers=headers)
            assert response.status_code == 403, (path, headers)
        # A website that points its own name at this PC.
        foreign = {**good, "Host": "attacker.example:8765", "Origin": "http://attacker.example:8765"}
        assert window.client.post(path, json={}, headers=foreign).status_code == 421, path
    for path in ("/studio", "/studio/studio.js", "/api/jobs/x", "/", "/api/case"):
        assert window.client.get(path, headers={"Host": "attacker.example:8765"}).status_code == 421
    assert not window.stopped and rows(case) == []
    assert "frame-ancestors 'none'" in window.client.get("/studio").headers["Content-Security-Policy"]


def test_the_read_only_viewer_has_nothing_of_the_studio(case):
    viewer = web.create_app(case)
    assert all(route.methods <= {"GET", "HEAD"} for route in viewer.routes)
    client = TestClient(viewer, base_url=ADDRESS)
    window = Window(case)
    for route in window.app.routes:
        if "POST" in (getattr(route, "methods", None) or ()):
            assert client.post(route.path, json={}, headers=window.headers).status_code in (404, 405)
    for path in ("/studio", "/studio/studio.js", "/static/studio.js", "/api/jobs/x"):
        assert client.get(path).status_code == 404, path
    page = client.get("/").text
    for text in ("New Case", "Open Case", "Export Dossier", "Capture URL", "Quit", "token"):
        assert text not in page


def test_the_command_serves_until_quit(case):
    command = [sys.executable, "-m", "evault", "studio", str(case), "--no-browser"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, encoding="utf-8") as process:
        try:
            [url] = re.findall(r"http://127\.0\.0\.1:\d+/studio", process.stdout.readline())
            page = requests.get(url, timeout=10)
            assert case.name in page.text
            assert requests.get(url, headers={"Host": "attacker.example"}, timeout=10).status_code == 421
            [token] = re.findall(r'data-token="([^"]+)"', page.text)
            address = url.removesuffix("/studio")
            taken = run("studio", case, "--no-browser", "--port", address.rsplit(":")[-1])
            assert taken.exit_code == 1 and "Studio not started" in taken.output
            # A real request, because the offline fixture blocks requests.post.
            headers = {"Origin": address, "X-Evault-Token": token}
            assert requests.request("POST", f"{address}/api/shutdown", headers=headers, timeout=10).ok
            assert process.wait(timeout=15) == 0
        finally:
            process.kill()


def test_only_this_pc_can_use_the_studio(case):
    result = run("studio", case, "--host", "0.0.0.0")
    assert result.exit_code == 2 and "is not one of" in result.output


def test_the_window_is_edge_or_else_the_default_browser(tmp_path, monkeypatch):
    opened = []
    monkeypatch.setattr(studio.webbrowser, "open", opened.append)
    for folder in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        monkeypatch.setenv(folder, str(tmp_path))
    studio.open_window("http://x/")
    assert opened == ["http://x/"]

    monkeypatch.setattr(studio.subprocess, "Popen", opened.append)
    studio.open_window("http://x/")
    edge = tmp_path / "Microsoft" / "Edge" / "Application" / "msedge.exe"
    assert opened[1:] == [[edge, "--app=http://x/", "--inprivate"]]


@pytest.mark.skipif(os.name != "nt", reason="Windows shortcuts")
@pytest.mark.parametrize("has_uvw", [True, False])
def test_the_desktop_shortcut_starts_without_a_console(tmp_path, monkeypatch, has_uvw):
    tools = tmp_path / "tools"
    tools.mkdir()
    if has_uvw:
        (tools / "uvw.exe").write_bytes(b"")
    system = Path(os.environ["SystemRoot"], "System32")
    monkeypatch.setenv("PATH", f"{tools};{system}")
    powershell = [system / "WindowsPowerShell/v1.0/powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass"]
    subprocess.run([*powershell, "-File", SHORTCUT_SCRIPT, "-Folder", tmp_path], check=True)
    [link] = tmp_path.glob("*.lnk")
    read = f"(New-Object -ComObject WScript.Shell).CreateShortcut('{link}') | ConvertTo-Json"
    made = json.loads(subprocess.run([*powershell, "-Command", read], check=True, capture_output=True).stdout)
    repo = SHORTCUT_SCRIPT.parents[1]
    assert Path(made["WorkingDirectory"]) == repo
    if has_uvw:
        assert Path(made["TargetPath"]) == tools / "uvw.exe"
        assert made["Arguments"] == f'run --project "{repo}" evault studio'
    else:
        assert Path(made["TargetPath"]) == repo / ".venv" / "Scripts" / "pythonw.exe"
        assert made["Arguments"] == "-m evault studio"
