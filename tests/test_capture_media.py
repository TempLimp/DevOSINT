import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.metadata import version

import pytest
from conftest import rows, run
from fastapi.testclient import TestClient

from evault import capture_media, web

REAL_FFMPEG = capture_media.find_tool("ffmpeg") and capture_media.find_tool("ffprobe")

FAKE_EXIFTOOL = """import json, sys
if "-ver" in sys.argv:
    print("13.10")
else:
    print(json.dumps([{"Make": MAKE, "Bytes": len(sys.stdin.buffer.read())}]))
"""


def fake_tool(folder, name, script):
    """Install a Python script as a program that shutil.which can find."""
    folder.mkdir(exist_ok=True)
    code = folder / f"{name}_code.py"
    code.write_text(script, encoding="utf-8")
    if os.name == "nt":
        (folder / f"{name}.cmd").write_text(f'@"{sys.executable}" "{code}" %*\n')
    else:
        (folder / name).write_text(f'#!/bin/sh\nexec "{sys.executable}" "{code}" "$@"\n')
        (folder / name).chmod(0o755)


@pytest.fixture
def no_tools(tmp_path, monkeypatch):
    """Point ./bin and PATH at empty folders, and return (bin, path folder)."""
    project_bin, on_path = tmp_path / "bin", tmp_path / "path"
    project_bin.mkdir()
    on_path.mkdir()
    monkeypatch.setattr(capture_media, "PROJECT_BIN", project_bin)
    monkeypatch.setenv("PATH", str(on_path))
    return project_bin, on_path


@pytest.fixture
def clip(tmp_path):
    path = tmp_path / "مقطع #1 & 50%.mp4"
    path.write_bytes(b"not really a video")
    return path


def captured(case, result):
    """Check a successful capture and return its folder and manifest."""
    assert result.exit_code == 0, result.output
    [folder] = (case / "artifacts").iterdir()
    assert result.stdout == f"{folder}\n"
    assert {p.name for p in case.iterdir()} == {"case.db", "artifacts"}
    assert run("verify", case).exit_code == 0
    return folder, json.loads((folder / "manifest.json").read_bytes())


def test_missing_tools_warn_but_keep_the_media(case, clip, no_tools):
    args = ["--note", "n", "--tags", "a, b", "--no-tsa"]
    result = run("capture-media", case, clip, *args)
    folder, manifest = captured(case, result)
    assert f"WARNING: no EXIF metadata for {clip.name}: exiftool not found" in result.stderr
    assert "ffprobe not found" in result.stderr

    copy = folder / "raw_media" / clip.name
    assert copy.read_bytes() == clip.read_bytes() == b"not really a video"
    assert not copy.stat().st_mode & 0o222
    assert list(manifest["files"]) == [f"raw_media/{clip.name}"]
    assert manifest["tool_versions"].keys() == {"evault", "python"}
    assert manifest["metadata"]["original_filename"] == clip.name
    [row] = rows(case)
    assert (row["filename"], row["source_url"], row["note"], row["tags"]) == (clip.name, None, "n", "a,b")


def test_failing_tool_warns_with_its_own_message(case, clip, no_tools):
    fake_tool(no_tools[0], "exiftool", "import sys; sys.exit('File format error')")
    result = run("capture-media", case, clip, "--no-tsa")
    _, manifest = captured(case, result)
    assert f"no EXIF metadata for {clip.name}: File format error" in result.stderr
    assert "exiftool" not in manifest["tool_versions"]


def test_project_bin_wins_over_path_and_current_folder_is_ignored(
    case, clip, no_tools, tmp_path, monkeypatch
):
    project_bin, on_path = no_tools
    planted = tmp_path / "evidence"
    fake_tool(planted, "exiftool", FAKE_EXIFTOOL.replace("MAKE", "'planted'"))
    monkeypatch.chdir(planted)
    assert capture_media.find_tool("exiftool") is None

    fake_tool(on_path, "exiftool", FAKE_EXIFTOOL.replace("MAKE", "'path'"))
    assert capture_media.find_tool("exiftool").startswith(str(on_path))

    fake_tool(project_bin, "exiftool", FAKE_EXIFTOOL.replace("MAKE", "'bin'"))
    folder, manifest = captured(case, run("capture-media", case, clip, "--no-tsa"))
    exif = json.loads((folder / "analysis" / f"{clip.name}.exif.json").read_bytes())
    assert exif == [{"Make": "bin", "Bytes": len(b"not really a video")}]
    assert manifest["tool_versions"]["exiftool"] == "13.10"


@pytest.mark.skipif(not REAL_FFMPEG, reason="needs ffmpeg and ffprobe in ./bin or on PATH")
def test_local_video_gets_stream_details_and_keyframes(case, clip):
    ffmpeg = capture_media.find_tool("ffmpeg")
    source = ["-f", "lavfi", "-i", "testsrc=duration=4:size=320x180:rate=10"]
    subprocess.run([ffmpeg, "-y", "-v", "error", *source, "-g", "10", str(clip)], check=True)
    before = clip.read_bytes()

    folder, manifest = captured(case, run("capture-media", case, clip, "--no-tsa"))
    assert clip.read_bytes() == before == (folder / "raw_media" / clip.name).read_bytes()
    probe = (folder / "analysis" / f"{clip.name}.ffprobe.json").read_bytes()
    assert json.loads(probe)["streams"][0]["width"] == 320
    # One keyframe a second, so at most one per second and none repeated.
    frames = sorted(p.name for p in (folder / "keyframes").iterdir())
    assert frames == ["01_001.jpg", "01_002.jpg", "01_003.jpg", "01_004.jpg"]
    assert {"ffmpeg", "ffprobe"} <= manifest["tool_versions"].keys()
    assert case.name.encode() not in probe and b".capture_" not in probe

    [item] = TestClient(web.create_app(case)).get("/api/case").json()["artifacts"]
    assert item["artifact_type"] == "Media"
    assert (item["preview"]["kind"], item["preview"]["total_keyframes"]) == ("keyframes", 4)


@pytest.mark.skipif(not REAL_FFMPEG, reason="needs ffmpeg and ffprobe in ./bin or on PATH")
def test_picture_and_audio_get_no_keyframes(tmp_path):
    ffmpeg = capture_media.find_tool("ffmpeg")
    for name, source in [("a.png", "testsrc=size=64x64"), ("a.wav", "sine=duration=1")]:
        case, file = tmp_path / f"case {name}", tmp_path / name
        extra = ["-frames:v", "1"] if name == "a.png" else []
        subprocess.run([ffmpeg, "-v", "error", "-f", "lavfi", "-i", source, *extra, str(file)], check=True)
        assert run("init", case).exit_code == 0
        folder, _ = captured(case, run("capture-media", case, file, "--no-tsa"))
        assert (folder / "analysis" / f"{name}.ffprobe.json").is_file()
        assert not (folder / "keyframes").exists()


@pytest.fixture
def media_site():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            found = self.path.startswith("/clip.mp4")
            self.send_response(200 if found else 404)
            self.send_header("Content-Type", "video/mp4" if found else "text/plain")
            self.send_header("Content-Length", "11")
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(b"video bytes")

        do_HEAD = do_GET

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def test_url_is_downloaded_with_ytdlp(case, media_site, no_tools, tmp_path, monkeypatch):
    for name in ("TEMP", "TMP", "TMPDIR"):
        monkeypatch.setenv(name, str(tmp_path / "does-not-exist"))
    folder, manifest = captured(
        case, run("capture-media", case, f"{media_site}/clip.mp4", "--no-tsa")
    )
    [media] = (folder / "raw_media").glob("*.mp4")
    assert media.read_bytes() == b"video bytes"
    [info] = (folder / "raw_media").glob("*.info.json")
    assert b".capture_" not in info.read_bytes()
    assert manifest["metadata"]["title"] == "clip"
    assert manifest["tool_versions"]["yt-dlp"] == version("yt-dlp")
    [row] = rows(case)
    assert (row["filename"], row["source_url"]) == (media.name, f"{media_site}/clip.mp4")


def test_failed_download_leaves_nothing_behind(case, media_site, no_tools):
    result = run("capture-media", case, f"{media_site}/gone")
    assert result.exit_code == 1
    assert "Capture failed, nothing saved" in result.stderr
    assert result.stdout == ""
    assert rows(case) == []
    assert list((case / "artifacts").iterdir()) == []
    assert {p.name for p in case.iterdir()} == {"case.db", "artifacts"}


@pytest.mark.parametrize("source", ["no-such-file.mp4", "ftp://example.com/a.mp4", "file:///etc/hosts"])
def test_other_sources_are_refused(case, source):
    result = run("capture-media", case, source)
    assert result.exit_code == 2
    assert "is not an http(s) URL" in " ".join(result.output.split())
    assert list((case / "artifacts").iterdir()) == []
