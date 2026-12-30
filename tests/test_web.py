import hashlib
import os
import re
import socket
import sqlite3
import struct
import time
import zlib
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from threading import Thread
from unittest.mock import patch

import pytest
import uvicorn
from conftest import run
from fastapi.testclient import TestClient
from test_timestamp import LocalTsa

from evault import crypto, db, web


def make_png(width: int = 64, height: int = 48, rgb: tuple[int, int, int] = (20, 120, 220)) -> bytes:
    """Build a valid minimal RGB PNG image in pure Python."""

    def chunk(ctype: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(ctype + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + ctype + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    row = b"\x00" + bytes(rgb) * width
    idat = zlib.compress(row * height)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def make_exif_jpeg() -> bytes:
    """Build a minimal valid JPEG containing IFD0, ExifIFD, and GPSIFD metadata."""
    # Assemble a little-endian TIFF payload (`II*\x00`).
    # Layout:
    #   0..8:   TIFF header -> IFD0 at offset 8
    #   8..86:  IFD0 (6 entries: Make, Model, Software, DateTime, ExifIFD, GPSIFD)
    #   86..164: ExifIFD (6 entries: ExposureTime, FNumber, ISO, DateTimeOriginal, FocalLength, LensModel)
    #   164..218: GPSIFD (4 entries: LatRef, Lat, LonRef, Lon)
    #   218..:  out-of-line data pool
    pool = bytearray()
    pool_base = 218

    def add_bytes(data: bytes) -> int:
        off = pool_base + len(pool)
        pool.extend(data)
        if len(pool) % 2:
            pool.append(0)
        return off

    def ascii_entry(tag: int, text: str) -> bytes:
        raw = text.encode("utf-8") + b"\x00"
        if len(raw) <= 4:
            return struct.pack("<HHI4s", tag, 2, len(raw), raw.ljust(4, b"\x00"))
        return struct.pack("<HHII", tag, 2, len(raw), add_bytes(raw))

    def short_entry(tag: int, val: int) -> bytes:
        return struct.pack("<HHIHH", tag, 3, 1, val, 0)

    def long_entry(tag: int, val: int) -> bytes:
        return struct.pack("<HHII", tag, 4, 1, val)

    def rational_entry(tag: int, pairs: list[tuple[int, int]]) -> bytes:
        raw = b"".join(struct.pack("<II", n, d) for n, d in pairs)
        return struct.pack("<HHII", tag, 5, len(pairs), add_bytes(raw))

    ifd0_entries = [
        ascii_entry(0x010F, "Canon"),
        ascii_entry(0x0110, "Canon EOS R5"),
        ascii_entry(0x0131, "Firmware 1.9.0"),
        ascii_entry(0x0132, "2026:12:29 18:45:10"),
        long_entry(0x8769, 86),   # ExifIFD offset
        long_entry(0x8825, 164),  # GPSIFD offset
    ]
    ifd0 = struct.pack("<H", len(ifd0_entries)) + b"".join(ifd0_entries) + struct.pack("<I", 0)
    assert 8 + len(ifd0) == 86

    exif_entries = [
        rational_entry(0x829A, [(1, 250)]),
        rational_entry(0x829D, [(28, 10)]),
        short_entry(0x8827, 400),
        ascii_entry(0x9003, "2026:12:29 18:45:10"),
        rational_entry(0x920A, [(35, 1)]),
        ascii_entry(0xA434, "RF 24-70mm F2.8L IS USM"),
    ]
    exif_ifd = struct.pack("<H", len(exif_entries)) + b"".join(exif_entries) + struct.pack("<I", 0)
    assert 86 + len(exif_ifd) == 164

    gps_entries = [
        ascii_entry(0x0001, "N"),
        rational_entry(0x0002, [(23, 1), (35, 1), (1680, 100)]),
        ascii_entry(0x0003, "E"),
        rational_entry(0x0004, [(58, 1), (22, 1), (5844, 100)]),
    ]
    gps_ifd = struct.pack("<H", len(gps_entries)) + b"".join(gps_entries) + struct.pack("<I", 0)
    assert 164 + len(gps_ifd) == 218

    tiff = b"II*\x00" + struct.pack("<I", 8) + ifd0 + exif_ifd + gps_ifd + bytes(pool)
    app1_payload = b"Exif\x00\x00" + tiff
    app1 = b"\xff\xe1" + struct.pack(">H", len(app1_payload) + 2) + app1_payload

    # Minimal SOF0 frame header (1920x1080) + EOI so dimensions are also present.
    sof0_payload = struct.pack(">BHHB", 8, 1080, 1920, 1) + b"\x01\x11\x00"
    sof0 = b"\xff\xc0" + struct.pack(">H", len(sof0_payload) + 2) + sof0_payload
    return b"\xff\xd8" + app1 + sof0 + b"\xff\xd9"


def add_synthetic_web_artifact(
    case_dir,
    created: datetime,
    url: str,
    title: str,
    note: str | None = None,
    tags: list[str] | None = None,
):
    folder = case_dir / "artifacts" / db.new_artifact_id(created)
    out = folder / "web_capture"
    out.mkdir(parents=True)
    (out / "fullpage.png").write_bytes(make_png(320, 200))
    (out / "page.mhtml").write_bytes(b"From: <Saved by Blink>\r\n\r\n<html>captured</html>")
    (out / "capture.har").write_bytes(b'{"log":{"entries":[]}}')
    (out / "meta.json").write_bytes(
        crypto.canonical_json(
            {
                "captured_utc": created.isoformat(timespec="seconds"),
                "final_url": url,
                "http_status": 200,
                "title": title,
                "user_agent": "TestChromium/1.0",
                "viewport": {"width": 1280, "height": 720},
            }
        )
    )
    for f in out.iterdir():
        f.chmod(0o444)
    db.add_artifact(
        folder,
        created,
        filename="page.mhtml",
        source_url=url,
        note=note,
        tags=tags or [],
        metadata={},
        tool_versions={"playwright": "1.66.1", "chromium": "161.0"},
    )
    return folder


def add_video_with_keyframes_artifact(
    case_dir,
    created: datetime,
    note: str,
    tags: list[str],
):
    folder = case_dir / "artifacts" / db.new_artifact_id(created)
    raw_dir = folder / "raw_media"
    kf_dir = folder / "keyframes"
    raw_dir.mkdir(parents=True)
    kf_dir.mkdir(parents=True)
    (raw_dir / "clip.mp4").write_bytes(b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom")
    (kf_dir / "frame_001.png").write_bytes(make_png(80, 45, (40, 160, 100)))
    (kf_dir / "frame_002.png").write_bytes(make_png(80, 45, (180, 90, 40)))
    for f in [*raw_dir.iterdir(), *kf_dir.iterdir()]:
        f.chmod(0o444)
    db.add_artifact(
        folder,
        created,
        filename="clip.mp4",
        source_url="https://video.example/watch/42",
        note=note,
        tags=tags,
        metadata={"title": "مقطع فيديو ميداني — Field Clip"},
        tool_versions={"ffmpeg": "7.1"},
    )
    return folder


def test_serve_cli_refuses_non_case_folder(tmp_path):
    result = run("serve", tmp_path, "--port", "8765")
    assert result.exit_code == 2
    assert "Invalid value for 'case_dir': no case.db in" in result.output
    assert list(tmp_path.iterdir()) == []


def test_serve_cli_launches_uvicorn_on_requested_port(case):
    with patch("uvicorn.run") as mock_run:
        result = run("serve", case, "--port", "8765")
    assert result.exit_code == 0, result.output
    assert "http://127.0.0.1:8765" in result.output
    mock_run.assert_called_once()
    _, kwargs = mock_run.call_args
    assert kwargs["host"] == "127.0.0.1"
    assert kwargs["port"] == 8765


def test_serve_cli_rejects_invalid_ca_bundle(case, tmp_path):
    bad_pem = tmp_path / "not_pem.txt"
    bad_pem.write_bytes(b"not a certificate")
    with patch("uvicorn.run") as mock_run:
        result = run("serve", case, "--ca-bundle", bad_pem)
    assert result.exit_code == 2
    assert "Invalid value for '--ca-bundle': Unable to load PEM file" in result.output
    mock_run.assert_not_called()


def test_requests_for_another_host_name_are_refused(case):
    # A real server, because the check relies on the address uvicorn reports for each connection.
    server = uvicorn.Server(uvicorn.Config(web.create_app(case), port=0, log_level="error"))
    thread = Thread(target=server.run)
    thread.start()
    try:
        while not server.started:
            assert thread.is_alive()
            time.sleep(0.01)
        port = server.servers[0].sockets[0].getsockname()[1]

        def status(path: str, host: str | None) -> int:
            # HTTP/1.0 may leave the header out.
            head = f"HTTP/1.1\r\nHost: {host}" if host is not None else "HTTP/1.0"
            with socket.create_connection(("127.0.0.1", port), timeout=10) as connection:
                connection.sendall(f"GET {path} {head}\r\nConnection: close\r\n\r\n".encode())
                return int(connection.makefile("rb").readline().split()[1])

        for host in (f"127.0.0.1:{port}", f"localhost:{port}", f"LocalHost:{port}"):
            assert status("/", host) == status("/api/case", host) == 200, host
        for host in (
            f"attacker.example:{port}",
            f"localhost.attacker.example:{port}",
            f"127.0.0.1.attacker.example:{port}",
            f"192.168.1.5:{port}",
            f"127.0.0.1:{port + 1}",
            "127.0.0.1",
            "",
            None,
        ):
            for path in ("/", "/api/case", "/static/app.js", "/artifacts/x/files/y", "/none"):
                assert status(path, host) == 421, (path, host)
    finally:
        server.should_exit = True
        thread.join()


def test_own_addresses_on_a_network(case):
    own = web._is_own_address
    # Started with --host MyPC, and reached at this PC's address in the network.
    for sent in ("192.168.1.5:8765", "mypc:8765", "MyPC:8765"):
        assert own(sent, "192.168.1.5", 8765, "MyPC"), sent
    for sent in ("localhost:8765", "127.0.0.1:8765", "192.168.1.6:8765", "mypc", "mypc.example:8765"):
        assert not own(sent, "192.168.1.5", 8765, "MyPC"), sent
    # Browsers leave out port 80, and put IPv6 addresses in brackets.
    for sent in ("[::1]", "[::1]:80", "localhost"):
        assert own(sent, "::1", 80, "::1"), sent
    assert not own("[::1]:8765", "::1", 80, "::1")

    with patch("uvicorn.run") as mock_run:
        assert run("serve", case, "--host", "MyPC").exit_code == 0
    client = TestClient(mock_run.call_args.args[0], base_url="http://192.168.1.5:8765")
    assert client.get("/api/case", headers={"Host": "mypc:8765"}).status_code == 200


def test_viewer_and_verify_report_the_same_problems(case, tmp_path):
    for name in ("changed.txt", "deleted.txt", "manifest.txt", "intact.txt"):
        (tmp_path / name).write_bytes(b"original")
        assert run("ingest-file", case, tmp_path / name, "--no-tsa").exit_code == 0
    artifacts = case / "artifacts"
    [changed] = artifacts.glob("*/raw_media/changed.txt")
    [deleted] = artifacts.glob("*/raw_media/deleted.txt")
    [manifest] = [p.parent.parent / "manifest.json" for p in artifacts.glob("*/raw_media/manifest.txt")]
    for path in (changed, deleted, manifest):
        path.chmod(0o644)
    changed.write_bytes(b"0riginal")
    deleted.unlink()
    manifest.write_bytes(b"not json")
    (artifacts / "stray file.txt").write_bytes(b"not in any artifact folder")
    (artifacts / "stray folder").mkdir()

    lines = run("verify", case).stdout.splitlines()[:-1]
    data = TestClient(web.create_app(case)).get("/api/case").json()
    shown = [
        f"{p['problem']} {artifacts / a['id'] / p['path']}"
        for a in data["artifacts"]
        for p in a["integrity"]["problems"]
    ]
    assert sorted(shown) == sorted(lines)
    assert len(lines) == 7
    assert data["summary"]["tampered"] == 5
    assert data["summary"]["verified"] == 1


def test_offline_zero_external_cdns_and_local_static_assets(case):
    add_synthetic_web_artifact(
        case,
        datetime(2026, 12, 30, 8, 0, 0, tzinfo=UTC),
        "https://example.org/news",
        "Offline Check",
    )
    client = TestClient(web.create_app(case))

    resp = client.get("/")
    assert resp.status_code == 200
    assert "default-src 'self'" in resp.headers["Content-Security-Policy"]
    html = resp.text

    # Ensure every <script src>, <link href>, and <img src> points to a local route, never http(s)://
    asset_refs = re.findall(r'<(?:script|link|img)\b[^>]*(?:src|href)="([^"]+)"', html)
    assert "/static/app.css" in asset_refs
    assert "/static/app.js" in asset_refs
    assert "/static/favicon.svg" in asset_refs
    assert all(ref.startswith("/") for ref in asset_refs), asset_refs

    for asset in ("/static/app.css", "/static/app.js", "/static/favicon.svg", "/favicon.ico"):
        asset_resp = client.get(asset)
        assert asset_resp.status_code == 200
        cleaned = asset_resp.text.replace('xmlns="http://www.w3.org/2000/svg"', "")
        assert "https://" not in cleaned
        assert "http://" not in cleaned


def test_controls_of_the_rust_window_are_neither_shown_nor_served(case):
    client = TestClient(web.create_app(case))
    page = client.get("/").text
    assert "reverify-btn" in page
    assert "open-folder-btn" not in page and "quit-btn" not in page
    for path in ("/api/switch-case", "/api/shutdown"):
        assert client.post(path, headers={"X-Evault": "1"}).status_code == 404


def test_chronological_timeline_types_exif_rtl_and_filters(case, tmp_path):
    # Insert out of chronological order to verify timeline sorts oldest -> newest.
    doc_path = tmp_path / "تقرير.txt"
    doc_path.write_bytes("وثيقة رسمية للمراجعة".encode("utf-8"))

    photo_path = tmp_path / "evidence.jpg"
    photo_path.write_bytes(make_exif_jpeg())

    # 1. Middle timestamp (Media video with keyframes)
    vid_folder = add_video_with_keyframes_artifact(
        case,
        datetime(2026, 12, 29, 12, 0, 0, tzinfo=UTC),
        note="شهادة مصورة من الموقع — Verified field footage",
        tags=["فيديو", "field"],
    )

    # 2. Oldest timestamp (Web capture)
    web_folder = add_synthetic_web_artifact(
        case,
        datetime(2026, 12, 28, 9, 30, 0, tzinfo=UTC),
        url="https://news.example/article/1",
        title="بيان صحفي رسمي — Press Statement",
        note="Archived landing page before takedown",
        tags=["osint", "عاجل"],
    )

    # 3. Current timestamp via CLI ingest (Media JPEG with EXIF + File UTF-8 text)
    assert (
        run(
            "ingest-file",
            case,
            photo_path,
            "--source-url",
            "https://camera.example/img/99",
            "--note",
            "Original camera frame with GPS",
            "--tags",
            "exif,field",
            "--no-tsa",
        ).exit_code
        == 0
    )
    assert (
        run(
            "ingest-file",
            case,
            doc_path,
            "--note",
            "ملاحظة عربية كاملة بدون تداخل مع النص الإنجليزي",
            "--tags",
            "مستند,عاجل",
            "--no-tsa",
        ).exit_code
        == 0
    )

    client = TestClient(web.create_app(case))
    api = client.get("/api/case").json()

    assert api["summary"]["total"] == 4
    assert api["summary"]["counts_by_type"] == {"Web": 1, "Media": 2, "File": 1}
    assert api["summary"]["tampered"] == 0

    items = api["artifacts"]
    # Strictly chronological ascending
    timestamps = [a["created_utc"] for a in items]
    assert timestamps == sorted(timestamps)
    assert items[0]["id"] == web_folder.name
    assert items[0]["artifact_type"] == "Web"
    assert items[1]["id"] == vid_folder.name
    assert items[1]["artifact_type"] == "Media"
    assert items[1]["preview"]["kind"] == "keyframes"
    assert items[1]["preview"]["total_keyframes"] == 2

    # Locate JPEG EXIF artifact & verify extracted EXIF highlights
    jpeg_item = next(a for a in items if a["filename"] == "evidence.jpg")
    assert jpeg_item["artifact_type"] == "Media"
    exif_map = {row["label"]: row["value"] for row in jpeg_item["exif_highlights"]}
    assert exif_map["Camera Make"] == "Canon"
    assert exif_map["Camera Model"] == "Canon EOS R5"
    assert exif_map["Lens"] == "RF 24-70mm F2.8L IS USM"
    assert exif_map["Exposure"] == "1/250 s"
    assert exif_map["Aperture"] == "f/2.8"
    assert exif_map["ISO"] == "ISO 400"
    assert exif_map["Focal Length"] == "35.0 mm"
    assert exif_map["Dimensions"] == "1920 × 1080"
    assert "23.588000° N, 58.382900° E" == exif_map["GPS Coordinates"]

    # Locate Arabic text File artifact
    file_item = next(a for a in items if a["filename"] == "تقرير.txt")
    assert file_item["artifact_type"] == "File"

    # Verify HTML rendering includes dir="auto" on notes, titles, search input, and tags
    html = client.get("/").text
    assert 'class="artifact-title" dir="auto"' in html
    assert 'class="artifact-note" dir="auto"' in html
    assert 'id="search-input"' in html and 'dir="auto"' in html
    assert "بيان صحفي رسمي — Press Statement" in html
    assert "ملاحظة عربية كاملة بدون تداخل مع النص الإنجليزي" in html
    assert "Open Snapshot (.mhtml)" in html
    assert "Open Screenshot (.png)" in html

    # Verify tag filtering (Arabic and English tags) and search filtering
    by_ar_tag = client.get("/api/case", params={"tag": "عاجل"}).json()["artifacts"]
    assert {a["filename"] for a in by_ar_tag} == {"page.mhtml", "تقرير.txt"}

    by_search = client.get("/api/case", params={"q": "Canon"}).json()["artifacts"]
    assert [a["filename"] for a in by_search] == ["evidence.jpg"]

    by_ar_search = client.get("/api/case", params={"q": "مصورة"}).json()["artifacts"]
    assert [a["id"] for a in by_ar_search] == [vid_folder.name]


def test_live_integrity_verified_timestamped_and_tampered(case, tmp_path):
    authority = LocalTsa(tmp_path / "tsa_root.pem")

    clean_file = tmp_path / "clean.png"
    clean_file.write_bytes(make_png())
    assert run("ingest-file", case, clean_file, "--no-tsa").exit_code == 0

    tsa_folder = add_synthetic_web_artifact(
        case,
        datetime(2026, 12, 29, 10, 0, 0, tzinfo=UTC),
        url="https://stamped.example/",
        title="RFC 3161 Stamped Capture",
    )
    manifest_bytes = (tsa_folder / "manifest.json").read_bytes()
    req = (
        crypto.TimestampRequestBuilder()
        .data(manifest_bytes)
        .hash_algorithm(crypto.HashAlgorithm.SHA256)
        .build()
    )
    tsr_bytes = authority.reply(req.as_bytes())
    tsr_path = tsa_folder / "manifest.json.tsr"
    tsr_path.write_bytes(tsr_bytes)
    tsr_path.chmod(0o444)

    app_instance = web.create_app(case, ca_bundle=authority.root_pem)
    client = TestClient(app_instance)

    initial = client.get("/api/case").json()
    by_id = {a["id"]: a for a in initial["artifacts"]}
    assert by_id[tsa_folder.name]["integrity"]["label"] == "Timestamped via RFC 3161"
    assert by_id[tsa_folder.name]["integrity"]["status"] == "timestamped"

    clean_id = next(aid for aid in by_id if aid != tsa_folder.name)
    assert by_id[clean_id]["integrity"]["label"] == "Verified"

    # Now tamper with clean.png on disk while app_instance is live and verify badge updates immediately!
    target_png = case / "artifacts" / clean_id / "raw_media" / "clean.png"
    target_png.chmod(0o644)
    target_png.write_bytes(b"corrupted bytes")

    after = client.get("/api/case").json()
    after_by_id = {a["id"]: a for a in after["artifacts"]}
    assert after_by_id[clean_id]["integrity"]["label"] == "Tampered"
    assert after_by_id[clean_id]["integrity"]["problems"] == [
        {"path": "raw_media/clean.png", "problem": "TAMPERED"}
    ]
    assert after["summary"]["tampered"] == 1


def test_direct_asset_links_unicode_range_and_traversal_protection(case, tmp_path):
    ar_file = tmp_path / "دليل.txt"
    payload = "محتوى الدليل الرقمي".encode("utf-8")
    ar_file.write_bytes(payload)
    assert run("ingest-file", case, ar_file, "--no-tsa").exit_code == 0

    vid_folder = add_video_with_keyframes_artifact(
        case,
        datetime(2026, 12, 30, 7, 0, 0, tzinfo=UTC),
        note="Range test",
        tags=["video"],
    )

    client = TestClient(web.create_app(case))
    items = client.get("/api/case").json()["artifacts"]

    ar_item = next(a for a in items if a["filename"] == "دليل.txt")
    raw_url = ar_item["quick_links"][0]["url"]
    file_resp = client.get(raw_url)
    assert file_resp.status_code == 200
    assert file_resp.content == payload
    assert hashlib.sha256(file_resp.content).hexdigest() == ar_item["files"][0]["sha256_actual"]

    # Range request support for HTML5 video preview/scrubbing
    vid_url = f"/artifacts/{vid_folder.name}/files/raw_media/clip.mp4"
    range_resp = client.get(vid_url, headers={"Range": "bytes=0-7"})
    assert range_resp.status_code == 206
    assert len(range_resp.content) == 8

    # Path traversal attempts must be strictly blocked with 404
    for attempt in (
        "/artifacts/../case.db",
        f"/artifacts/{vid_folder.name}/files/../../case.db",
        f"/artifacts/{vid_folder.name}/files/..%2F..%2Fcase.db",
        "/static/..%2Fweb.py",
    ):
        assert client.get(attempt).status_code == 404


@pytest.mark.skipif(os.name != "nt", reason="only Windows logs in to servers named in a path")
def test_links_to_other_drives_and_servers_never_touch_the_disk(case):
    folder = add_video_with_keyframes_artifact(case, datetime(2026, 12, 30, 7, tzinfo=UTC), "", [])
    files = f"/artifacts/{folder.name}/files"
    client = TestClient(web.create_app(case))
    looked_up = []

    def spy(path, *args, **kwargs):
        looked_up.append(str(path))
        raise FileNotFoundError(path)

    with (
        patch("os.path.realpath", spy),
        patch("os.path.isfile", spy),
        patch.object(Path, "stat", spy),
        patch.object(Path, "open", spy),
    ):
        for attempt in (
            f"{files}/%5C%5Cevil.example%5Cshare%5Cx",
            f"{files}/%2F%2Fevil.example%2Fshare%2Fx",
            f"{files}///evil.example/share/x",
            f"{files}/%5C%5C%3F%5CUNC%5Cevil.example%5Cshare%5Cx",
            f"{files}/%5C%5C.%5Cpipe%5Cx",
            f"{files}/%5Cx",
            f"{files}/Z:%5Cx",
            f"{files}/Z:x",
            f"{files}/raw_media/..%5C..%5C..%5Ccase.db",
            "/artifacts/%5C%5Cevil.example%5Cshare/files/x",
            "/artifacts/Z:/files/x",
            "/artifacts/../files/x",
            "/artifacts/%2E%2E/files/x",
            "/static/%5C%5Cevil.example%5Cshare%5Capp.js",
            "/static/Z:app.js",
        ):
            assert client.get(attempt).status_code == 404, attempt
            assert looked_up == [], attempt
        # Shows that the spies do see what an ordinary link looks up.
        with pytest.raises(FileNotFoundError):
            client.get(f"{files}/raw_media/clip.mp4")
    assert looked_up


def test_viewer_is_strictly_readonly_and_portable(case, tmp_path, monkeypatch):
    # Point system temp & user config vars at a non-existent folder to guarantee zero writes outside case.
    forbidden = tmp_path / "forbidden_env"
    for var in ("TEMP", "TMP", "TMPDIR", "APPDATA", "LOCALAPPDATA", "USERPROFILE", "HOME"):
        monkeypatch.setenv(var, str(forbidden))

    sample = tmp_path / "photo.jpg"
    sample.write_bytes(make_exif_jpeg())
    assert run("ingest-file", case, sample, "--no-tsa").exit_code == 0

    def snapshot_tree(root):
        return {
            p.relative_to(root).as_posix(): (p.read_bytes(), p.stat().st_mode)
            for p in sorted(root.rglob("*"))
            if p.is_file()
        }

    before = snapshot_tree(case)
    client = TestClient(web.create_app(case))
    assert client.get("/").status_code == 200
    data = client.get("/api/case").json()
    for link in data["artifacts"][0]["quick_links"]:
        assert client.get(link["url"]).status_code == 200

    after = snapshot_tree(case)
    assert after == before
    assert not forbidden.exists()
    assert run("verify", case).exit_code == 0

    # Also ensure SQLite connection inside web.py refuses writes (`query_only = ON` / `mode=ro`).
    with closing(web._open_readonly_db(case / "case.db")) as conn:
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("DELETE FROM artifacts")


def test_unindexed_corrupt_manifest_bad_tsr_and_sidecar_exif(case):
    # 1. Video artifact with explicit thumbnail.png and exiftool-style exif.json sidecar
    created = datetime(2026, 12, 30, 10, 15, 0, tzinfo=UTC)
    vid_folder = case / "artifacts" / db.new_artifact_id(created)
    (vid_folder / "raw_media").mkdir(parents=True)
    (vid_folder / "raw_media" / "interview.mp4").write_bytes(b"mp4bytes")
    (vid_folder / "thumbnail.png").write_bytes(make_png(96, 54, (90, 40, 140)))
    (vid_folder / "exif.json").write_bytes(
        b'[{"Make":"Sony","Model":"FX3","Duration":"00:02:14","GPSPosition":"23.6100 N, 58.5400 E"}]'
    )
    for p in vid_folder.rglob("*"):
        if p.is_file():
            p.chmod(0o444)
    db.add_artifact(
        vid_folder,
        created,
        filename="interview.mp4",
        source_url=None,
        note="Sidecar EXIF + video thumbnail check",
        tags=["interview"],
        metadata={},
        tool_versions={"exiftool": "13.0"},
    )

    # 2. Corrupt TSR on a second artifact -> BAD_TIMESTAMP -> Tampered
    bad_tsa_folder = add_synthetic_web_artifact(
        case,
        datetime(2026, 12, 30, 11, 0, 0, tzinfo=UTC),
        url="https://bad-tsr.example/",
        title="Corrupt TSR Page",
    )
    (bad_tsa_folder / "manifest.json.tsr").write_bytes(b"corrupt-tsr-bytes")

    # 3. Unindexed stray folder in artifacts/ -> UNINDEXED -> Tampered without 500 error
    stray = case / "artifacts" / "stray_unindexed"
    stray.mkdir(parents=True)
    (stray / "planted.bin").write_bytes(b"planted")

    client = TestClient(web.create_app(case))
    resp = client.get("/")
    assert resp.status_code == 200
    data = client.get("/api/case").json()
    by_id = {a["id"]: a for a in data["artifacts"]}

    assert by_id[vid_folder.name]["preview"]["kind"] == "video_thumb"
    exif_map = {r["label"]: r["value"] for r in by_id[vid_folder.name]["exif_highlights"]}
    assert exif_map["Camera Make"] == "Sony"
    assert exif_map["Camera Model"] == "FX3"
    assert exif_map["Duration"] == "00:02:14"
    assert exif_map["GPS Coordinates"] == "23.6100 N, 58.5400 E"

    assert by_id[bad_tsa_folder.name]["integrity"]["label"] == "Tampered"
    assert {"path": "manifest.json.tsr", "problem": "BAD_TIMESTAMP"} in by_id[
        bad_tsa_folder.name
    ]["integrity"]["problems"]

    assert by_id["stray_unindexed"]["integrity"]["label"] == "Tampered"
    problem_codes = {p["problem"] for p in by_id["stray_unindexed"]["integrity"]["problems"]}
    assert {"UNINDEXED", "MISSING"} <= problem_codes

