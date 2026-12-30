"""Media capture into artifact folders: file ingest, and yt-dlp, exiftool and ffmpeg wrappers."""

import json
import os
import shutil
import subprocess
import tempfile
from datetime import UTC, datetime, timedelta
from importlib.metadata import version
from pathlib import Path
from unittest.mock import patch

from evault import crypto, db

PROJECT_BIN = Path(__file__).resolve().parents[2] / "bin"
MAX_KEYFRAMES = 6

# Without this, Windows also runs a tool planted in the current folder, e.g. among the evidence.
os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"


def find_tool(name: str) -> str | None:
    """Find a helper program in the project's ./bin, then on PATH."""
    return shutil.which(str(PROJECT_BIN / name)) or shutil.which(name)


def _copy_in(source: Path, raw_media: Path) -> dict:
    """Copy source read-only into raw_media, check the copy, and return the source's metadata."""
    raw_media.mkdir(parents=True)
    copy = raw_media / source.name
    shutil.copy2(source, copy)
    copy.chmod(0o444)
    if crypto.sha256_file(copy) != crypto.sha256_file(source):
        raise OSError(f"copy does not match source (did it change during ingest?): {source}")

    stat = source.stat()
    # datetime.fromtimestamp() rejects pre-1970 times on Windows.
    mtime = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(seconds=stat.st_mtime)
    return {
        "original_filename": source.name,
        "original_mtime_utc": mtime.isoformat(),
        "size_bytes": stat.st_size,
    }


def ingest_file(
    case_dir: Path, source: Path, source_url: str | None, note: str | None, tags: list[str]
) -> Path:
    """Copy source into a new artifact folder and return that folder.

    A failure part-way leaves the folder in place; `verify` then reports it.
    """
    now = datetime.now(UTC)
    folder = case_dir / "artifacts" / db.new_artifact_id(now)
    metadata = _copy_in(source, folder / "raw_media")
    db.add_artifact(
        folder,
        now,
        filename=source.name,
        source_url=source_url,
        note=note,
        tags=tags,
        metadata=metadata,
        tool_versions={},
    )
    return folder


def _download(url: str, raw_media: Path, tmp: str) -> dict:
    """Download url with yt-dlp into raw_media and return its metadata. Raises OSError on failure."""
    import yt_dlp  # Slow to import, and only downloads need it.

    raw_media.mkdir(parents=True)
    options = {
        "paths": {"home": str(raw_media), "temp": tmp},
        "outtmpl": "%(title).80B [%(id)s].%(ext)s",
        "writeinfojson": True,
        "noplaylist": True,
        "cachedir": False,  # Would be in the user's profile.
        "logtostderr": True,
        "ffmpeg_location": find_tool("ffmpeg"),
    }
    try:
        with yt_dlp.YoutubeDL(options) as ydl:
            info = ydl.extract_info(url)
    except yt_dlp.utils.DownloadError as e:
        raise OSError(str(e)) from e
    return {"title": info.get("title")}


def _run(
    name: str, version_flag: str, *args: str, versions: dict, cwd: Path, stdin=subprocess.DEVNULL
) -> bytes:
    """Run a helper program, record its version, and return its output."""
    tool = find_tool(name)
    if tool is None:
        raise FileNotFoundError(f"{name} not found in {PROJECT_BIN} or on PATH")
    options = {"cwd": cwd, "capture_output": True, "timeout": 600, "check": True}
    output = subprocess.run([tool, *args], stdin=stdin, **options).stdout
    about = subprocess.run([tool, version_flag], stdin=subprocess.DEVNULL, **options).stdout
    # exiftool prints "13.10"; the others print "ffmpeg version 8.0 Copyright ...".
    words = about.decode(errors="replace").split()
    versions[name] = words[2] if len(words) > 2 else words[0]
    return output


def _analyse(staged: Path, number: int, media: Path, versions: dict) -> list[str]:
    """Save EXIF, stream details and keyframes for one media file.

    These are extras, so a missing or failing tool gives a warning instead of losing the media.
    """
    warnings = []

    def attempt(step: str, action) -> None:
        try:
            action()
        except (OSError, subprocess.SubprocessError, ValueError, LookupError) as e:
            detail = getattr(e, "stderr", None) or b""
            reason = detail.decode(errors="replace").strip() or e
            warnings.append(f"no {step} for {media.name}: {reason}")

    # Relative paths and stdin keep local folder names out of the evidence.
    source = f"file:{media.relative_to(staged).as_posix()}"
    analysis = staged / "analysis"
    analysis.mkdir(exist_ok=True)

    def exif() -> None:
        # stdin also avoids exiftool's trouble with non-Latin names on Windows. The empty -config
        # stops it running a config script from the user's profile.
        with media.open("rb") as f:
            out = _run(
                "exiftool", "-ver", "-config", "", "-json", "-", versions=versions, cwd=staged, stdin=f
            )
        (analysis / f"{media.name}.exif.json").write_bytes(out)

    def streams_and_keyframes() -> None:
        out = _run(
            "ffprobe", "-version", "-v", "error", "-print_format", "json",
            "-show_format", "-show_streams", source, versions=versions, cwd=staged,
        )  # fmt: skip
        (analysis / f"{media.name}.ffprobe.json").write_bytes(out)
        probe = json.loads(out)
        kind = probe["format"]["format_name"]
        is_still = kind == "image2" or kind.endswith("_pipe")
        has_video = any(
            s.get("codec_type") == "video" and not s.get("disposition", {}).get("attached_pic")
            for s in probe["streams"]
        )
        if is_still or not has_video:
            return
        gap = float(probe["format"].get("duration", 0)) / MAX_KEYFRAMES
        (staged / "keyframes").mkdir(exist_ok=True)
        attempt(
            "keyframes",
            lambda: _run(
                "ffmpeg", "-version", "-nostdin", "-v", "error", "-skip_frame", "nokey", "-i", source,
                "-vf", f"select='isnan(prev_selected_t)+gte(t-prev_selected_t,{gap})'",
                "-fps_mode", "vfr", "-frames:v", str(MAX_KEYFRAMES), "-q:v", "3",
                f"keyframes/{number:02d}_%03d.jpg", versions=versions, cwd=staged,
            ),
        )  # fmt: skip

    attempt("EXIF metadata", exif)
    attempt("stream details or keyframes", streams_and_keyframes)
    return warnings


def capture_media(
    case_dir: Path, source: str, is_url: bool, note: str | None, tags: list[str]
) -> tuple[Path, list[str]]:
    """Capture a media URL or local file into a new artifact; return its folder and any warnings.

    Raises OSError if the media itself cannot be saved. Files are staged outside artifacts/, so
    that leaves nothing behind.
    """
    with tempfile.TemporaryDirectory(
        dir=case_dir, prefix=".capture_", ignore_cleanup_errors=True
    ) as tmp:
        staged = Path(tmp, "artifact")
        raw_media = staged / "raw_media"
        # Keeps temp files of this process and its helpers (Deno runs yt-dlp's scripts) in the case.
        temp_env = patch.dict(os.environ, TEMP=tmp, TMP=tmp, TMPDIR=tmp, DENO_DIR=tmp)
        with temp_env, patch.object(tempfile, "tempdir", tmp):
            if is_url:
                metadata = _download(source, raw_media, tmp)
            else:
                metadata = _copy_in(Path(source), raw_media)
            captured = datetime.now(UTC)
            sidecar = ".info.json" if is_url else None  # yt-dlp's own notes, not media.
            media = sorted(
                p for p in raw_media.iterdir() if not (sidecar and p.name.endswith(sidecar))
            )
            if not media:
                raise OSError(f"no media found at {source}")
            versions: dict[str, str] = {}
            warnings = []
            for number, file in enumerate(media, 1):
                warnings += _analyse(staged, number, file, versions)
        if is_url:
            versions["yt-dlp"] = version("yt-dlp")
        for file in staged.rglob("*"):
            if file.is_file():
                file.chmod(0o444)
        folder = case_dir / "artifacts" / db.new_artifact_id(captured)
        folder.parent.mkdir(exist_ok=True)
        staged.rename(folder)

    db.add_artifact(
        folder,
        captured,
        filename=media[0].name,
        source_url=source if is_url else None,
        note=note,
        tags=tags,
        metadata=metadata,
        tool_versions=versions,
    )
    return folder, warnings
