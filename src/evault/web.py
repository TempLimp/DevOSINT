"""Read-only FastAPI local timeline viewer."""

from __future__ import annotations

import json
import mimetypes
import sqlite3
import struct
from collections import Counter
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

from cryptography import x509
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.templating import Jinja2Templates
from starlette.datastructures import Headers

from evault import crypto

PACKAGE_DIR = Path(__file__).resolve().parent
STATIC_DIR = PACKAGE_DIR / "static"
TEMPLATES_DIR = PACKAGE_DIR / "templates"

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg", ".avif"}
EXIF_IMAGE_EXTS = {".jpg", ".jpeg", ".tif", ".tiff", ".png", ".webp"}
VIDEO_EXTS = {".mp4", ".webm", ".mkv", ".mov", ".avi", ".m4v", ".ts", ".flv", ".wmv", ".3gp", ".ogv"}
AUDIO_EXTS = {".mp3", ".wav", ".ogg", ".opus", ".m4a", ".aac", ".flac", ".wma"}
PLAYABLE_VIDEO_EXTS = {".mp4", ".webm", ".m4v", ".ogv", ".mov"}
PLAYABLE_AUDIO_EXTS = {".mp3", ".wav", ".ogg", ".opus", ".m4a", ".aac", ".flac"}
MEDIA_EXTS = IMAGE_EXTS | VIDEO_EXTS | AUDIO_EXTS | {".tif", ".tiff", ".heic", ".heif"}

MIME_OVERRIDES = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".svg": "image/svg+xml",
    ".bmp": "image/bmp",
    ".tif": "image/tiff",
    ".tiff": "image/tiff",
    ".avif": "image/avif",
    ".mp4": "video/mp4",
    ".m4v": "video/mp4",
    ".webm": "video/webm",
    ".mov": "video/quicktime",
    ".ogv": "video/ogg",
    ".mp3": "audio/mpeg",
    ".wav": "audio/wav",
    ".ogg": "audio/ogg",
    ".opus": "audio/ogg",
    ".m4a": "audio/mp4",
    ".aac": "audio/aac",
    ".flac": "audio/flac",
    ".mhtml": "multipart/related",
    ".mht": "multipart/related",
    ".har": "application/json; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".log": "text/plain; charset=utf-8",
    ".csv": "text/plain; charset=utf-8",
    ".md": "text/plain; charset=utf-8",
    ".pdf": "application/pdf",
    ".tsr": "application/timestamp-reply",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
}

VIEWER_CSP = (
    "default-src 'self'; "
    "img-src 'self' data:; "
    "media-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "script-src 'self'; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'"
)

# TIFF / EXIF tag IDs for pure-Python read-only header extraction.
_TIFF_TAGS = {
    0x010E: "ImageDescription",
    0x010F: "Make",
    0x0110: "Model",
    0x0112: "Orientation",
    0x0131: "Software",
    0x0132: "ModifyDate",
    0x013B: "Artist",
    0x8298: "Copyright",
    0x829A: "ExposureTime",
    0x829D: "FNumber",
    0x8827: "ISO",
    0x9003: "DateTimeOriginal",
    0x9004: "CreateDate",
    0x920A: "FocalLength",
    0xA002: "ImageWidth",
    0xA003: "ImageHeight",
    0x0100: "ImageWidth",
    0x0101: "ImageHeight",
    0xA434: "LensModel",
}

_GPS_TAGS = {
    0x0001: "GPSLatitudeRef",
    0x0002: "GPSLatitude",
    0x0003: "GPSLongitudeRef",
    0x0004: "GPSLongitude",
    0x0005: "GPSAltitudeRef",
    0x0006: "GPSAltitude",
}

_TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}

_EXIF_HIGHLIGHT_ORDER: list[tuple[str, tuple[str, ...], bool]] = [
    ("Camera Make", ("Make", "CameraMake"), False),
    ("Camera Model", ("Model", "CameraModelName", "CameraModel"), False),
    ("Lens", ("LensModel", "Lens", "LensID"), False),
    ("Date Taken", ("DateTimeOriginal", "CreateDate", "Creation Time", "ModifyDate"), True),
    ("Dimensions", ("Dimensions", "ImageSize"), True),
    ("GPS Coordinates", ("GPSCoordinates", "GPSPosition"), True),
    ("GPS Altitude", ("GPSAltitude",), True),
    ("Exposure", ("ExposureTime", "ShutterSpeedValue", "ShutterSpeed"), True),
    ("Aperture", ("FNumber", "Aperture", "ApertureValue"), True),
    ("ISO", ("ISO", "ISOSpeedRatings"), True),
    ("Focal Length", ("FocalLength",), True),
    ("Duration", ("Duration", "duration_string"), True),
    ("Video / Audio Codec", ("Codecs", "VideoCodec"), True),
    ("Software", ("Software", "Encoder", "CreatorTool"), False),
    ("Artist / Author", ("Artist", "Author", "Uploader", "uploader"), False),
    ("Copyright", ("Copyright",), False),
    ("Description", ("ImageDescription", "Description"), False),
]


def _guess_media_type(path: Path) -> str:
    ext = path.suffix.lower()
    if ext in MIME_OVERRIDES:
        return MIME_OVERRIDES[ext]
    guessed, _ = mimetypes.guess_type(path.name)
    return guessed or "application/octet-stream"


def _format_utc(iso_str: str | None) -> str:
    if not iso_str:
        return "Unknown UTC"
    try:
        dt = datetime.fromisoformat(iso_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        else:
            dt = dt.astimezone(UTC)
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except ValueError:
        return iso_str


def _format_bytes(num_bytes: int | None) -> str:
    if num_bytes is None:
        return "Unknown"
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024.0 or unit == "GB":
            if unit == "B":
                return f"{int(size):,} B"
            return f"{size:.1f} {unit} ({num_bytes:,} B)"
        size /= 1024.0
    return f"{num_bytes:,} B"


def _artifact_file_url(artifact_id: str, rel_posix: str) -> str:
    return f"/artifacts/{quote(artifact_id, safe='')}/files/{quote(rel_posix, safe='/')}"


def _read_json_safe(path: Path) -> dict | list | None:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_bytes())
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def _decode_ifd_value(
    tiff: bytes, endian: str, field_type: int, count: int, raw_val: bytes
) -> object | None:
    unit = _TYPE_SIZES.get(field_type)
    if unit is None or count <= 0 or count > 4096:
        return None
    total = unit * count
    if total <= 4:
        buf = raw_val[:total]
    else:
        (offset,) = struct.unpack(f"{endian}I", raw_val)
        if offset + total > len(tiff):
            return None
        buf = tiff[offset : offset + total]

    if field_type == 2:  # ASCII
        text = buf.rstrip(b"\x00").decode("utf-8", errors="replace").strip()
        return text or None
    if field_type == 1:  # BYTE
        vals = list(buf)
        return vals[0] if count == 1 else vals
    if field_type == 3:  # SHORT
        vals = struct.unpack(f"{endian}{count}H", buf)
        return vals[0] if count == 1 else list(vals)
    if field_type == 4:  # LONG
        vals = struct.unpack(f"{endian}{count}I", buf)
        return vals[0] if count == 1 else list(vals)
    if field_type == 9:  # SLONG
        vals = struct.unpack(f"{endian}{count}i", buf)
        return vals[0] if count == 1 else list(vals)
    if field_type in (5, 10):  # RATIONAL / SRATIONAL
        fmt = "II" if field_type == 5 else "ii"
        pairs = [
            struct.unpack(f"{endian}{fmt}", buf[i * 8 : (i + 1) * 8]) for i in range(count)
        ]
        return pairs[0] if count == 1 else pairs
    return None


def _parse_tiff_exif(tiff: bytes) -> dict[str, object]:
    if len(tiff) < 8:
        return {}
    if tiff[:4] == b"II*\x00":
        endian = "<"
    elif tiff[:4] == b"MM\x00*":
        endian = ">"
    else:
        return {}

    out: dict[str, object] = {}
    gps_raw: dict[str, object] = {}
    visited: set[int] = set()

    def walk_ifd(offset: int, tag_map: dict[int, str], target: dict[str, object]) -> None:
        if offset in visited or offset < 8 or offset + 2 > len(tiff):
            return
        visited.add(offset)
        (num_entries,) = struct.unpack(f"{endian}H", tiff[offset : offset + 2])
        if num_entries > 256:
            return
        pos = offset + 2
        for _ in range(num_entries):
            if pos + 12 > len(tiff):
                break
            tag, ftype, count = struct.unpack(f"{endian}HHI", tiff[pos : pos + 8])
            val_bytes = tiff[pos + 8 : pos + 12]
            pos += 12
            if tag == 0x8769 and ftype == 4 and count == 1:
                (sub_off,) = struct.unpack(f"{endian}I", val_bytes)
                walk_ifd(sub_off, _TIFF_TAGS, out)
            elif tag == 0x8825 and ftype == 4 and count == 1:
                (gps_off,) = struct.unpack(f"{endian}I", val_bytes)
                walk_ifd(gps_off, _GPS_TAGS, gps_raw)
            elif tag in tag_map:
                decoded = _decode_ifd_value(tiff, endian, ftype, count, val_bytes)
                if decoded is not None and tag_map[tag] not in target:
                    target[tag_map[tag]] = decoded

    (ifd0_offset,) = struct.unpack(f"{endian}I", tiff[4:8])
    walk_ifd(ifd0_offset, _TIFF_TAGS, out)

    # Format rational EXIF values cleanly.
    if isinstance(exp := out.get("ExposureTime"), tuple) and len(exp) == 2 and exp[1]:
        num, den = exp
        if 0 < num < den and den % num == 0:
            out["ExposureTime"] = f"1/{den // num} s"
        else:
            out["ExposureTime"] = f"{num / den:.4g} s"
    if isinstance(fnum := out.get("FNumber"), tuple) and len(fnum) == 2 and fnum[1]:
        out["FNumber"] = f"f/{fnum[0] / fnum[1]:.2g}"
    if isinstance(fl := out.get("FocalLength"), tuple) and len(fl) == 2 and fl[1]:
        out["FocalLength"] = f"{fl[0] / fl[1]:.1f} mm"

    # Format GPS coordinates if present.
    def _dms_to_deg(dms: object) -> float | None:
        if not isinstance(dms, list) or len(dms) != 3:
            return None
        parts: list[float] = []
        for item in dms:
            if not isinstance(item, tuple) or len(item) != 2 or item[1] == 0:
                return None
            parts.append(item[0] / item[1])
        return parts[0] + parts[1] / 60.0 + parts[2] / 3600.0

    lat = _dms_to_deg(gps_raw.get("GPSLatitude"))
    lon = _dms_to_deg(gps_raw.get("GPSLongitude"))
    if lat is not None and lon is not None:
        lat_ref = str(gps_raw.get("GPSLatitudeRef") or "N").upper()[:1]
        lon_ref = str(gps_raw.get("GPSLongitudeRef") or "E").upper()[:1]
        out["GPSCoordinates"] = f"{lat:.6f}° {lat_ref}, {lon:.6f}° {lon_ref}"
    if isinstance(alt := gps_raw.get("GPSAltitude"), tuple) and len(alt) == 2 and alt[1]:
        sign = -1 if gps_raw.get("GPSAltitudeRef") == 1 else 1
        out["GPSAltitude"] = f"{sign * alt[0] / alt[1]:.1f} m"

    return out


def extract_image_exif(path: Path) -> dict[str, object]:
    """Read-only header inspection for JPEG, TIFF, PNG, and WebP EXIF metadata."""
    try:
        with path.open("rb") as f:
            head = f.read(2 * 1024 * 1024)
    except OSError:
        return {}

    if len(head) < 12:
        return {}

    # Raw TIFF
    if head[:4] in (b"II*\x00", b"MM\x00*"):
        meta = _parse_tiff_exif(head)
        return _finalize_dimensions(meta)

    # JPEG
    if head[:2] == b"\xff\xd8":
        meta: dict[str, object] = {}
        pos = 2
        while pos + 4 <= len(head) and head[pos] == 0xFF:
            marker = head[pos + 1]
            pos += 2
            if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
                continue
            if marker == 0xDA or pos + 2 > len(head):  # SOS
                break
            (seg_len,) = struct.unpack(">H", head[pos : pos + 2])
            if seg_len < 2 or pos + seg_len > len(head):
                break
            payload = head[pos + 2 : pos + seg_len]
            if marker == 0xE1 and payload.startswith(b"Exif\x00\x00"):
                meta.update(_parse_tiff_exif(payload[6:]))
            elif marker in (0xC0, 0xC1, 0xC2) and len(payload) >= 5:
                height, width = struct.unpack(">HH", payload[1:5])
                meta.setdefault("ImageWidth", width)
                meta.setdefault("ImageHeight", height)
            pos += seg_len
        return _finalize_dimensions(meta)

    # PNG
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        meta = {}
        pos = 8
        while pos + 8 <= len(head):
            length = int.from_bytes(head[pos : pos + 4], "big")
            ctype = head[pos + 4 : pos + 8]
            chunk_start = pos + 8
            chunk_end = chunk_start + length
            if chunk_end + 4 > len(head):
                break
            chunk = head[chunk_start:chunk_end]
            if ctype == b"IHDR" and len(chunk) >= 8:
                width, height = struct.unpack(">II", chunk[:8])
                meta.setdefault("ImageWidth", width)
                meta.setdefault("ImageHeight", height)
            elif ctype == b"eXIf":
                tiff = chunk[6:] if chunk.startswith(b"Exif\x00\x00") else chunk
                meta.update(_parse_tiff_exif(tiff))
            elif ctype == b"tEXt" and b"\x00" in chunk:
                key_b, val_b = chunk.split(b"\x00", 1)
                key = key_b.decode("latin-1", errors="ignore").strip()
                val = val_b.decode("utf-8", errors="replace").strip()
                if key and val:
                    meta.setdefault(key, val)
            elif ctype == b"IEND":
                break
            pos = chunk_end + 4
        return _finalize_dimensions(meta)

    # WebP
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        meta = {}
        pos = 12
        while pos + 8 <= len(head):
            fourcc = head[pos : pos + 4]
            (size,) = struct.unpack("<I", head[pos + 4 : pos + 8])
            chunk_start = pos + 8
            chunk_end = chunk_start + size
            if chunk_end > len(head):
                break
            if fourcc == b"EXIF":
                chunk = head[chunk_start:chunk_end]
                tiff = chunk[6:] if chunk.startswith(b"Exif\x00\x00") else chunk
                meta.update(_parse_tiff_exif(tiff))
                break
            pos = chunk_end + (size % 2)
        return _finalize_dimensions(meta)

    return {}


def _finalize_dimensions(meta: dict[str, object]) -> dict[str, object]:
    w, h = meta.get("ImageWidth"), meta.get("ImageHeight")
    if w and h and "Dimensions" not in meta:
        meta["Dimensions"] = f"{w} × {h}"
    return meta


def _collect_exif_highlights(
    folder: Path, manifest_meta: dict, existing_files: list[str]
) -> list[dict[str, object]]:
    merged: dict[str, object] = {}

    # 1. Manifest embedded EXIF dict if present.
    for key in ("exif", "exif_highlights"):
        val = manifest_meta.get(key)
        if isinstance(val, dict):
            merged.update({k: v for k, v in val.items() if v not in (None, "")})

    # 2. Sidecar exif.json / *.exif.json / *.info.json files if present.
    for rel in existing_files:
        lower = rel.lower()
        if lower.endswith("exif.json") or lower == "raw_media/exif.json":
            parsed = _read_json_safe(folder / rel)
            if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
                merged.update({k: v for k, v in parsed[0].items() if v not in (None, "")})
            elif isinstance(parsed, dict):
                merged.update({k: v for k, v in parsed.items() if v not in (None, "")})
        elif lower.endswith(".info.json"):
            info = _read_json_safe(folder / rel)
            if isinstance(info, dict):
                if info.get("resolution") and "Dimensions" not in merged:
                    merged["Dimensions"] = info["resolution"]
                elif info.get("width") and info.get("height"):
                    merged.setdefault("Dimensions", f"{info['width']} × {info['height']}")
                if info.get("duration_string"):
                    merged.setdefault("Duration", info["duration_string"])
                elif isinstance(dur := info.get("duration"), (int, float)):
                    merged.setdefault("Duration", f"{dur:.1f} s")
                codecs = [
                    c for c in (info.get("vcodec"), info.get("acodec")) if c and c != "none"
                ]
                if codecs:
                    merged.setdefault("Codecs", " / ".join(codecs))
                if info.get("uploader"):
                    merged.setdefault("Uploader", info["uploader"])

    # 3. Binary EXIF read from raw_media image files (never runs on web_capture screenshots).
    for rel in existing_files:
        if rel.startswith("web_capture/"):
            continue
        p = folder / rel
        if p.suffix.lower() in EXIF_IMAGE_EXTS:
            for k, v in extract_image_exif(p).items():
                merged.setdefault(k, v)

    _finalize_dimensions(merged)
    if (
        "GPSLatitude" in merged
        and "GPSLongitude" in merged
        and "GPSCoordinates" not in merged
    ):
        merged["GPSCoordinates"] = f"{merged['GPSLatitude']}, {merged['GPSLongitude']}"

    highlights: list[dict[str, object]] = []
    used_keys: set[str] = {"SourceFile", "ImageWidth", "ImageHeight", "GPSLatitude", "GPSLongitude"}
    for label, candidates, is_ltr in _EXIF_HIGHLIGHT_ORDER:
        for cand in candidates:
            if cand in merged and merged[cand] not in (None, ""):
                val = merged[cand]
                if label == "ISO" and not str(val).upper().startswith("ISO"):
                    val = f"ISO {val}"
                highlights.append({"label": label, "value": str(val), "ltr": is_ltr})
                used_keys.update(candidates)
                break

    # Include any extra custom keys from explicit exif dicts/sidecars (up to 6 extras).
    extras = 0
    for k, v in merged.items():
        if k in used_keys or k.startswith(("ExifTool", "File", "Directory")) or v in (None, ""):
            continue
        if isinstance(v, (str, int, float)):
            highlights.append({"label": k, "value": str(v), "ltr": False})
            extras += 1
            if extras >= 6:
                break

    return highlights


def _classify_artifact(
    filename: str, all_rel_paths: set[str], manifest_meta: dict, tool_versions: dict
) -> str:
    explicit = str(manifest_meta.get("artifact_type") or "").strip().lower()
    if explicit in ("web", "media", "file"):
        return explicit.capitalize()

    if any(p.startswith("web_capture/") for p in all_rel_paths) or filename.lower().endswith(
        (".mhtml", ".mht")
    ):
        return "Web"

    if (
        any(p.startswith(("keyframes/", "frames/")) for p in all_rel_paths)
        or any(t in tool_versions for t in ("yt-dlp", "ffmpeg", "exiftool"))
        or Path(filename).suffix.lower() in MEDIA_EXTS
    ):
        return "Media"

    for p in all_rel_paths:
        if p.startswith("raw_media/") and Path(p).suffix.lower() in MEDIA_EXTS:
            return "Media"

    return "File"


def _build_preview_and_links(
    artifact_id: str,
    artifact_type: str,
    filename: str,
    existing_files: list[str],
    has_manifest: bool,
    has_tsr: bool,
) -> tuple[dict, dict | None, list[dict[str, str]]]:
    existing_set = set(existing_files)

    # Keyframes detection
    keyframe_paths = [
        p
        for p in existing_files
        if Path(p).suffix.lower() in IMAGE_EXTS
        and (
            p.startswith(("keyframes/", "frames/"))
            or "keyframe" in Path(p).stem.lower()
        )
    ]
    all_keyframes = [
        {"path": p, "name": Path(p).name, "url": _artifact_file_url(artifact_id, p)}
        for p in keyframe_paths
    ]

    primary_ext = Path(filename).suffix.lower()
    raw_candidates = [p for p in existing_files if p.startswith("raw_media/")]
    if not primary_ext and raw_candidates:
        primary_ext = Path(raw_candidates[0]).suffix.lower()
    ext_badge = primary_ext.lstrip(".").upper() or artifact_type.upper()

    preview: dict[str, object]
    media_player: dict[str, str] | None = None

    # Playable raw media detection
    for p in raw_candidates + existing_files:
        if p.startswith("web_capture/"):
            continue
        sfx = Path(p).suffix.lower()
        if sfx in PLAYABLE_VIDEO_EXTS:
            media_player = {
                "kind": "video",
                "url": _artifact_file_url(artifact_id, p),
                "path": p,
            }
            break
        if sfx in PLAYABLE_AUDIO_EXTS and media_player is None:
            media_player = {
                "kind": "audio",
                "url": _artifact_file_url(artifact_id, p),
                "path": p,
            }

    if artifact_type == "Web":
        shot = None
        for candidate in ("web_capture/fullpage.png", "web_capture/screenshot.png"):
            if candidate in existing_set:
                shot = candidate
                break
        if shot is None:
            for p in existing_files:
                if p.startswith("web_capture/") and Path(p).suffix.lower() in IMAGE_EXTS:
                    shot = p
                    break
        if shot:
            preview = {
                "kind": "image",
                "url": _artifact_file_url(artifact_id, shot),
                "keyframes": [],
                "all_keyframes": [],
                "total_keyframes": 0,
                "icon": "web",
                "label": "WEB",
            }
        else:
            preview = {
                "kind": "placeholder",
                "url": None,
                "keyframes": [],
                "all_keyframes": [],
                "total_keyframes": 0,
                "icon": "web",
                "label": "WEB",
            }
    elif artifact_type == "Media":
        has_video = any(Path(p).suffix.lower() in VIDEO_EXTS for p in existing_files) or (
            primary_ext in VIDEO_EXTS
        )
        has_audio = any(Path(p).suffix.lower() in AUDIO_EXTS for p in existing_files) or (
            primary_ext in AUDIO_EXTS
        )
        thumb_path = None
        for p in existing_files:
            if p in keyframe_paths:
                continue
            stem = Path(p).stem.lower()
            sfx = Path(p).suffix.lower()
            if sfx in IMAGE_EXTS and (
                stem in ("thumbnail", "thumb", "poster", "cover")
                or (has_video and sfx in IMAGE_EXTS)
            ):
                thumb_path = p
                break

        raw_image = next(
            (
                p
                for p in raw_candidates + existing_files
                if p not in keyframe_paths and Path(p).suffix.lower() in IMAGE_EXTS
            ),
            None,
        )

        if all_keyframes:
            preview = {
                "kind": "keyframes",
                "url": all_keyframes[0]["url"],
                "keyframes": all_keyframes[:4],
                "all_keyframes": all_keyframes,
                "total_keyframes": len(all_keyframes),
                "icon": "video",
                "label": ext_badge,
            }
        elif thumb_path and has_video:
            preview = {
                "kind": "video_thumb",
                "url": _artifact_file_url(artifact_id, thumb_path),
                "keyframes": [],
                "all_keyframes": [],
                "total_keyframes": 0,
                "icon": "video",
                "label": ext_badge,
            }
        elif raw_image:
            preview = {
                "kind": "image",
                "url": _artifact_file_url(artifact_id, raw_image),
                "keyframes": [],
                "all_keyframes": [],
                "total_keyframes": 0,
                "icon": "image",
                "label": ext_badge,
            }
        elif media_player and media_player["kind"] == "video":
            preview = {
                "kind": "video",
                "url": media_player["url"],
                "keyframes": [],
                "all_keyframes": [],
                "total_keyframes": 0,
                "icon": "video",
                "label": ext_badge,
            }
        else:
            preview = {
                "kind": "placeholder",
                "url": None,
                "keyframes": [],
                "all_keyframes": [],
                "total_keyframes": 0,
                "icon": "audio" if has_audio else "video" if has_video else "image",
                "label": ext_badge,
            }
    else:
        preview = {
            "kind": "placeholder",
            "url": None,
            "keyframes": [],
            "all_keyframes": [],
            "total_keyframes": 0,
            "icon": "file",
            "label": ext_badge,
        }

    # Build direct quick-action links for local assets (.mhtml, PNG, raw media, HAR, manifest)
    quick_links: list[dict[str, str]] = []
    if artifact_type == "Web":
        for rel, label in (
            ("web_capture/fullpage.png", "Open Screenshot (.png)"),
            ("web_capture/page.mhtml", "Open Snapshot (.mhtml)"),
            ("web_capture/capture.har", "Open Network HAR (.har)"),
            ("web_capture/meta.json", "Open Capture Meta (.json)"),
        ):
            if rel in existing_set:
                quick_links.append(
                    {"label": label, "url": _artifact_file_url(artifact_id, rel)}
                )
    else:
        for p in raw_candidates:
            name = Path(p).name
            prefix = "Open Raw Media" if artifact_type == "Media" else "Open File"
            quick_links.append(
                {
                    "label": prefix,
                    "filename": name,
                    "url": _artifact_file_url(artifact_id, p),
                }
            )
        for p in existing_files:
            if p not in raw_candidates and p not in keyframe_paths and not p.endswith(".json"):
                quick_links.append(
                    {
                        "label": "Open",
                        "filename": Path(p).name,
                        "url": _artifact_file_url(artifact_id, p),
                    }
                )

    if has_manifest:
        quick_links.append(
            {
                "label": "Open manifest.json",
                "url": _artifact_file_url(artifact_id, crypto.MANIFEST),
            }
        )
    if has_tsr:
        quick_links.append(
            {
                "label": "Download RFC 3161 (.tsr)",
                "url": _artifact_file_url(artifact_id, crypto.TSR),
            }
        )

    return preview, media_player, quick_links


def _open_readonly_db(db_path: Path) -> sqlite3.Connection:
    uri = db_path.resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON")
    return conn


def build_case_data(case_dir: Path, roots: list[x509.Certificate]) -> dict:
    """Read case.db and artifacts/ read-only and compute live integrity & timeline records."""
    resolved_case = case_dir.resolve()
    db_path = resolved_case / "case.db"

    with closing(_open_readonly_db(db_path)) as conn:
        db_rows = {
            row["id"]: dict(row)
            for row in conn.execute("SELECT * FROM artifacts")
        }

    index = {artifact_id: row["manifest_sha256"] for artifact_id, row in db_rows.items()}
    verdicts = crypto.verify_case(resolved_case, index, roots)

    records: list[dict] = []
    tag_counter: Counter[str] = Counter()
    type_counts = {"Web": 0, "Media": 0, "File": 0}
    status_counts = {"verified": 0, "timestamped": 0, "tampered": 0}

    for folder, verdict in verdicts.items():
        artifact_id = folder.name
        row = db_rows.get(artifact_id)
        manifest_path = folder / crypto.MANIFEST
        has_manifest = crypto.has_file(folder, crypto.MANIFEST)

        manifest_data = _read_json_safe(manifest_path) if has_manifest else None
        manifest_dict = manifest_data if isinstance(manifest_data, dict) else {}
        manifest_meta = (
            manifest_dict.get("metadata")
            if isinstance(manifest_dict.get("metadata"), dict)
            else {}
        )
        tool_versions = (
            manifest_dict.get("tool_versions")
            if isinstance(manifest_dict.get("tool_versions"), dict)
            else {}
        )
        raw_problems, tsa_signed = verdict.problems, verdict.signed_at
        expected_manifest_sha = index.get(artifact_id)
        expected_files = (
            {str(k): str(v) for k, v in manifest_dict["files"].items()}
            if isinstance(manifest_dict.get("files"), dict)
            else {}
        )

        try:
            actual_files = crypto.hash_files(folder)
        except OSError:
            actual_files = {}

        actual_manifest_sha: str | None = None
        if has_manifest:
            try:
                actual_manifest_sha = crypto.sha256_file(manifest_path)
            except OSError:
                actual_manifest_sha = None

        # Format problems relative to the artifact folder where possible.
        problem_items: list[dict[str, str]] = []
        for p_path, p_code in sorted(raw_problems.items()):
            try:
                rel_p = p_path.relative_to(folder).as_posix() or "."
            except ValueError:
                rel_p = p_path.name
            problem_items.append({"path": rel_p, "problem": p_code})

        if problem_items:
            integrity_status = "tampered"
            integrity_label = "Tampered"
        elif tsa_signed is not None:
            integrity_status = "timestamped"
            integrity_label = "Timestamped via RFC 3161"
        else:
            integrity_status = "verified"
            integrity_label = "Verified"
        status_counts[integrity_status] += 1

        # Combine metadata from case.db and manifest.json / web_capture/meta.json.
        created_utc = (
            (row["created_utc"] if row else None)
            or str(manifest_dict.get("created_utc") or "")
        )
        filename = (
            (row["filename"] if row else None)
            or str(manifest_meta.get("original_filename") or artifact_id)
        )
        source_url = (row["source_url"] if row else None) or manifest_meta.get("source_url")
        note = (row["note"] if row else None) or manifest_meta.get("note")

        tags: list[str] = []
        if row and row["tags"]:
            tags.extend(t.strip() for t in str(row["tags"]).split(",") if t.strip())
        if isinstance(manifest_meta.get("tags"), list):
            for t in manifest_meta["tags"]:
                ts = str(t).strip()
                if ts and ts not in tags:
                    tags.append(ts)
        for t in tags:
            tag_counter[t] += 1

        all_rel_paths = set(expected_files.keys()) | set(actual_files.keys())
        existing_files = sorted(actual_files.keys())

        artifact_type = _classify_artifact(filename, all_rel_paths, manifest_meta, tool_versions)
        type_counts[artifact_type] += 1

        web_meta_raw = (
            _read_json_safe(folder / "web_capture" / "meta.json")
            if "web_capture/meta.json" in actual_files
            else None
        )
        web_meta = web_meta_raw if isinstance(web_meta_raw, dict) else {}

        title = (
            str(manifest_meta.get("title") or "").strip()
            or str(web_meta.get("title") or "").strip()
            or filename
        )
        final_url = str(web_meta.get("final_url") or "").strip() or None

        preview, media_player, quick_links = _build_preview_and_links(
            artifact_id=artifact_id,
            artifact_type=artifact_type,
            filename=filename,
            existing_files=existing_files,
            has_manifest=has_manifest,
            has_tsr=crypto.has_file(folder, crypto.TSR),
        )

        exif_highlights = _collect_exif_highlights(folder, manifest_meta, existing_files)

        # Capture & file metadata rows
        capture_meta: list[dict[str, object]] = [
            {"label": "Artifact ID", "value": artifact_id, "ltr": True},
            {"label": "Primary File", "value": filename, "ltr": False},
        ]
        if isinstance(size_b := manifest_meta.get("size_bytes"), int):
            capture_meta.append(
                {"label": "Original Size", "value": _format_bytes(size_b), "ltr": True}
            )
        if orig_mtime := manifest_meta.get("original_mtime_utc"):
            capture_meta.append(
                {"label": "Original MTime", "value": _format_utc(str(orig_mtime)), "ltr": True}
            )
        if final_url and final_url != source_url:
            capture_meta.append({"label": "Final URL", "value": final_url, "ltr": True})
        if (http_status := web_meta.get("http_status")) is not None:
            capture_meta.append({"label": "HTTP Status", "value": str(http_status), "ltr": True})
        if isinstance(vp := web_meta.get("viewport"), dict) and vp.get("width"):
            capture_meta.append(
                {"label": "Viewport", "value": f"{vp.get('width')} × {vp.get('height')}", "ltr": True}
            )
        if tool_versions:
            tools_str = ", ".join(f"{k} {v}" for k, v in sorted(tool_versions.items()))
            capture_meta.append({"label": "Tooling", "value": tools_str, "ltr": True})

        # Per-file SHA-256 verification list
        file_entries: list[dict[str, str | None]] = []
        for rel in sorted(all_rel_paths):
            exp_sha = expected_files.get(rel)
            act_sha = actual_files.get(rel)
            matches = act_sha is not None and act_sha == exp_sha
            f_status = raw_problems.get(folder / rel, "OK" if matches else "UNVERIFIED")
            file_entries.append(
                {
                    "path": rel,
                    "url": _artifact_file_url(artifact_id, rel) if act_sha is not None else None,
                    "sha256_expected": exp_sha,
                    "sha256_actual": act_sha,
                    "status": f_status,
                }
            )

        if not has_manifest:
            manifest_status = "MISSING"
        else:
            manifest_status = raw_problems.get(manifest_path, "OK")

        tsa_iso = tsa_signed.astimezone(UTC).isoformat() if tsa_signed else None
        tsa_disp = _format_utc(tsa_iso) if tsa_iso else None

        search_parts = [
            artifact_id,
            artifact_type,
            integrity_label,
            title,
            filename,
            source_url or "",
            final_url or "",
            note or "",
            " ".join(tags),
            expected_manifest_sha or "",
            actual_manifest_sha or "",
            " ".join(f["path"] or "" for f in file_entries),
            " ".join((f["sha256_actual"] or f["sha256_expected"] or "") for f in file_entries),
            " ".join(f"{h['label']} {h['value']}" for h in exif_highlights),
        ]

        records.append(
            {
                "id": artifact_id,
                "created_utc": created_utc,
                "created_display": _format_utc(created_utc),
                "artifact_type": artifact_type,
                "type_slug": artifact_type.lower(),
                "title": title,
                "filename": filename,
                "source_url": source_url,
                "final_url": final_url,
                "note": note,
                "tags": tags,
                "integrity": {
                    "status": integrity_status,
                    "label": integrity_label,
                    "tsa_signed_utc": tsa_iso,
                    "tsa_signed_display": tsa_disp,
                    "problems": problem_items,
                },
                "preview": preview,
                "media_player": media_player,
                "quick_links": quick_links,
                "exif_highlights": exif_highlights,
                "capture_meta": capture_meta,
                "manifest_url": (
                    _artifact_file_url(artifact_id, crypto.MANIFEST)
                    if has_manifest
                    else None
                ),
                "manifest_status": manifest_status,
                "manifest_sha256_db": expected_manifest_sha,
                "manifest_sha256_actual": actual_manifest_sha,
                "files": file_entries,
                "search_blob": " ".join(p for p in search_parts if p),
            }
        )

    # Strict chronological order (oldest -> newest, tie-broken by artifact ID).
    records.sort(key=lambda item: (item["created_utc"], item["id"]))

    now_utc = datetime.now(UTC)
    all_tags = [
        {"name": name, "count": count}
        for name, count in sorted(tag_counter.items(), key=lambda kv: (-kv[1], kv[0]))
    ]

    return {
        "case_name": resolved_case.name,
        "case_path": str(resolved_case),
        "verified_at_utc": now_utc.isoformat(timespec="seconds"),
        "verified_at_display": now_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "summary": {
            "total": len(records),
            "verified": status_counts["verified"] + status_counts["timestamped"],
            "verified_only": status_counts["verified"],
            "timestamped": status_counts["timestamped"],
            "tampered": status_counts["tampered"],
            "counts_by_type": type_counts,
            "all_tags": all_tags,
        },
        "artifacts": records,
    }


def _filter_artifacts(
    artifacts: list[dict],
    tag: str | None = None,
    q: str | None = None,
    artifact_type: str | None = None,
) -> list[dict]:
    result = artifacts
    if artifact_type and artifact_type.lower() != "all":
        wanted_type = artifact_type.lower()
        result = [a for a in result if a["type_slug"] == wanted_type]
    if tag:
        wanted_tags = [t.strip() for t in tag.split(",") if t.strip()]
        if wanted_tags:
            result = [a for a in result if all(wt in a["tags"] for wt in wanted_tags)]
    if q and q.strip():
        terms = [t.casefold() for t in q.strip().split() if t]
        result = [
            a
            for a in result
            if all(term in a["search_blob"].casefold() for term in terms)
        ]
    return result


def _is_own_address(sent: str, address: str, port: int, host: str) -> bool:
    """Whether a Host header names the address that the browser reached, or the --host name."""
    if port == 80 and not sent.endswith(":80"):
        sent += ":80"  # Browsers leave it out.
    names = {f"[{address}]" if ":" in address else address, host.lower()}
    if address == "::1" or address.startswith("127."):
        names.add("localhost")
    return sent.lower() in {f"{name}:{port}" for name in names}


def _own_address_only(app, host: str):
    """Refuse other host names: a website can point its own at this PC (DNS rebinding) and read the case."""

    async def guard(scope, receive, send):
        answer = app
        if scope["type"] == "http" and not _is_own_address(
            Headers(scope=scope).get("host", ""), *scope["server"], host
        ):
            answer = PlainTextResponse("This is not the address of the viewer", 421)
        await answer(scope, receive, send)

    return guard


def create_app(
    case_dir: Path, ca_bundle: Path | None = None, host: str = "127.0.0.1"
) -> FastAPI:
    """Create the read-only FastAPI viewer application for case_dir, to be served on host."""
    resolved_case = case_dir.resolve()
    if not (resolved_case / "case.db").is_file():
        raise FileNotFoundError(f"no case.db in {case_dir}")

    roots = crypto.load_roots(ca_bundle)
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    app = FastAPI(
        title=f"evault — {resolved_case.name}",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.add_middleware(_own_address_only, host=host)

    @app.get("/", response_class=HTMLResponse)
    def timeline_page(
        request: Request,
        tag: str | None = Query(default=None),
        q: str | None = Query(default=None),
        type: str | None = Query(default=None),
    ) -> Response:
        case_data = build_case_data(resolved_case, roots)
        # Keep all cards in DOM when unfiltered so client-side instant filters can toggle all items;
        # when server-side query params are passed, client JS also syncs them cleanly.
        has_server_filter = bool(tag or q or type)
        shown = (
            _filter_artifacts(case_data["artifacts"], tag=tag, q=q, artifact_type=type)
            if has_server_filter
            else case_data["artifacts"]
        )
        # Even when query params are passed via URL, if rendered for browser JS we still want
        # filtered results visible immediately on server response.
        response = templates.TemplateResponse(
            request=request,
            name="index.html",
            context={
                "case": case_data,
                "artifacts": shown,
                "tag_filter": tag,
                "query_filter": q,
                "server_filtered": has_server_filter,
            },
        )
        response.headers["Content-Security-Policy"] = VIEWER_CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.get("/api/case")
    def case_api(
        tag: str | None = Query(default=None),
        q: str | None = Query(default=None),
        type: str | None = Query(default=None),
    ) -> JSONResponse:
        case_data = build_case_data(resolved_case, roots)
        filtered = _filter_artifacts(
            case_data["artifacts"], tag=tag, q=q, artifact_type=type
        )
        payload = {**case_data, "artifacts": filtered}
        return JSONResponse(payload, headers={"X-Content-Type-Options": "nosniff"})

    @app.get("/static/{asset_name}")
    def static_asset(asset_name: str) -> FileResponse:
        if "/" in asset_name or "\\" in asset_name or ".." in asset_name or Path(asset_name).drive:
            raise HTTPException(status_code=404, detail="Not found")
        target = (STATIC_DIR / asset_name).resolve()
        if not target.is_relative_to(STATIC_DIR) or not target.is_file():
            raise HTTPException(status_code=404, detail="Not found")
        return FileResponse(
            target,
            media_type=_guess_media_type(target),
            headers={"X-Content-Type-Options": "nosniff"},
        )

    @app.get("/favicon.ico")
    def favicon() -> FileResponse:
        return FileResponse(
            STATIC_DIR / "favicon.svg",
            media_type="image/svg+xml",
            headers={"X-Content-Type-Options": "nosniff"},
        )

    @app.get("/artifacts/{artifact_id}/files/{file_path:path}")
    def artifact_file(artifact_id: str, file_path: str) -> FileResponse:
        if not crypto.is_plain_name(artifact_id):
            raise HTTPException(status_code=404, detail="Artifact not found")
        # Windows logs in to \\server\share when it is merely looked up, so refuse it before resolve().
        relative = Path(artifact_id, file_path)
        if relative.anchor or ".." in relative.parts:
            raise HTTPException(status_code=404, detail="File not found")
        # From the top down, because looking at anything beyond a link already follows it.
        step = resolved_case
        for part in ("artifacts", *relative.parts):
            step /= part
            if crypto.is_link(step):
                raise HTTPException(status_code=404, detail="File not found")
        artifacts_root = (resolved_case / "artifacts").resolve()
        target = (artifacts_root / relative).resolve()
        if (
            not target.is_relative_to(artifacts_root)
            or target == artifacts_root
            or not target.is_file()
        ):
            raise HTTPException(status_code=404, detail="File not found")

        headers = {
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "script-src 'none'; object-src 'none'",
        }
        return FileResponse(
            target,
            media_type=_guess_media_type(target),
            headers=headers,
        )

    return app
