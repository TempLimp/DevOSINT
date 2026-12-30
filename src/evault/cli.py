"""Typer CLI entrypoints."""

import sqlite3
import sys
from datetime import datetime
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

import typer

from evault import capture_media, crypto, db, exporter

# Completion install writes to the user's shell profile, which breaks portability.
app = typer.Typer(add_completion=False, no_args_is_help=True)


def run() -> None:
    """Start the command line."""
    # Or Typer takes "clip [1].mp4" for a pattern on Windows, and silently ingests "clip 1.mp4".
    app(windows_expand_args=False)


@app.callback()
def main() -> None:
    """Portable, deterministic evidence vault."""
    # Piped Windows output defaults to a legacy codepage that cannot print every filename.
    if sys.stdout:  # pythonw.exe has none.
        sys.stdout.reconfigure(encoding="utf-8")


def _existing_case(case_dir: Path | None) -> Path | None:
    # sqlite3.connect would silently create an empty case.db.
    if case_dir and not crypto.has_file(case_dir.resolve(), "case.db"):
        raise typer.BadParameter(f"no case.db in {case_dir} (run 'evault init' first)")
    return case_dir


def _is_web_url(text: str) -> bool:
    return urlsplit(text).scheme in ("http", "https")


def _web_url(url: str) -> str:
    # Chromium would also open file:// and record local files as web evidence.
    if not _is_web_url(url):
        raise typer.BadParameter("must start with http:// or https://")
    return url


def _media_source(source: str) -> str:
    if not _is_web_url(source) and not Path(source).is_file():
        raise typer.BadParameter(f"{source} is not an http(s) URL or an existing file")
    return source


def _split_tags(tags: str) -> list[str]:
    return [t.strip() for t in tags.split(",") if t.strip()]


def _pem_bundle(path: Path | None) -> Path | None:
    try:
        crypto.load_roots(path)
    except ValueError as e:
        raise typer.BadParameter(str(e))
    return path


CaseDir = Annotated[Path, typer.Argument(callback=_existing_case)]
Tsa = Annotated[str, typer.Option(callback=_web_url, help="RFC 3161 timestamp server.")]
NoTsa = Annotated[bool, typer.Option("--no-tsa", help="Skip timestamping (offline capture).")]
Tags = Annotated[str, typer.Option(help="Comma-separated.")]
CaBundle = Annotated[
    Path | None,
    typer.Option(
        exists=True,
        dir_okay=False,
        callback=_pem_bundle,
        help="PEM file of extra trusted TSA roots, e.g. FreeTSA's.",
    ),
]
DEFAULT_TSA = "http://timestamp.digicert.com"


def _report_and_timestamp(folder: Path, tsa: str, no_tsa: bool) -> None:
    typer.echo(folder)
    if no_tsa:
        return
    try:
        crypto.request_timestamp(folder, tsa)
    except (OSError, ValueError) as e:
        typer.echo(
            f"WARNING: no timestamp from {tsa}; artifact saved with local hashes only. Reason: {e}",
            err=True,
        )


@app.command()
def init(case_dir: Path) -> None:
    """Create case.db and artifacts/ in CASE_DIR. Safe to repeat."""
    db.init_case(case_dir)
    typer.echo(f"Case ready: {case_dir}")


@app.command()
def ingest_file(
    case_dir: CaseDir,
    file_path: Annotated[Path, typer.Argument(exists=True, dir_okay=False, readable=True)],
    source_url: str | None = None,
    note: str | None = None,
    tags: Tags = "",
    tsa: Tsa = DEFAULT_TSA,
    no_tsa: NoTsa = False,
) -> None:
    """Copy FILE_PATH into the case as a new hashed artifact."""
    folder = capture_media.ingest_file(case_dir, file_path, source_url, note, _split_tags(tags))
    _report_and_timestamp(folder, tsa, no_tsa)


@app.command("capture-media")
def capture_media_command(
    case_dir: CaseDir,
    source: Annotated[
        str, typer.Argument(callback=_media_source, help="Media page URL or local file.")
    ],
    note: str | None = None,
    tags: Tags = "",
    tsa: Tsa = DEFAULT_TSA,
    no_tsa: NoTsa = False,
) -> None:
    """Capture media with its EXIF, stream details and keyframes as a new hashed artifact.

    Uses exiftool, ffprobe and ffmpeg from ./bin, or else from PATH.
    """
    try:
        folder, warnings = capture_media.capture_media(
            case_dir, source, _is_web_url(source), note, _split_tags(tags)
        )
    except OSError as e:
        typer.echo(f"Capture failed, nothing saved: {e}", err=True)
        raise typer.Exit(1)
    for warning in warnings:
        typer.echo(f"WARNING: {warning}", err=True)
    _report_and_timestamp(folder, tsa, no_tsa)


@app.command()
def capture_url(
    case_dir: CaseDir,
    url: Annotated[str, typer.Argument(callback=_web_url)],
    note: str | None = None,
    tags: Tags = "",
    timeout: Annotated[
        int, typer.Option(min=1, help="Seconds allowed to load and go network-idle.")
    ] = 30,
    no_har: Annotated[
        bool,
        typer.Option("--no-har", help="Do not record network traffic, which may hold cookies."),
    ] = False,
    tsa: Tsa = DEFAULT_TSA,
    no_tsa: NoTsa = False,
) -> None:
    """Capture URL (screenshot, MHTML, HAR) into the case as a new hashed artifact.

    Uses Chromium from PLAYWRIGHT_BROWSERS_PATH, else ./.browsers, else Playwright's own folder.
    """
    # Playwright is slow to import, so the other commands skip it.
    from playwright.sync_api import Error

    from evault import capture_web

    try:
        folder = capture_web.capture_url(case_dir, url, timeout, note, _split_tags(tags), no_har)
    except Error as e:
        typer.echo(f"Capture failed, nothing saved: {e.message}", err=True)
        raise typer.Exit(1)
    _report_and_timestamp(folder, tsa, no_tsa)


def _verify(case_dir: Path, ca_bundle: Path | None) -> tuple[dict[Path, str], dict[Path, datetime]]:
    """Check the whole case, print the result, and return (problems, timestamps) by path."""
    roots = crypto.load_roots(ca_bundle)
    verdicts = crypto.verify_case(case_dir, db.manifest_hashes(case_dir), roots)
    problems = {path: p for v in verdicts.values() for path, p in v.problems.items()}
    timestamps = {folder: v.signed_at for folder, v in verdicts.items() if v.signed_at}
    for folder, signed_at in timestamps.items():
        # Shown because a forger can always get a fresh timestamp, just not an old one.
        typer.echo(f"TIMESTAMPED {signed_at.isoformat()} {folder}")
    for folder, verdict in verdicts.items():
        if verdict.timestamp_error is not None:
            typer.echo(f"{folder / crypto.TSR}: {verdict.timestamp_error}", err=True)
    for path, problem in sorted(problems.items()):
        typer.echo(f"{problem} {path}")
    if problems:
        typer.echo(f"FAILED: {len(problems)} problem(s)")
    else:
        typer.echo(f"OK: {len(verdicts)} artifact(s) verified, {len(timestamps)} timestamped")
    return problems, timestamps


@app.command()
def verify(case_dir: CaseDir, ca_bundle: CaBundle = None) -> None:
    """Re-hash every artifact and check timestamps, offline.

    Exits 1 and lists each bad path if anything changed.
    """
    problems, _ = _verify(case_dir, ca_bundle)
    if problems:
        raise typer.Exit(1)


@app.command()
def serve(
    case_dir: CaseDir,
    port: Annotated[int, typer.Option(min=1, max=65535)] = 8765,
    host: Annotated[
        str,
        typer.Option(help="Any other address shows the case to your network, without a login."),
    ] = "127.0.0.1",
    ca_bundle: CaBundle = None,
) -> None:
    """Browse the case in a read-only local web viewer."""
    # FastAPI is slow to import, so the other commands skip it.
    import uvicorn

    from evault import web

    viewer = web.create_app(case_dir, ca_bundle, host)
    typer.echo(f"Viewer: http://{host}:{port} (press Ctrl+C to stop)")
    uvicorn.run(viewer, host=host, port=port)


@app.command("studio")
def studio_command(
    case_dir: Annotated[Path | None, typer.Argument(callback=_existing_case)] = None,
    port: Annotated[int, typer.Option(min=0, max=65535, help="0 picks a free port.")] = 0,
    host: Annotated[
        Literal["127.0.0.1", "localhost"],
        typer.Option(help="Only this PC, because anyone who can open the studio can add evidence."),
    ] = "127.0.0.1",
    no_browser: Annotated[
        bool, typer.Option("--no-browser", help="Print the address without opening it.")
    ] = False,
) -> None:
    """Create cases, add evidence and export dossiers in a window, without the terminal."""
    # FastAPI is slow to import, so the other commands skip it.
    from evault import studio

    try:
        studio.run(case_dir, host, port, not no_browser)
    except (OSError, sqlite3.Error) as e:
        typer.echo(f"Studio not started: {e}", err=True)
        raise typer.Exit(1)


@app.command()
def export(
    case_dir: CaseDir,
    out: Annotated[
        Path, typer.Option(help="New .zip file; any other name creates a folder instead.")
    ],
    allow_unverified: Annotated[
        bool,
        typer.Option("--allow-unverified", help="Export a failing case, with a warning banner."),
    ] = False,
    strip_har: Annotated[
        bool,
        typer.Option(
            "--strip-har",
            help="Leave out capture.har network recordings. The copy then fails verify as MISSING.",
        ),
    ] = False,
    ca_bundle: CaBundle = None,
) -> None:
    """Verify the case, then package it with a printable index.html dossier."""
    if out.exists():
        raise typer.BadParameter(f"{out} already exists", param_hint="--out")
    if case_dir.resolve() / "artifacts" in out.resolve().parents:
        raise typer.BadParameter("cannot be inside the case's artifacts folder", param_hint="--out")
    problems, timestamps = _verify(case_dir, ca_bundle)
    if problems and not allow_unverified:
        typer.echo(
            "Export refused: the case failed verification. "
            "Pass --allow-unverified to export it anyway, marked as unverified.",
            err=True,
        )
        raise typer.Exit(1)
    try:
        omitted = exporter.export_case(case_dir, out, problems, timestamps, strip_har)
    except OSError as e:
        typer.echo(f"Export failed, nothing written: {e}", err=True)
        raise typer.Exit(1)
    typer.echo(f"Exported: {out}")
    if omitted:
        typer.echo(
            f"NOTE: {omitted} capture.har file(s) left out after their hashes were recorded, so "
            "'evault verify' on this copy fails with MISSING web_capture/capture.har for each. "
            "The other files and the timestamps (.tsr) verify as in the original case. "
            "To avoid this, capture with --no-har.",
            err=True,
        )
