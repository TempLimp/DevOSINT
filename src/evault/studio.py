"""Capture Studio: a local window that adds evidence to a case, around the read-only viewer.

Every capture and export runs the matching `evault` command in a process of its own. So the window
has the same checks and results as the terminal, and Playwright stays out of the server's event loop.
"""

import json
import os
import secrets
import socket
import sqlite3
import subprocess
import sys
import webbrowser
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from uuid import uuid4

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from evault import db, web

# Apart from static/ and templates/, which `evault serve` and evault-verify.exe offer to browsers.
UI_DIR = web.PACKAGE_DIR / "studio_ui"
ASSETS = {
    "studio.css": UI_DIR,
    "studio.js": UI_DIR,
    "app.css": web.STATIC_DIR,
    "favicon.svg": web.STATIC_DIR,
}
ACTIONS = {
    "capture-url": "Capture URL",
    "capture-media": "Capture Media",
    "ingest-file": "Ingest File",
}

# Not pythonw.exe, under which every tool a capture starts would open a console window. -P stops
# Python importing modules planted in the current folder, e.g. among the evidence.
PYTHON = [sys.executable.replace("pythonw.exe", "python.exe"), "-P", "-X", "utf8"]
CHILD = {
    "stdin": subprocess.DEVNULL,
    "stdout": subprocess.PIPE,
    "encoding": "utf-8",
    "errors": "replace",
    "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0),  # Only Windows has it.
}

# Runs in its own process, because Tk crashes when used from the server's changing threads.
DIALOG = """
import json, sys, tkinter
from tkinter import filedialog
window = tkinter.Tk()
window.withdraw()
window.attributes("-topmost", True)  # Or it opens behind the browser window.
show = getattr(filedialog, sys.argv[1])
print(show(parent=window, **json.loads(sys.argv[2])) or "", end="")
"""


def ask_path(dialog: str, **options) -> Path | None:
    """Show one of tkinter's file dialogs and return the chosen path, or None if cancelled."""
    result = subprocess.run(
        [*PYTHON, "-c", DIALOG, dialog, json.dumps(options)], stderr=subprocess.PIPE, **CHILD
    )
    if result.returncode:
        raise OSError(f"the file dialog did not open: {result.stderr}")
    return Path(result.stdout) if result.stdout else None


class Capture(BaseModel):
    action: Literal[*ACTIONS]
    source: str
    note: str = ""
    tags: str = ""
    no_har: bool = False
    no_tsa: bool = False


class Export(BaseModel):
    kind: Literal["zip", "folder"]
    strip_har: bool = False


@dataclass
class Job:
    title: str
    state: Literal["queued", "running", "done", "failed"] = "queued"
    output: str = ""


def _run_job(job: Job, args: list[str]) -> None:
    job.state = "running"
    try:
        with subprocess.Popen(
            [*PYTHON, "-m", "evault", *args],
            stderr=subprocess.STDOUT,
            env={**os.environ, "TYPER_USE_RICH": "0"},  # Plain error messages, without boxes.
            **CHILD,
        ) as process:
            for line in process.stdout:
                job.output = (job.output + line)[-4000:]
        succeeded = process.returncode == 0
    except (OSError, ValueError) as e:  # ValueError: a NUL in the user's text.
        job.output, succeeded = str(e), False
    job.state = "done" if succeeded else "failed"


def create_app(case_dir: Path | None, host: str, stop: Callable[[], None]) -> FastAPI:
    """Create the studio, to be served on host. Its Quit button calls stop."""
    token = secrets.token_urlsafe()
    templates = Jinja2Templates(directory=UI_DIR)
    jobs: dict[str, Job] = {}
    # One worker, so captures cannot compete. Python lets it finish its jobs before exiting.
    worker = ThreadPoolExecutor(max_workers=1)

    def own_page_only(request: Request) -> None:
        # Captured pages are served from this address too, so only the token proves who is asking.
        sent = request.headers.get("x-evault-token", "")
        if request.method != "GET" and not (
            request.headers.get("origin") == f"http://{request.headers['host']}"
            and secrets.compare_digest(sent.encode(), token.encode())
        ):
            raise HTTPException(403, "Only the studio's own page can do this")

    app = FastAPI(
        docs_url=None, redoc_url=None, openapi_url=None, dependencies=[Depends(own_page_only)]
    )
    app.add_middleware(web._own_address_only, host=host)
    app.state.case = app.state.viewer = None

    @app.exception_handler(OSError)
    @app.exception_handler(sqlite3.Error)
    def refuse(request: Request, problem: Exception) -> JSONResponse:
        return JSONResponse({"detail": str(problem)}, 400)

    def show(case: Path) -> None:
        viewer = web.create_app(case, None, host)
        db.manifest_hashes(case)  # Fails now if case.db is damaged.
        app.state.case, app.state.viewer = case.resolve(), viewer

    def start(title: str, command: str, *args: str) -> str:
        job_id = uuid4().hex
        jobs[job_id] = Job(title)
        worker.submit(_run_job, jobs[job_id], [command, *args])
        return job_id

    def current_case() -> Path:
        if app.state.case is None:
            raise HTTPException(409, "Open a case first")
        return app.state.case

    if case_dir is not None:
        show(case_dir)

    @app.get("/studio", response_class=HTMLResponse)
    def page(request: Request) -> Response:
        return templates.TemplateResponse(
            request=request,
            name="studio.html",
            context={"case": app.state.case, "actions": ACTIONS, "jobs": jobs, "token": token},
            headers={
                # No other page may frame this one and trick the user into clicking its buttons.
                "Content-Security-Policy": f"{web.VIEWER_CSP}; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @app.get("/studio/{name}")
    def asset(name: str) -> FileResponse:
        if name not in ASSETS:
            raise HTTPException(404)
        file = ASSETS[name] / name
        return FileResponse(file, media_type=web._guess_media_type(file))

    @app.post("/api/new-case")
    def new_case() -> bool:
        case = ask_path("askdirectory", title="Choose or make a folder for the new case")
        if case:
            db.init_case(case)
            show(case)
        return case is not None

    @app.post("/api/open-case")
    def open_case() -> bool:
        case = ask_path("askdirectory", title="Choose a case folder", mustexist=True)
        if case:
            show(case)
        return case is not None

    @app.post("/api/pick-file")
    def pick_file() -> str:
        return str(ask_path("askopenfilename", title="Choose a file") or "")

    @app.post("/api/capture")
    def capture(wanted: Capture) -> str:
        flags = []
        if wanted.note:
            flags.append(f"--note={wanted.note}")
        if wanted.tags:
            flags.append(f"--tags={wanted.tags}")
        if wanted.no_har:
            flags.append("--no-har")
        if wanted.no_tsa:
            flags.append("--no-tsa")
        title = f"{ACTIONS[wanted.action]}: {wanted.source}"
        return start(title, wanted.action, *flags, "--", str(current_case()), wanted.source)

    @app.post("/api/export")
    def export(wanted: Export) -> str | None:
        case = current_case()
        if wanted.kind == "zip":
            options = {
                "title": "Save the dossier as",
                "initialfile": f"{case.name}.zip",
                "defaultextension": ".zip",
                "filetypes": [("ZIP file", "*.zip")],
            }
        else:
            options = {"title": "Name the new folder", "initialfile": f"{case.name} dossier"}
        # The export never overwrites anything, so the dialog must not offer to.
        out = ask_path("asksaveasfilename", confirmoverwrite=False, **options)
        if out is None:
            return None
        flags = ["--strip-har"] if wanted.strip_har else []
        return start(f"Export Dossier: {out}", "export", *flags, f"--out={out}", "--", str(case))

    @app.get("/api/jobs/{job_id}")
    def job_status(job_id: str) -> Job:
        if job_id not in jobs:
            raise HTTPException(404, "No such job")
        return jobs[job_id]

    @app.post("/api/shutdown")
    def shutdown() -> None:
        stop()

    async def viewer(scope, receive, send) -> None:
        answer = app.state.viewer or PlainTextResponse("No case is open", 404)
        await answer(scope, receive, send)

    # Everything else, such as the timeline at /, comes from the unchanged read-only viewer.
    app.mount("/", viewer)
    return app


def open_window(url: str) -> None:
    """Open url in an Edge window of its own, or else in the default browser."""
    for folder in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        if folder in os.environ:
            edge = Path(os.environ[folder], r"Microsoft\Edge\Application\msedge.exe")
            try:
                # InPrivate, or the evidence would stay in the browser history and cache of this PC.
                subprocess.Popen([edge, f"--app={url}", "--inprivate"])
                return
            except OSError:
                pass  # Not installed there.
    webbrowser.open(url)


def run(case_dir: Path | None, host: str, port: int, open_browser: bool) -> None:
    """Serve the studio until the user quits. Raises OSError if the port is taken."""
    server: uvicorn.Server
    app = create_app(case_dir, host, lambda: setattr(server, "should_exit", True))
    # Without uvicorn's logging, which needs a console.
    server = uvicorn.Server(uvicorn.Config(app, log_config=None))
    with socket.create_server((host, port)) as listener:
        url = f"http://{host}:{listener.getsockname()[1]}/studio"
        print(f"Studio: {url} (press Ctrl+C to stop)", flush=True)
        if open_browser:
            open_window(url)
        try:
            server.run(sockets=[listener])
        except KeyboardInterrupt:
            pass  # uvicorn has already stopped cleanly.
