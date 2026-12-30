"""Web page capture with Playwright Chromium."""

import os
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from playwright.sync_api import Response, sync_playwright

from evault import crypto, db

PROJECT_BROWSERS = Path(__file__).resolve().parents[2] / ".browsers"


def capture_url(
    case_dir: Path, url: str, timeout: int, note: str | None, tags: list[str], no_har: bool
) -> Path:
    """Capture url into a new artifact folder and return that folder.

    Raises playwright's Error if the page does not load and go network-idle within timeout seconds.
    Files are staged outside artifacts/, so a failed capture leaves nothing behind.
    """
    with TemporaryDirectory(dir=case_dir, prefix=".capture_", ignore_cleanup_errors=True) as tmp:
        staged = Path(tmp, "artifact")
        out = staged / "web_capture"
        out.mkdir(parents=True)
        # The driver puts browser profiles in the system temp dir; keep them inside the case.
        driver_env = {"TEMP": tmp, "TMP": tmp, "TMPDIR": tmp}
        if "PLAYWRIGHT_BROWSERS_PATH" not in os.environ and PROJECT_BROWSERS.is_dir():
            driver_env["PLAYWRIGHT_BROWSERS_PATH"] = str(PROJECT_BROWSERS)
        with (
            patch.dict(os.environ, driver_env),
            sync_playwright() as p,
            p.chromium.launch(chromium_sandbox=True) as browser,
            browser.new_context(
                record_har_path=None if no_har else out / "capture.har"
            ) as context,
        ):
            chromium_version = browser.version
            page = context.new_page()
            page.set_default_timeout(timeout * 1000)

            # goto() returns the first page's response even if a script then redirects.
            documents: list[Response] = []

            def on_response(response: Response) -> None:
                request = response.request
                if request.is_navigation_request() and request.frame == page.main_frame:
                    documents.append(response)

            page.on("response", on_response)
            page.goto(url, wait_until="networkidle")
            captured = datetime.now(UTC)

            page.screenshot(path=out / "fullpage.png", full_page=True)
            cdp = context.new_cdp_session(page)
            snapshot = cdp.send("Page.captureSnapshot", {"format": "mhtml"})
            (out / "page.mhtml").write_bytes(snapshot["data"].encode())
            meta = {
                "final_url": page.url,
                "http_status": documents[-1].status,
                "title": page.title(),
                "viewport": page.viewport_size,
                # Asked of the browser, since page scripts can fake navigator.userAgent.
                "user_agent": cdp.send("Browser.getVersion")["userAgent"],
                "captured_utc": captured.isoformat(timespec="seconds"),
            }
            (out / "meta.json").write_bytes(crypto.canonical_json(meta))
        # Closing the context wrote the HAR.
        for file in out.iterdir():
            file.chmod(0o444)
        folder = case_dir / "artifacts" / db.new_artifact_id(captured)
        folder.parent.mkdir(exist_ok=True)
        staged.rename(folder)

    db.add_artifact(
        folder,
        captured,
        filename="page.mhtml",
        source_url=url,
        note=note,
        tags=tags,
        metadata={},
        tool_versions={"playwright": version("playwright"), "chromium": chromium_version},
    )
    return folder
