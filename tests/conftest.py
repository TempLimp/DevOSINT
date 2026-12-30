import os
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
import requests
from typer.testing import CliRunner

from evault.cli import app

LOCAL_BROWSERS = Path(__file__).parent.parent / ".browsers"
if LOCAL_BROWSERS.is_dir():
    os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", str(LOCAL_BROWSERS))


def run(*args):
    return CliRunner().invoke(app, [str(a) for a in args])


def rows(case):
    with closing(sqlite3.connect(case / "case.db")) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute("SELECT * FROM artifacts")]


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    """Only loopback timestamp servers are reachable, so the default one never is."""
    real_post = requests.post

    def post(url, **kwargs):
        if not url.startswith("http://127.0.0.1:"):
            raise requests.ConnectionError("tests are offline")
        return real_post(url, **kwargs)

    monkeypatch.setattr(requests, "post", post)


@pytest.fixture
def case(tmp_path):
    case = tmp_path / "case"
    assert run("init", case).exit_code == 0
    return case
