import os
import sqlite3
from contextlib import closing

import pytest
import requests

# Typer colours its error messages on GitHub Actions, which splits the text that tests look for.
os.environ["_TYPER_FORCE_DISABLE_TERMINAL"] = "1"
from typer.testing import CliRunner

from evault.cli import app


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
