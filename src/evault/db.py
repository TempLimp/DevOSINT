"""SQLite case index (case.db)."""

import platform
import sqlite3
from contextlib import closing
from datetime import datetime
from importlib.metadata import version
from pathlib import Path
from uuid import uuid4

from evault import crypto

SCHEMA = """
CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY,
    created_utc TEXT NOT NULL,
    filename TEXT NOT NULL,
    source_url TEXT,
    note TEXT,
    tags TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL
)
"""


def init_case(case_dir: Path) -> None:
    (case_dir / "artifacts").mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(case_dir / "case.db")) as conn, conn:
        conn.execute(SCHEMA)


def new_artifact_id(created: datetime) -> str:
    return f"{created:%Y%m%d_%H%M%S}_{uuid4().hex[:8]}"


def add_artifact(
    folder: Path,
    created: datetime,
    filename: str,
    source_url: str | None,
    note: str | None,
    tags: list[str],
    metadata: dict,
    tool_versions: dict[str, str],
) -> None:
    """Write the manifest for a finished <case_dir>/artifacts/<id> folder and index it."""
    created_utc = created.isoformat(timespec="seconds")
    manifest_sha256 = crypto.write_manifest(
        folder,
        {
            "artifact_id": folder.name,
            "created_utc": created_utc,
            "tool_versions": {
                "evault": version("evault"),
                "python": platform.python_version(),
                **tool_versions,
            },
            "metadata": {"source_url": source_url, "note": note, "tags": tags, **metadata},
        },
    )
    case_dir = folder.parent.parent
    with closing(sqlite3.connect(case_dir / "case.db")) as conn, conn:
        conn.execute(
            "INSERT INTO artifacts VALUES "
            "(:id, :created_utc, :filename, :source_url, :note, :tags, :manifest_sha256)",
            {
                "id": folder.name,
                "created_utc": created_utc,
                "filename": filename,
                "source_url": source_url,
                "note": note,
                "tags": ",".join(tags),
                "manifest_sha256": manifest_sha256,
            },
        )


def manifest_hashes(case_dir: Path) -> dict[str, str]:
    with closing(sqlite3.connect(case_dir / "case.db")) as conn:
        return dict(conn.execute("SELECT id, manifest_sha256 FROM artifacts"))


def list_artifacts(case_dir: Path) -> list[dict]:
    with closing(sqlite3.connect(case_dir / "case.db")) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(row) for row in conn.execute("SELECT * FROM artifacts ORDER BY id")]
