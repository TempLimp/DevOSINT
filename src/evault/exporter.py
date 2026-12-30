"""Offline self-contained HTML + ZIP case dossier."""

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote
from zipfile import ZIP_DEFLATED, ZipFile

from jinja2 import Environment

from evault import crypto, db

IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp"}

# source_url is shown as text, not a link: it is unchecked input and could be a javascript: URL.
TEMPLATE = """{% macro file(f) %}{% if f.href %}<a href="{{ f.href }}">{{ f.name }}</a>{% else %}{{ f.name }} (not included in this export){% endif %}{% endmacro -%}
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{% if problems %}UNVERIFIED: {% endif %}{{ case_name }} evidence dossier</title>
<style>
body { font: 16px/1.5 system-ui, sans-serif; color: #1a1a1a; max-width: 64rem; margin: 2rem auto; padding: 0 1rem; }
h1, h2 { line-height: 1.25; }
h2 { font-size: 1.15rem; margin: 0; }
section { border-top: 1px solid #bbb; padding: 1.25rem 0; }
dl { display: grid; grid-template-columns: 9rem 1fr; gap: .25rem 1rem; margin: .75rem 0; }
dt { color: #555; }
dd { margin: 0; }
dd, li, td { overflow-wrap: anywhere; }
img { display: block; max-width: 100%; max-height: 24rem; border: 1px solid #bbb; margin-top: .75rem; }
.banner { border: 4px solid #b00020; color: #b00020; padding: .75rem 1rem; }
.bad { color: #b00020; font-weight: bold; }
.banner strong { font-size: 1.25rem; }
table { border-collapse: collapse; width: 100%; font-size: .8rem; }
caption { text-align: left; font-size: 1.15rem; font-weight: bold; padding: 1.25rem 0 .5rem; }
th, td { border: 1px solid #bbb; padding: .3rem .5rem; text-align: left; vertical-align: top; }
.hash { font-family: ui-monospace, Consolas, monospace; }
.size { white-space: nowrap; }
img[src*="/keyframes/"] { display: inline-block; max-height: 9rem; }
@media print {
  body { max-width: none; margin: 0; padding: 0; font-size: 11pt; }
  a { color: inherit; }
  section, tr { break-inside: avoid; }
  table { break-before: page; font-size: 8pt; }
}
</style>
</head>
<body>
<h1>{{ case_name }}: evidence dossier</h1>
{% if problems %}
<div class="banner" role="alert">
<strong>WARNING: UNVERIFIED EXPORT</strong>
<p>This case failed its integrity check when it was exported. Do not rely on it as intact evidence.</p>
<ul>{% for path, problem in problems %}<li>{{ problem }}: {{ path }}</li>{% endfor %}</ul>
</div>
{% else %}
<p>Integrity check passed at export: every file matched its recorded SHA-256 hash.</p>
{% endif %}
<p>Exported {{ exported_utc }}. Artifacts: {{ artifacts | length }}.</p>
{% if omitted %}
<p><strong>Network recordings left out:</strong> {{ omitted }} capture.har file(s) were removed from this export on request (--strip-har). Their SHA-256 hashes, recorded before that, are still listed below, so "evault verify" on this copy fails with MISSING web_capture/capture.har for each. The other files and the timestamps (.tsr) verify as in the original case.</p>
{% endif %}
{% for a in artifacts %}
<section>
<h2>{{ a.title or a.filename or a.id }}</h2>
<dl>
<dt>Artifact</dt><dd>{{ a.id }}</dd>
{% for path, problem in problems if (path ~ "/").startswith("artifacts/" ~ a.id ~ "/") %}<dt class="bad">Integrity</dt><dd class="bad">FAILED: {{ problem }} {{ path }}</dd>
{% endfor %}{% if a.created_utc %}<dt>Captured (UTC)</dt><dd>{{ a.created_utc }}</dd>{% endif %}
<dt>Timestamp</dt><dd>{% if a.signed_at %}Manifest signed by a trusted authority at {{ a.signed_at.isoformat() }}{% else %}No valid trusted timestamp{% endif %}</dd>
{% if a.source_url %}<dt>Source URL</dt><dd>{{ a.source_url }}</dd>{% endif %}
{% if a.note %}<dt>Note</dt><dd>{{ a.note }}</dd>{% endif %}
{% if a.tags %}<dt>Tags</dt><dd>{{ a.tags }}</dd>{% endif %}
</dl>
<ul>{% for f in a.files %}<li>{{ file(f) }}</li>{% endfor %}</ul>
{% for f in a.files if f.is_image %}<a href="{{ f.href }}"><img src="{{ f.href }}" alt="Preview of {{ f.name }}"></a>{% endfor %}
</section>
{% endfor %}
<table>
<caption>Chain of custody: SHA-256 of every exported file{% if problems %} (UNVERIFIED EXPORT){% endif %}</caption>
<thead><tr><th scope="col">File</th><th scope="col">Bytes</th><th scope="col">SHA-256</th></tr></thead>
<tbody>
{% for f in files %}<tr><td>{{ file(f) }}</td><td class="size">{{ f.size }}</td><td class="hash">{{ f.sha256 }}</td></tr>
{% endfor %}</tbody>
</table>
</body>
</html>
"""


def _capture_title(meta: Path) -> str:
    try:
        title = json.loads(meta.read_bytes())["title"]
    except (OSError, ValueError, KeyError, TypeError):
        return ""
    return title.strip() if isinstance(title, str) else ""


def _render(
    case_dir: Path,
    paths: list[Path],
    omitted: set[Path],
    problems: dict[Path, str],
    timestamps: dict[Path, datetime],
) -> str:
    files = []
    for path in paths:
        name = path.relative_to(case_dir).as_posix()
        files.append(
            {
                "name": name,
                "href": None if path in omitted else quote(name),
                "size": path.stat().st_size,
                "sha256": crypto.sha256_file(path),
                "is_image": path.suffix.lower() in IMAGE_SUFFIXES,
            }
        )
    root = case_dir / "artifacts"
    rows = {r["id"]: r for r in db.list_artifacts(case_dir) if crypto.is_plain_name(r["id"])}
    on_disk = set()
    if not crypto.is_link(root) and root.is_dir():
        on_disk = {p.name for p in root.iterdir() if not crypto.is_link(p) and p.is_dir()}
    # paths has no links in it, so looking for the title there cannot follow one.
    titles = {p.parent.parent: _capture_title(p) for p in paths if p.match("web_capture/meta.json")}
    artifacts = [
        {
            **rows.get(name, {"id": name}),
            "title": titles.get(root / name, ""),
            "signed_at": timestamps.get(root / name),
            "files": [f for f in files if f["name"].startswith(f"artifacts/{name}/")],
        }
        for name in sorted(rows.keys() | on_disk)
    ]
    return (
        Environment(autoescape=True)
        .from_string(TEMPLATE)
        .render(
            case_name=case_dir.resolve().name,
            exported_utc=datetime.now(UTC).isoformat(timespec="seconds"),
            # Relative paths, so the dossier does not reveal where the case lived on disk.
            problems=[(p.relative_to(case_dir).as_posix(), v) for p, v in sorted(problems.items())],
            artifacts=artifacts,
            files=files,
            omitted=len(omitted),
        )
    )


def export_case(
    case_dir: Path,
    out: Path,
    problems: dict[Path, str],
    timestamps: dict[Path, datetime],
    strip_har: bool,
) -> int:
    """Package index.html, case.db and artifacts/ as out: a ZIP if it ends in .zip, else a folder.

    Any problems are listed in a warning banner. A failed export leaves nothing at out.
    strip_har leaves out web capture HARs; the dossier says so and still lists their hashes.
    Returns how many were left out.
    """
    evidence = sorted(crypto.scan(case_dir / "artifacts")[0])
    paths = [case_dir / "case.db", *evidence]
    recording = "artifacts/*/web_capture/capture.har"
    omitted = {p for p in evidence if strip_har and p.relative_to(case_dir).full_match(recording)}
    html = _render(case_dir, paths, omitted, problems, timestamps).encode()
    paths = [path for path in paths if path not in omitted]
    out.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=out.parent, prefix=".export_", ignore_cleanup_errors=True) as tmp:
        staged = Path(tmp, "dossier")
        if out.suffix.lower() == ".zip":
            # ZIP cannot store file times before 1980; without this flag such files abort the export.
            with ZipFile(staged, "w", ZIP_DEFLATED, strict_timestamps=False) as archive:
                archive.writestr("index.html", html)
                for path in paths:
                    archive.write(path, path.relative_to(case_dir))
        else:
            staged.mkdir()
            (staged / "index.html").write_bytes(html)
            for path in paths:
                copy = staged / path.relative_to(case_dir)
                copy.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, copy)
        staged.rename(out)
    return len(omitted)
