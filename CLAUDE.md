# evault — Architecture & Guardrails

## Hard Rules
- 100% portable: NEVER write to %APPDATA%, ~/.config, or system temp outside the user-supplied case directory.
- Deterministic evidence: NEVER alter original input files; copy them read-only into artifact folders.
- No AI in the evidence chain: zero LLM calls inside capture, hashing, or verification modules.
- Every artifact folder must contain a canonical, sorted-key `manifest.json` with SHA-256 hashes of every file in that folder.
- Every feature must ship with automated `pytest` tests and pass before moving on.

## Target Layout
- `src/evault/cli.py` — Typer CLI entrypoints
- `src/evault/db.py` — SQLite case index (`case.db`)
- `src/evault/crypto.py` — SHA-256 manifest builder, verifier, and RFC 3161 TSA client
- `src/evault/capture_media.py` — `yt-dlp`, `exiftool`, `ffmpeg` wrappers
- `src/evault/capture_web.py` — Playwright screenshot + MHTML + HAR capture
- `src/evault/web.py` — Read-only FastAPI local timeline viewer
- `src/evault/exporter.py` — Offline self-contained HTML + ZIP case dossier