# evault

[![CI](https://github.com/osama-ambusaidi/evault/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/osama-ambusaidi/evault/actions/workflows/ci.yml)

evault is a portable evidence vault. It copies files, media and web pages into a case folder, records the
SHA-256 hash of every file, and has a timestamp server sign each record. Anyone can check later that
nothing has changed, either with `evault` or with `evault-verify.exe`, a single Windows program that needs
no installation. Download that from the [releases](https://github.com/osama-ambusaidi/evault/releases).

## Setup

`evault` runs from this folder with [uv](https://docs.astral.sh/uv/), which also fetches Python. Capturing
web pages needs Chromium, which this puts in the project's `.browsers` folder:

```powershell
$env:PLAYWRIGHT_BROWSERS_PATH = "$PWD\.browsers"
uv run playwright install chromium
```

`capture-url` finds that folder by itself. If `PLAYWRIGHT_BROWSERS_PATH` is set, it uses that instead.

`capture-media` uses `exiftool`, `ffprobe` and `ffmpeg` from the project's `bin` folder, or else from `PATH`.
Without them it still saves the media, but warns that the EXIF data, stream details or keyframes are missing.

## Usage

```powershell
# Create a case.
uv run evault init "D:\cases\port"

# Add a file, a video or picture (from a web page or this PC), and a web page.
uv run evault ingest-file "D:\cases\port" "D:\inbox\statement.pdf" --source-url "https://example.com/statement.pdf" --note "Received by email" --tags "press, عاجل"
uv run evault capture-media "D:\cases\port" "D:\inbox\clip.mp4" --note "Original from the witness" --tags "video"
uv run evault capture-url "D:\cases\port" "https://example.com/" --note "Before the correction" --tags "press" --timeout 60

# The same, without recording network traffic, which may hold cookies and other private data.
uv run evault capture-url "D:\cases\port" "https://example.com/" --no-har

# Check that nothing has changed. Works offline, and exits with code 1 if anything has.
uv run evault verify "D:\cases\port"

# Browse the case at http://127.0.0.1:8765.
uv run evault serve "D:\cases\port"

# Package the case with a printable index.html, as a ZIP file or a folder.
uv run evault export "D:\cases\port" --out "D:\cases\port.zip"
```

The three commands that add evidence all accept `--note`, `--tags`, `--tsa` (another timestamp server) and
`--no-tsa` (no timestamp, for working offline). Add `--help` to any command for all its options.

## Capture Studio (GUI)

Everything above except `verify` also works in a window, without typing commands:

```powershell
uv run evault studio
```

To open a case straight away, add its folder to the command. **New Case…** and **Open Case…** ask for the folder. Below them are
the forms for a web page, media or a file, next to the same read-only timeline that `evault serve` shows,
which re-checks every file as it loads. Work runs one job at a time in the background, and the timeline
refreshes after each. Web pages are captured without network traffic (`--no-har`) unless you untick that box.

To start it from the desktop, without a console window, create a shortcut once:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\create_studio_shortcut.ps1
```

The shortcut points at this folder, so create it again if you move the folder. End the program with **Quit**,
because closing the window with **X** leaves it running in the background. Quit lets running jobs finish first.
Less common options, such as `--timeout`, `--tsa` and `--allow-unverified`, need the terminal.

## Checking a case with `evault-verify.exe`

### Without a terminal

Drag a case folder, or the folder of an exported dossier, onto `evault-verify.exe`. Or double-click the
program and choose the folder. The case opens in a window of its own, where **Open Folder…** shows another
case and **Quit** ends the program. Closing the window with **X** leaves the program running in the
background, so use **Quit**.

The window is a private (InPrivate) Microsoft Edge window, which leaves no history or cached evidence on the
PC. Without Edge, the case opens in the default browser, which may keep both.

### In a terminal

`evault-verify.exe` has the same `verify` and `serve` commands as `evault`:

```powershell
.\evault-verify.exe verify "D:\cases\port"
```

A case with timestamps from a server that is not publicly trusted, such as FreeTSA, needs these commands with
`--ca-bundle`. The window has no such option and shows those timestamps as failed.

## Building `evault-verify.exe`

Build it from inside `verifier/`:

```powershell
cd verifier
cargo build --release
```

The program is then `verifier/target/release/evault-verify.exe`.

Cargo reads `verifier/.cargo/config.toml`, which links the C runtime into the program, only when it is
started inside `verifier/`. Built from anywhere else, even with `--manifest-path`, the program also needs
`VCRUNTIME140.dll` and does not start on a PC without the Visual C++ Redistributable.

A program built this way contains folder paths of the PC that built it. Releases from 1.1.2 on, which
GitHub Actions builds, do not.

## Security & Threat Model

A case may come from someone you do not trust, so nothing in it is believed until it has been checked.
Both programs do all of the following, except where one is named.

- **Paths are checked as text first.** Artifact IDs in `case.db` and file paths in viewer addresses are
  checked before any of them reaches the operating system. On Windows, just looking up a name like
  `\\server\share` makes the PC log in to that server and hand it a Net-NTLM hash of the user's password.
- **Links are never followed.** Everything in `artifacts/` is examined with `lstat` (in Rust,
  `symlink_metadata`), which looks at a link and not at its target. A symlink or NTFS junction is reported
  as `TAMPERED`, left out of exports, and answered with 404 by the viewer.
- **The viewer cannot change the case.** It opens `case.db` with `?mode=ro` and `PRAGMA query_only` (in Rust,
  `SQLITE_OPEN_READ_ONLY`). It has no login, so it only answers this PC unless you change `--host`.
- **Websites cannot read a case through your browser (DNS rebinding).** The viewer answers 421 unless the
  `Host` header names exactly the address and port it was reached at, `localhost`, or your `--host`.
- **Only its own page can control the window of `evault-verify`.** *Open Folder…* and *Quit* check where a
  request comes from, so other websites and forms inside captured pages are refused. The `serve` commands
  do not have these two buttons at all.
- **Only its own page can make Capture Studio do anything.** Each start creates a new random key that only that
  page knows. Every request that captures, exports, opens a dialog or quits needs it, and must come from the
  same address. Without a login, the studio cannot be opened to the network. `evault serve` and
  `evault-verify` contain none of this and stay read-only.
- **The viewer loads nothing from the internet.** Its Content Security Policy is `default-src 'self'`, and
  captured files are served with scripts turned off.
- **Network recordings are optional.** A web capture's `capture.har` may hold cookies and other private data.
  - `evault capture-url --no-har` never records it, so the case and its exports verify as intact.
  - `evault export --strip-har` leaves it out of an existing case's export and still lists its hash. As that
    hash is already part of the signed record, `verify` then fails on the export with
    `MISSING … web_capture/capture.har`. The other files and the timestamps (`.tsr`) still verify.
- **Timestamps are checked by two independent implementations.** `evault` checks RFC 3161 timestamps with
  OpenSSL and certifi's root certificates. `evault-verify` uses separate Rust code and the same roots. The
  tests give both the same valid, damaged and unusual timestamps and require the same verdict. The few
  known cases where the Rust code is stricter are listed at the top of `verifier/src/timestamp.rs`.

What evault cannot do:

- **Stop someone from rebuilding a whole case.** Whoever can change every file can also write new hashes.
  They cannot backdate a timestamp, so check that the times `verify` prints are as old as they should be.
  Evidence added with `--no-tsa` lacks this protection.
- **Prove that something was true.** It shows that a file has not changed since it was added, not that the
  page or video was genuine.
- **Hide you from the pages you capture.** `capture-url` opens the page in a real, sandboxed browser, so the
  site sees your IP address. Timestamp servers see it too, but receive only a hash.

## License

[MIT](LICENSE)
