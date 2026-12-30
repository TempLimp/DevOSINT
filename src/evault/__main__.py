"""Allow running `python -m evault`."""

from evault.cli import app

if __name__ == "__main__":
    # Or Typer takes "clip [1].mp4" for a pattern on Windows, and silently ingests "clip 1.mp4".
    app(windows_expand_args=False)
