"""Copy raw session logs into one archive with a hash for every file."""

from __future__ import annotations

import hashlib
import json
import platform
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .model import SessionRef
from .util import PathDisplay

MAX_FILE = 1_000_000_000  # bytes. Larger files (a big Cursor database) are listed but not copied.


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def collect(refs: list[SessionRef], home: Path, output: Path) -> dict:
    """Write the archive. Returns the manifest, with the archive's own hash added."""
    show = PathDisplay(home)
    files: dict[Path, list[str]] = {}
    for ref in refs:
        for path in ref.paths:
            files.setdefault(path, []).append(f"{ref.agent} {ref.id}")
    entries, skipped = [], []
    with zipfile.ZipFile(output, "x", zipfile.ZIP_DEFLATED) as archive:
        for path, sessions in sorted(files.items()):
            try:
                stat = path.stat()
                if stat.st_size > MAX_FILE:
                    skipped.append({"original": show(path), "bytes": stat.st_size, "reason": "larger than 1 GB"})
                    continue
                name = ("home/" + path.relative_to(home).as_posix() if path.is_relative_to(home)
                        else "other/" + path.as_posix().lstrip("/"))
                archive.write(path, name)
                entries.append({
                    "archive_path": name, "original": show(path), "sha256": _sha256(path), "bytes": stat.st_size,
                    "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "sessions": sessions if len(sessions) <= 5 else sessions[:5] + [f"and {len(sessions) - 5} more"],
                })
            except OSError as exc:
                skipped.append({"original": show(path), "reason": type(exc).__name__})
        manifest = {
            "tool": "blackbox", "version": __version__,
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "platform": platform.system(),
            "note": "Raw agent session logs. They hold everything the agents read, including any secrets.",
            "files": entries, "skipped": skipped,
        }
        archive.writestr("manifest.json", json.dumps(manifest, indent=2) + "\n")
    manifest["archive_sha256"] = _sha256(output)
    return manifest
