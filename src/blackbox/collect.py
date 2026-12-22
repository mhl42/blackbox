"""Copy raw session logs into one archive with a hash for every file."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import time
import unicodedata
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import __version__
from .model import SessionRef
from .sources.common import open_log, read_problem
from .util import PathDisplay

MAX_DATABASE = 1_000_000_000    # bytes. A larger chat database is listed but not copied
MAX_LOG = 64_000_000_000        # bytes. A log is copied whatever its size, short of this
_DATABASES = (".vscdb", ".db", ".sqlite", ".sqlite3")
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
# Characters a name cannot hold on Windows, and names Windows keeps for devices. Built here, not typed into the file.
_UNSAFE = re.compile("[" + re.escape('\\:*?"<>|') + chr(0) + "-" + chr(31) + "]")
_DEVICE = re.compile(r"^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)", re.IGNORECASE)


# Where the agents keep their logs, under home. A link there is followed only to a file in one of these folders.
AGENT_FOLDERS = (".claude", ".codex", ".gemini", ".cursor", ".config/Cursor", "Library/Application Support/Cursor",
                 "AppData/Roaming/Cursor")
_ESCAPED = "a link to a file outside the agent's folders"
_NOT_A_LOG = "a link to a file that is not a log by its name"


class ArchiveError(Exception):
    """The archive could not be written. Nothing a log holds causes this: the disk is full, or a limit was met."""


def collect(refs: list[SessionRef], home: Path, output: Path, folders: list[Path] | None = None) -> dict:
    """Write the archive. Returns the manifest, with the archive's own hash added.

    `folders` are the folders the logs were looked for in. Without them, those of the agents under home, and the
    folder of each log.
    """
    show = _Original(home)
    own = [home / name for name in AGENT_FOLDERS] if folders is None else list(folders)
    own += [path.parent for ref in refs for path in ref.paths
            if not any(path.is_relative_to(folder) for folder in own)]      # a log named by its path
    own = list(dict.fromkeys(Path(os.path.realpath(folder)) for folder in own))
    files: dict[Path, list[str]] = {}
    for ref in refs:
        for path in ref.paths:
            files.setdefault(path, []).append(f"{ref.agent} {ref.id}")
            if path.suffix in _DATABASES:                   # what SQLite has not yet written into the database itself
                for beside in (path.with_name(path.name + "-wal"), path.with_name(path.name + "-shm")):
                    if beside.is_file():
                        files.setdefault(beside, []).append(f"{ref.agent} {ref.id}")
    projects = home / ".gemini" / "projects.json"
    if any(ref.agent == "Gemini CLI" for ref in refs) and projects.is_file():
        # The Gemini reader takes a session's folder from this file. Without it a copy shows the project as unknown.
        files.setdefault(projects, []).append("Gemini CLI projects")
    entries, skipped, names = [], [], set()
    # The archive is created here, and only if nothing stands at that path, not even a link that points nowhere.
    # What is created is remembered, so that a run that fails takes away its own file and nothing else.
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    made = os.fstat(fd)
    try:
        with os.fdopen(fd, "wb") as raw, zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
            _fill(archive, files, home, show, entries, skipped, names, own)
            manifest = {
                "tool": "blackbox", "version": __version__,
                "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "platform": platform.system(),
                # Where the logs lay. A scan of the unpacked archive on another machine uses it to show paths as ~.
                "home": str(home),
                "note": "Raw agent session logs. They hold everything the agents read, including any secrets. "
                        "Each sha256 is of the copy in this archive.",
                "complete": not skipped,
                "files": entries, "skipped": skipped,
            }
            archive.writestr("manifest.json", json.dumps(manifest, indent=2) + "\n")
        # The archive is whole by now, and still this run's to take away: stopped while the hash is taken, it says
        # that nothing was kept, as every run that is stopped does.
        manifest["archive_sha256"] = _sha256(output)
    except BaseException:
        # Half an archive with no manifest is not evidence, and it would block the next run. Ctrl-C included.
        try:
            now = os.lstat(output)
            if (now.st_dev, now.st_ino) == (made.st_dev, made.st_ino):
                os.unlink(output)
        except OSError:
            pass
        raise
    return manifest


class _Original:
    """The name of a file as it is on disk, for the manifest: under home as ~/..., and nothing else changed.

    Not PathDisplay: that is for a report, and takes out what looks like a credential and what a terminal would
    act on. A manifest that names another file than the one that was copied is not evidence. json.dumps() writes
    every character that is not plain ASCII as an escape, so any name can be written.
    """

    def __init__(self, home: Path):
        self.home = home

    def __call__(self, path: Path | str) -> str:
        path = Path(path)
        if path != self.home and path.is_relative_to(self.home):
            return "~/" + "/".join(path.relative_to(self.home).parts)
        return str(path)


def _fill(archive: zipfile.ZipFile, files: dict[Path, list[str]], home: Path, show: _Original, entries: list,
          skipped: list, names: set[str], own: list[Path]) -> None:
    for path, sessions in sorted(files.items(), key=lambda item: os.fsencode(item[0])):
        entry, name = {"original": show(path)}, ""
        try:
            if path.is_symlink() or _through_link(path, home):
                # Said, because it is not where the agent wrote it: a link, or a folder on the way that is one.
                real = Path(os.path.realpath(path))
                entry["link_to"] = os.readlink(path) if path.is_symlink() else show(real)
                if not any(real.is_relative_to(folder) for folder in own):
                    # Not followed. A link is all it takes to put a key or another user's file into the archive,
                    # under the name of a log, and whoever can write a log folder can write a link.
                    skipped.append({**entry, "resolves_to": show(real), "reason": _ESCAPED})
                    continue
                if not _a_log(real):
                    # The agents keep their logins beside their logs: ~/.claude/.credentials.json, ~/.codex/auth.json.
                    skipped.append({**entry, "resolves_to": show(real), "reason": _NOT_A_LOG})
                    continue
            status = path.stat()
            size = status.st_size
            if status.st_nlink > 1:
                # Copied: it is a file in the log folder. Said: the same file has another name somewhere.
                entry["hard_links"] = status.st_nlink
            limit = MAX_DATABASE if path.name.split("-")[0].endswith(_DATABASES) else MAX_LOG
            if size > limit:
                skipped.append({**entry, "bytes": size, "reason": f"larger than {limit // 1_000_000_000} GB"})
                continue
            name = _member(path, home, names)
            digest, copied, mtime, changed = _copy(archive, path, name, limit)
        except _TooLarge as exc:
            skipped.append({**entry, "archive_path": exc.name, "partial": True,
                            "reason": "grew past the size limit while it was copied"})
            continue
        except (OSError, ValueError, RuntimeError) as exc:
            partly = {"archive_path": name, "partial": True} if name in archive.namelist() else {}
            skipped.append({**entry, **partly, "reason": read_problem(path, exc).split(": ", 1)[-1]})
            continue
        try:
            # Counted from 1970 rather than through fromtimestamp(), which Windows refuses before 1970 and after 3000.
            modified = (_EPOCH + timedelta(seconds=mtime)).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OverflowError, ValueError):
            modified = None  # A time no date can hold: before the year 1 or past the year 9999.
        entry.update({
            "archive_path": name, "sha256": digest, "bytes": copied,
            "modified": modified,
            "sessions": sessions if len(sessions) <= 5 else sessions[:5] + [f"and {len(sessions) - 5} more"],
        })
        if changed:
            # A session that is still running appends to its log. The hash is of the bytes in the archive.
            entry["changed_while_copied"] = True
        entries.append(entry)


def _a_log(real: Path) -> bool:
    """True when a file has the name of something the readers read, so that a link to it leads to a log."""
    name = real.name.lower()
    return name.endswith((".jsonl", *_DATABASES, *(end + beside for end in _DATABASES for beside in ("-wal", "-shm")))) or (
        name.endswith(".json") and (name.startswith("session-") or name == "projects.json"))


class _TooLarge(Exception):
    def __init__(self, name: str):
        self.name = name


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _member(path: Path, home: Path, taken: set[str]) -> str:
    """The name of a file inside the archive: home/... for what lies under home, other/... for the rest.

    A name is safe to unpack on any system: forward slashes, no drive colon, no "..", no character or device name
    that Windows refuses, no two names that differ only by case, and no characters that cannot be written as UTF-8.
    """
    if path.is_relative_to(home):
        name = "home/" + path.relative_to(home).as_posix()
    else:
        name = "other/" + re.sub(r"^([A-Za-z]):", r"\1", path.as_posix())       # C:/logs/x becomes other/C/logs/x
    # What cannot be written as UTF-8 first, so that the mark put in its place is made safe with the rest of the name.
    name = _LONE.sub(lambda m: f"%{ord(m.group()) - 0xDC00:02X}" if 0xDC80 <= ord(m.group()) <= 0xDCFF
                     else f"%u{ord(m.group()):04X}", name)
    name = "/".join(_safe(part) for part in name.split("/") if part not in ("", ".", ".."))
    # Windows does not tell names apart by case, and macOS not by how an accent is written (é as one character or
    # as two), so two such files would unpack as one.
    unique, n = name, 1
    while _same(unique) in taken or _same(unique) == "manifest.json":
        n += 1
        unique = f"{name}.{n}"
    taken.add(_same(unique))
    return unique


_LONE = re.compile("[\ud800-\udfff]")     # half of a pair: a byte of a name that is not UTF-8, as Python holds it


def _same(name: str) -> str:
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", name).casefold())


def _safe(part: str) -> str:
    """One part of a name as Windows can write it: x\\..\\up.jsonl, a:b and q?* are names a Linux log can have.

    The name in the manifest's "original" says what it was.
    """
    part = _UNSAFE.sub("_", part)
    part = re.sub(r"[. ]+$", lambda m: "_" * len(m.group(0)), part)     # Windows drops a trailing dot or space
    return "_" + part if _DEVICE.match(part) else part


def _through_link(path: Path, home: Path) -> bool:
    """True when a folder between home (or the root) and the file is a link."""
    stop = home if path.is_relative_to(home) else Path(path.anchor)
    return any(parent.is_symlink() for parent in path.parents if parent != stop and parent.is_relative_to(stop))


def _copy(archive: zipfile.ZipFile, path: Path, name: str, limit: int) -> tuple[str, int, float, bool]:
    """Copy one file into the archive, and hash the bytes as they are copied.

    Returns (sha256, bytes copied, time the file was last modified, whether it changed during the copy). The
    file is read once. Hashing it in a second pass gives the hash of a different file whenever a session that
    is still running has written to its log in between.
    """
    with open_log(path) as source:
        before = os.fstat(source.fileno())
        # A ZIP holds dates from 1980 to 2107, and anyone who can write a log can give it any time. The manifest
        # keeps the log's own time; the member's date is only kept inside that range, as zipfile itself does.
        try:
            local = time.localtime(before.st_mtime)[:6]
        except (OverflowError, OSError, ValueError):  # no local time at all, as on Windows after the year 3000
            local = (2107, 12, 31, 23, 59, 59) if before.st_mtime > 0 else (1980, 1, 1, 0, 0, 0)
        stamp = min(max(local, (1980, 1, 1, 0, 0, 0)), (2107, 12, 31, 23, 59, 59))
        info = zipfile.ZipInfo(name, date_time=stamp)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o600 << 16
        digest, copied = hashlib.sha256(), 0
        # An error while the archive is written is not a problem with this log: the archive is lost, and the run
        # ends. Only what reading the log raises makes it a file that was not copied.
        try:
            target = archive.open(info, "w", force_zip64=before.st_size > 2_000_000_000)
        except OSError as exc:
            raise ArchiveError(type(exc).__name__) from exc
        try:
            while chunk := source.read(1 << 20):
                copied += len(chunk)
                if copied > limit:
                    raise _TooLarge(name)
                digest.update(chunk)
                try:
                    target.write(chunk)
                except OSError as exc:
                    raise ArchiveError(type(exc).__name__) from exc
        except BaseException:
            try:
                target.close()
            except OSError:
                pass
            raise
        try:
            target.close()
        except OSError as exc:
            raise ArchiveError(type(exc).__name__) from exc
        after = os.fstat(source.fileno())
    changed = (after.st_size, after.st_mtime) != (before.st_size, before.st_mtime) or copied != before.st_size
    return digest.hexdigest(), copied, before.st_mtime, changed


def logged_home(home: Path) -> str:
    """The home folder the logs under `home` came from, when `home` is the home/ folder of an unpacked archive.

    The manifest lies beside it. It is read only to learn that one path, and only if blackbox wrote it.
    """
    manifest = home.parent / "manifest.json"
    try:
        if home.name != "home" or not manifest.is_file() or manifest.stat().st_size > 256_000_000:
            return ""
        with open_log(manifest) as fh:
            data = json.loads(fh.read().decode("utf-8", errors="replace"))
    except (OSError, ValueError, RecursionError):
        return ""
    found = data.get("home") if isinstance(data, dict) and data.get("tool") == "blackbox" else ""
    return found if isinstance(found, str) and len(found) < 1024 and _a_home(found) else ""


_HOMES = re.compile(r"(?:/(?:[^/\x00-\x1f]+/)*(?:home|Users|users)/[^/\x00-\x1f]+|/root|/var/root|"
                    r"[A-Za-z]:[\\/](?:[^\\/\x00-\x1f]+[\\/])*(?:Users|Documents and Settings|home)[\\/][^\\/\x00-\x1f]+)"
                    r"[\\/]?")


def _a_home(path: str) -> bool:
    """True for the home folder of a user: /home/dev, /Users/dev, C:\\Users\\dev, /root.

    The manifest is a file like any other in a folder that someone else filled. With "/etc" or "/" as its home a
    report would show /etc/shadow as ~/shadow, and a reader would take it for a file of the user's.
    """
    return bool(_HOMES.fullmatch(path)) and ".." not in re.split(r"[\\/]", path)
