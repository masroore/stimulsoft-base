"""StiTrialUsageStore port: the no-key trial clock.

The engine keeps a first-use date in up to five obfuscated files
(LocalApplicationData/.ux.cache, ApplicationData/.reg.idx,
CommonApplicationData/.core.dat, UserProfile/.cfg.bin, temp/~stc.tmp),
each Protected with password BaseSecret|filename, clamped to
[StiVersion.Created, today]. This port keeps the same logic with
injectable paths so analysis never has to touch the real locations.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from . import id_protection
from .products import STI_VERSION_CREATED

STATE_FOLDER_NAME = "Stimulsoft"
DATE_FORMAT = "%Y-%m-%d"
BASE_SECRET = "pl5349_tu_7b2e1f9c64a8"

FILE_SLOTS = (".ux.cache", ".reg.idx", ".core.dat", ".cfg.bin")


def default_paths(home: Path | None = None) -> list[Path]:
    """The four special-folder slots plus the temp file. Home/temp roots
    are injectable for tests; real runs resolve them like the engine."""
    home = home or Path.home()
    return [
        home / "Library/Application Support" / STATE_FOLDER_NAME / ".ux.cache",  # macOS LocalApplicationData stand-in
        home / ".config" / STATE_FOLDER_NAME / ".reg.idx",                       # ApplicationData stand-in
        Path("/Library/Application Support") / STATE_FOLDER_NAME / ".core.dat",  # CommonApplicationData stand-in
        home / STATE_FOLDER_NAME / ".cfg.bin",                                   # UserProfile slot
        Path("/tmp") / "~stc.tmp",                                               # temp slot
    ]


def _password_for(path: Path) -> str:
    return f"{BASE_SECRET}|{path.name}"


def _normalize_start_date(start: datetime, now: datetime | None = None) -> datetime:
    now = (now or datetime.now(timezone.utc)).replace(
        hour=0, minute=0, second=0, microsecond=0, tzinfo=timezone.utc)
    if start > now:
        return now
    if start < STI_VERSION_CREATED:
        return STI_VERSION_CREATED
    return start


class StiTrialUsageStore:
    """Stateless-in-front port: pass explicit `paths` (and optionally a
    writable scratch dir) instead of touching the machine defaults."""

    def __init__(self, paths: list[Path]):
        self.paths = list(paths)

    def get_start_date(self, now: datetime | None = None) -> datetime | None:
        now = now or datetime.now(timezone.utc)
        existing: list[datetime] = []
        found_any = False
        for path in self.paths:
            if not path.exists():
                continue
            found_any = True
            date = self._try_read(path)
            if date is not None:
                existing.append(date)
        if existing:
            earliest = min(existing)
            normalized = _normalize_start_date(earliest, now)
            self._write_all(normalized)
            return normalized
        if found_any:
            return None
        fresh = _normalize_start_date(
            now.replace(hour=0, minute=0, second=0, microsecond=0,
                        tzinfo=timezone.utc), now)
        return fresh if self._write_all(fresh) else None

    def _try_read(self, path: Path) -> datetime | None:
        try:
            text = path.read_text(encoding="utf-8").strip()
            if not text:
                return None
            plain = id_protection.unprotect(text, _password_for(path))
            if not plain:
                return None
            return datetime.strptime(plain.strip(), DATE_FORMAT).replace(
                tzinfo=timezone.utc)
        except Exception:
            return None

    def _write_all(self, date: datetime) -> bool:
        plaintext = date.strftime(DATE_FORMAT)
        written = False
        for path in self.paths:
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(
                    id_protection.protect(plaintext, _password_for(path)),
                    encoding="utf-8")
                written = True
            except Exception:
                continue
        return written
