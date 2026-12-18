"""Stores batches on disk while the backend is unreachable, so a backend
restart doesn't lose monitoring data. Oldest batches are deleted first when
the size limit is reached (recent data is more useful than old data).
"""
import json
import logging
import time
from pathlib import Path

log = logging.getLogger("agent.buffer")


class DiskBuffer:
    def __init__(self, directory: Path, max_mb: int = 50) -> None:
        self.dir = Path(directory)
        self.max_bytes = max_mb * 1024 * 1024
        self.dir.mkdir(parents=True, exist_ok=True)
        self.dropped_batches = 0

    def _files(self) -> list[Path]:
        return sorted(self.dir.glob("batch-*.json"))  # names sort by time

    def save(self, batch: dict) -> None:
        path = self.dir / f"batch-{time.time_ns()}.json"
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(batch, separators=(",", ":")), encoding="utf-8")
        tmp.replace(path)  # atomic: never leaves half-written batches
        self._enforce_limit()

    def _enforce_limit(self) -> None:
        files = self._files()
        total = sum(f.stat().st_size for f in files)
        while files and total > self.max_bytes:
            oldest = files.pop(0)
            total -= oldest.stat().st_size
            oldest.unlink(missing_ok=True)
            self.dropped_batches += 1
            log.warning("Buffer full: dropped oldest batch %s", oldest.name)

    def pending(self) -> int:
        return len(self._files())

    def size_bytes(self) -> int:
        return sum(f.stat().st_size for f in self._files())

    def oldest(self, n: int) -> list[tuple[Path, dict]]:
        out = []
        for f in self._files()[:n]:
            try:
                out.append((f, json.loads(f.read_text(encoding="utf-8"))))
            except (OSError, json.JSONDecodeError):
                log.warning("Discarding unreadable buffer file %s", f.name)
                f.unlink(missing_ok=True)
        return out

    @staticmethod
    def remove(path: Path) -> None:
        path.unlink(missing_ok=True)
