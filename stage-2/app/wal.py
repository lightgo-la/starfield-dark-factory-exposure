"""The journal: every change is appended and fsynced before its response is sent, and the journal
is replayed at start. A SIGKILL can tear only the record being written, whose response was never
sent; replay drops such a tail."""
from __future__ import annotations

import json
import os


def _fsync_dir(folder: str) -> None:
    fd = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Journal:
    """An append-only file of JSON lines."""

    def __init__(self, folder: str):
        os.makedirs(folder, exist_ok=True)
        self.folder = folder
        self.path = os.path.join(folder, "journal.jsonl")
        self.fd = -1

    def load(self) -> list[dict]:
        """Every complete record, in order. A torn or unreadable tail is cut off the file."""
        records: list[dict] = []
        good = 0
        try:
            with open(self.path, "rb") as handle:
                data = handle.read()
        except FileNotFoundError:
            data = b""
        offset = 0
        while offset < len(data):
            end = data.find(b"\n", offset)
            if end < 0:
                break
            try:
                records.append(json.loads(data[offset:end]))
            except ValueError:
                break
            offset = end + 1
            good = offset
        if good < len(data):
            with open(self.path, "r+b") as handle:
                handle.truncate(good)
                handle.flush()
                os.fsync(handle.fileno())
        self.fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        os.fsync(self.fd)
        _fsync_dir(self.folder)
        return records

    def append(self, record: dict) -> None:
        """Write one record durably."""
        data = (json.dumps(record, separators=(",", ":")) + "\n").encode("utf-8")
        view = memoryview(data)
        while view:
            view = view[os.write(self.fd, view):]
        os.fsync(self.fd)

    def replace(self, record: dict) -> None:
        """Atomically make `record` the whole journal."""
        data = (json.dumps(record, separators=(",", ":")) + "\n").encode("utf-8")
        temporary = self.path + ".new"
        with open(temporary, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, self.path)
        _fsync_dir(self.folder)
        if self.fd >= 0:
            os.close(self.fd)
        self.fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
