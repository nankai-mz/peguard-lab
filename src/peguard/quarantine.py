"""Local quarantine packages: XOR prevents accidental execution, not disclosure.

Corruption and path redirection fail closed. Mutations are serialized across
threads/processes. Originals are removed only after verified packages and
manifest entries have been flushed. No secure erasure or ACL claim is made.
"""

from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import threading
from typing import Optional
import uuid

MAGIC_HEADER = b"PEGUARD_VAULT_V1\x00"
XOR_KEY = b"PEGUARD_SECURE_ISOLATION_KEY_NKU_2026"
_LOCKS: dict[str, threading.RLock] = {}
_LOCKS_GUARD = threading.Lock()


@dataclass
class QuarantineRecord:
    quarantine_id: str
    original_path: str
    file_name: str
    file_size: int
    sha256: str
    quarantine_time: str
    reason: str
    verdict: str
    threat_score: float
    vault_file: str

    def as_dict(self) -> dict:
        return asdict(self)


def _xor_transform(data: bytes, key: bytes = XOR_KEY) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def _reject_links(path: Path) -> None:
    for part in (path, *path.parents):
        try:
            info = part.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError(f"Quarantine refuses a redirected path: {part}")


@contextmanager
def _source_file(path: Path, delete: bool):
    """Windows denies writes/deletes and removes the exact handle we hashed."""
    _reject_links(path)
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        import msvcrt

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        create = kernel.CreateFileW
        create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                           wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        create.restype = wintypes.HANDLE
        handle = create(str(path), 0x80000000 | (0x10000 if delete else 0),
                        1, None, 3, 0x00200000, None)
        if handle == wintypes.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except Exception:
            kernel.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel.CloseHandle(handle)
            raise
        with os.fdopen(fd, "rb") as stream:
            def remove():
                disposition = wintypes.BOOL(True)
                set_info = kernel.SetFileInformationByHandle
                set_info.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
                set_info.restype = wintypes.BOOL
                if not set_info(handle, 4, ctypes.byref(disposition), ctypes.sizeof(disposition)):
                    raise ctypes.WinError(ctypes.get_last_error())
            yield stream, remove
    else:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as stream:
            original = os.fstat(stream.fileno())
            def remove():
                _reject_links(path)
                current = path.stat()
                if (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns) != (
                        original.st_dev, original.st_ino, original.st_size, original.st_mtime_ns):
                    raise ValueError("Original changed during quarantine; removal refused")
                path.unlink()
            yield stream, remove


class QuarantineManager:
    def __init__(self, vault_dir: Optional[Path] = None) -> None:
        path = Path(vault_dir) if vault_dir is not None else Path.home() / ".peguard" / "quarantine"
        path = path.absolute()
        _reject_links(path)
        path.mkdir(parents=True, exist_ok=True)
        self.vault_dir = path.resolve()
        self.manifest_file = self.vault_dir / "vault_manifest.json"
        with _LOCKS_GUARD:
            self._thread_lock = _LOCKS.setdefault(os.path.normcase(str(self.vault_dir)), threading.RLock())
        with self._locked():
            if not self.manifest_file.exists():
                self._save_records([])
            self._load_records()

    @contextmanager
    def _locked(self):
        with self._thread_lock:
            _reject_links(self.vault_dir)
            _reject_links(self.manifest_file)
            lock_path = self.vault_dir / ".vault.lock"
            _reject_links(lock_path)
            with lock_path.open("a+b") as stream:
                if stream.tell() == 0:
                    stream.write(b"\0")
                    stream.flush()
                stream.seek(0)
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK, 1)
                else:
                    import fcntl
                    fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    stream.seek(0)
                    if os.name == "nt":
                        msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(stream.fileno(), fcntl.LOCK_UN)

    def _vault_path(self, record: QuarantineRecord) -> Path:
        if not isinstance(record.quarantine_id, str) or not re.fullmatch(r"Q-[0-9A-F]{12}", record.quarantine_id):
            raise ValueError("Invalid quarantine ID in manifest")
        expected = self.vault_dir / f"{record.quarantine_id}.vault"
        declared = Path(record.vault_file)
        if not declared.is_absolute() or declared != expected:
            raise ValueError("Vault manifest points outside its assigned package")
        _reject_links(expected)
        return expected

    def _load_records(self) -> list[QuarantineRecord]:
        try:
            items = json.loads(self.manifest_file.read_text(encoding="utf-8"))
            if not isinstance(items, list):
                raise ValueError("manifest must be a list")
            records = [QuarantineRecord(**item) for item in items]
            seen = set()
            for record in records:
                self._vault_path(record)
                if record.quarantine_id in seen:
                    raise ValueError("duplicate quarantine ID")
                seen.add(record.quarantine_id)
                if not isinstance(record.sha256, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", record.sha256):
                    raise ValueError("invalid SHA-256")
                if type(record.file_size) is not int or record.file_size < 0:
                    raise ValueError("invalid file size")
                if not isinstance(record.original_path, str) or not Path(record.original_path).is_absolute():
                    raise ValueError("invalid original path")
            return records
        except (json.JSONDecodeError, TypeError, KeyError, ValueError) as exc:
            raise ValueError(f"Quarantine manifest invalid; operation refused: {exc}") from exc

    def _save_records(self, records: list[QuarantineRecord]) -> None:
        temporary = self.vault_dir / f".manifest-{uuid.uuid4().hex}.tmp"
        try:
            with temporary.open("x", encoding="utf-8") as stream:
                json.dump([r.as_dict() for r in records], stream, ensure_ascii=False, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            _reject_links(self.manifest_file)
            os.replace(temporary, self.manifest_file)
        finally:
            temporary.unlink(missing_ok=True)

    def _read_payload(self, record: QuarantineRecord) -> bytes:
        data = self._vault_path(record).read_bytes()
        offset = len(MAGIC_HEADER)
        if not data.startswith(MAGIC_HEADER) or len(data) < offset + 4:
            raise ValueError("Invalid or truncated vault header")
        length = int.from_bytes(data[offset:offset + 4], "big")
        offset += 4
        if length == 0 or length > 1024 * 1024 or offset + length > len(data):
            raise ValueError("Invalid vault metadata length")
        try:
            metadata = json.loads(data[offset:offset + length])
        except (ValueError, UnicodeError) as exc:
            raise ValueError("Invalid vault metadata") from exc
        expected_meta = record.as_dict()
        expected_meta.pop("vault_file")
        if metadata != expected_meta:
            raise ValueError("Vault metadata does not match manifest")
        payload = _xor_transform(data[offset + length:])
        if len(payload) != record.file_size or hashlib.sha256(payload).hexdigest() != record.sha256.lower():
            raise ValueError("Vault payload integrity check failed")
        return payload

    def quarantine_file(self, target_path: Path, reason: str = "Threat detected",
                        verdict: str = "malicious", threat_score: float = 1.0,
                        delete_original: bool = True, expected_sha256: Optional[str] = None) -> QuarantineRecord:
        target = Path(target_path).absolute()
        _reject_links(target)
        target = target.resolve()
        if target.is_relative_to(self.vault_dir):
            raise ValueError("Cannot quarantine a file inside the vault")
        with self._locked():
            records = self._load_records()
            with _source_file(target, delete_original) as (source, remove):
                if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                    raise ValueError("Quarantine requires a regular file")
                raw = source.read()
                digest = hashlib.sha256(raw).hexdigest()
                if expected_sha256 is not None and digest != expected_sha256.lower():
                    raise ValueError("File changed since scanning; quarantine refused (SHA-256 mismatch)")
                qid = f"Q-{uuid.uuid4().hex[:12].upper()}"
                vault = self.vault_dir / f"{qid}.vault"
                record = QuarantineRecord(qid, str(target), target.name, len(raw), digest,
                    datetime.now(timezone.utc).isoformat(), reason, verdict, threat_score, str(vault))
                metadata = record.as_dict()
                metadata.pop("vault_file")
                meta = json.dumps(metadata).encode("utf-8")
                stream = vault.open("xb")
                try:
                    with stream:
                        stream.write(MAGIC_HEADER + len(meta).to_bytes(4, "big") + meta + _xor_transform(raw))
                        stream.flush()
                        os.fsync(stream.fileno())
                    self._read_payload(record)
                    self._save_records([*records, record])
                except Exception:
                    vault.unlink(missing_ok=True)
                    raise
                self._load_records()
                if delete_original:
                    try:
                        remove()
                    except OSError as exc:
                        raise RuntimeError(f"Package committed ({qid}), but original removal failed: {exc}") from exc
            return record

    def list_all(self) -> list[QuarantineRecord]:
        with self._locked():
            return self._load_records()

    def get_record(self, quarantine_id: str) -> Optional[QuarantineRecord]:
        return next((r for r in self.list_all() if r.quarantine_id == quarantine_id), None)

    def restore_file(self, quarantine_id: str, destination_path: Optional[Path] = None,
                     overwrite: bool = False) -> Path:
        with self._locked():
            records = self._load_records()
            record = next((r for r in records if r.quarantine_id == quarantine_id), None)
            if record is None:
                raise ValueError(f"Quarantine ID not found: {quarantine_id}")
            payload = self._read_payload(record)
            dest = Path(destination_path or record.original_path).absolute()
            _reject_links(dest)
            dest = dest.resolve()
            if dest.is_relative_to(self.vault_dir):
                raise ValueError("Restoration into the vault is forbidden")
            dest.parent.mkdir(parents=True, exist_ok=True)
            if not overwrite:
                # Exclusive creation protects files appearing after an exists check.
                with dest.open("xb") as stream:
                    stream.write(payload)
                    stream.flush()
                    os.fsync(stream.fileno())
            else:
                temporary = dest.parent / f".peguard-restore-{uuid.uuid4().hex}.tmp"
                try:
                    with temporary.open("xb") as stream:
                        stream.write(payload)
                        stream.flush()
                        os.fsync(stream.fileno())
                    _reject_links(dest)
                    os.replace(temporary, dest)
                finally:
                    temporary.unlink(missing_ok=True)
            if hashlib.sha256(dest.read_bytes()).hexdigest() != record.sha256.lower():
                raise ValueError("Restored file verification failed; vault retained")
            self._delete_locked(record, records)
            return dest

    def _delete_locked(self, record, records):
        vault = self._vault_path(record)
        vault.unlink(missing_ok=True)
        self._save_records([r for r in records if r.quarantine_id != record.quarantine_id])

    def delete_record(self, quarantine_id: str) -> bool:
        with self._locked():
            records = self._load_records()
            record = next((r for r in records if r.quarantine_id == quarantine_id), None)
            if record is None:
                return False
            self._delete_locked(record, records)
            return True

    def clear_all(self) -> int:
        with self._locked():
            records = self._load_records()
            count = len(records)
            for record in tuple(records):
                self._delete_locked(record, records)
                records.remove(record)
            return count
