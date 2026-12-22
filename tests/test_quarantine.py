import hashlib
import json
import os
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
import multiprocessing
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from peguard.quarantine import QuarantineManager


def _quarantine_in_process(vault, source):
    return QuarantineManager(Path(vault)).quarantine_file(Path(source)).quarantine_id


class QuarantineManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.vault_dir = self.root / "vault"
        self.manager = QuarantineManager(self.vault_dir)

    def test_quarantine_and_restore_cycle(self):
        sample_file = self.root / "infected.exe"
        payload = b"MALWARE_PAYLOAD_TEST_BYTES_FOR_QUARANTINE"
        sample_file.write_bytes(payload)
        orig_sha256 = hashlib.sha256(payload).hexdigest()

        # 1. Quarantine
        record = self.manager.quarantine_file(
            sample_file,
            reason="Trojan detected",
            verdict="malicious",
            threat_score=0.98,
            delete_original=True,
        )
        self.assertFalse(sample_file.exists())
        self.assertEqual(record.sha256, orig_sha256)
        self.assertEqual(len(self.manager.list_all()), 1)

        # 2. Check vault file does not contain raw executable plain bytes at start
        vault_path = Path(record.vault_file)
        self.assertTrue(vault_path.is_file())
        vault_bytes = vault_path.read_bytes()
        self.assertNotIn(payload, vault_bytes)

        # 3. Restore
        restored_path = self.manager.restore_file(record.quarantine_id)
        self.assertTrue(restored_path.is_file())
        self.assertEqual(restored_path.read_bytes(), payload)
        self.assertEqual(len(self.manager.list_all()), 0)
        self.assertFalse(vault_path.exists())

    def test_delete_quarantined_record(self):
        sample_file = self.root / "bad.exe"
        sample_file.write_bytes(b"bad content")
        rec = self.manager.quarantine_file(sample_file, delete_original=True)
        self.assertEqual(len(self.manager.list_all()), 1)

        ok = self.manager.delete_record(rec.quarantine_id)
        self.assertTrue(ok)
        self.assertEqual(len(self.manager.list_all()), 0)

    def _sample(self, name="sample.bin"):
        path = self.root / name
        path.write_bytes(b"harmless quarantine regression fixture")
        return path

    def test_manifest_redirection_refused_for_all_mutations(self):
        record = self.manager.quarantine_file(self._sample())
        outside = self._sample("outside.bin")
        items = json.loads(self.manager.manifest_file.read_text(encoding="utf-8"))
        items[0]["vault_file"] = str(outside)
        self.manager.manifest_file.write_text(json.dumps(items), encoding="utf-8")
        original_manifest = self.manager.manifest_file.read_bytes()
        for operation in (
            lambda: self.manager.delete_record(record.quarantine_id),
            self.manager.clear_all,
            lambda: self.manager.restore_file(record.quarantine_id),
        ):
            with self.assertRaises(ValueError):
                operation()
            self.assertTrue(outside.exists())
            self.assertTrue(Path(record.vault_file).exists())
            self.assertEqual(self.manager.manifest_file.read_bytes(), original_manifest)

    def test_corrupt_manifest_never_resets_to_empty(self):
        self.manager.manifest_file.write_text("{broken", encoding="utf-8")
        source = self._sample()
        with self.assertRaises(ValueError):
            self.manager.quarantine_file(source)
        with self.assertRaises(ValueError):
            QuarantineManager(self.vault_dir)
        self.assertTrue(source.exists())
        self.assertEqual(self.manager.manifest_file.read_text(encoding="utf-8"), "{broken")

    def test_scan_hash_mismatch_keeps_original(self):
        source = self._sample()
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.manager.quarantine_file(source, expected_sha256="0" * 64)
        self.assertTrue(source.exists())
        self.assertEqual(self.manager.list_all(), [])
        self.assertEqual(list(self.vault_dir.glob("*.vault")), [])

    def test_failed_manifest_commit_keeps_original_and_removes_orphan(self):
        source = self._sample()
        with patch.object(self.manager, "_save_records", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.manager.quarantine_file(source)
        self.assertTrue(source.exists())
        self.assertEqual(self.manager.list_all(), [])
        self.assertEqual(len(list(self.vault_dir.glob("*.vault"))), 0)

    def test_corrupted_payload_is_not_restored(self):
        source = self._sample()
        record = self.manager.quarantine_file(source)
        vault = Path(record.vault_file)
        data = vault.read_bytes()
        vault.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        with self.assertRaisesRegex(ValueError, "integrity"):
            self.manager.restore_file(record.quarantine_id)
        self.assertFalse(source.exists())
        self.assertEqual(len(self.manager.list_all()), 1)

    def test_metadata_tampering_is_not_restored(self):
        record = self.manager.quarantine_file(self._sample())
        items = json.loads(self.manager.manifest_file.read_text(encoding="utf-8"))
        destination = self.root / "redirected.bin"
        items[0]["original_path"] = str(destination)
        self.manager.manifest_file.write_text(json.dumps(items), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "metadata"):
            self.manager.restore_file(record.quarantine_id)
        self.assertFalse(destination.exists())

    def test_restore_does_not_overwrite_existing_file(self):
        source = self._sample()
        record = self.manager.quarantine_file(source)
        source.write_bytes(b"new original")
        with self.assertRaises(FileExistsError):
            self.manager.restore_file(record.quarantine_id)
        self.assertEqual(source.read_bytes(), b"new original")
        self.assertIsNotNone(self.manager.get_record(record.quarantine_id))
        self.manager.restore_file(record.quarantine_id, overwrite=True)
        self.assertEqual(source.read_bytes(), b"harmless quarantine regression fixture")

    def test_delete_failure_preserves_manifest_entry(self):
        record = self.manager.quarantine_file(self._sample())
        with patch("peguard.quarantine.Path.unlink", side_effect=PermissionError("locked")):
            with self.assertRaises(PermissionError):
                self.manager.delete_record(record.quarantine_id)
        self.assertIsNotNone(self.manager.get_record(record.quarantine_id))
        self.assertTrue(Path(record.vault_file).exists())

    def test_two_managers_do_not_lose_concurrent_records(self):
        other = QuarantineManager(self.vault_dir)
        paths = [self._sample(f"input-{i}.bin") for i in range(8)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            records = list(pool.map(lambda pair: pair[0].quarantine_file(pair[1]),
                                    [(self.manager if i % 2 else other, path)
                                     for i, path in enumerate(paths)]))
        self.assertEqual(len(self.manager.list_all()), len(records))
        self.assertEqual(len({r.quarantine_id for r in records}), 8)

    def test_processes_do_not_lose_concurrent_records(self):
        paths = [self._sample(f"process-{i}.bin") for i in range(6)]
        with ProcessPoolExecutor(max_workers=3, mp_context=multiprocessing.get_context("spawn")) as pool:
            futures = [pool.submit(_quarantine_in_process, str(self.vault_dir), str(path)) for path in paths]
            ids = [future.result(timeout=20) for future in futures]
        self.assertEqual({r.quarantine_id for r in self.manager.list_all()}, set(ids))

    @unittest.skipUnless(os.name == "nt", "Windows junction boundary")
    def test_directory_junction_is_refused(self):
        import subprocess
        outside_dir = self.root / "outside"
        outside_dir.mkdir()
        source = outside_dir / "benign.bin"
        source.write_bytes(b"outside content")
        junction = self.root / "redirect"
        result = subprocess.run(["cmd", "/c", "mklink", "/J", str(junction), str(outside_dir)],
                                capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        self.assertEqual(result.returncode, 0, result.stderr)
        with self.assertRaisesRegex(ValueError, "redirected"):
            self.manager.quarantine_file(junction / "benign.bin")
        self.assertTrue(source.exists())
        self.assertEqual(self.manager.list_all(), [])

    @unittest.skipUnless(os.name == "nt", "Windows file sharing contract")
    def test_windows_original_cannot_change_before_removal(self):
        source = self._sample()
        save = self.manager._save_records
        def try_concurrent_write(records):
            with self.assertRaises(PermissionError):
                source.write_bytes(b"replacement")
            save(records)
        with patch.object(self.manager, "_save_records", side_effect=try_concurrent_write):
            record = self.manager.quarantine_file(source)
        self.assertFalse(source.exists())
        self.assertEqual(record.sha256, hashlib.sha256(b"harmless quarantine regression fixture").hexdigest())
