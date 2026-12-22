"""Deterministic slow-head, bounded queue, cancellation and error checks."""

from pathlib import Path
import threading
import unittest

from peguard.scanner import Scanner, ScanResult


class SchedulingTests(unittest.TestCase):
    def test_completion_order_refills_while_first_task_is_blocked(self):
        release = threading.Event()
        scanner = Scanner()
        def scan(path):
            if path.name == "slow":
                if not release.wait(5):
                    raise RuntimeError("test failed to release blocked task")
            return ScanResult(str(path), "scanned", "no_detection")
        scanner.scan = scan
        results = scanner.scan_many([Path("slow"), *[Path(f"fast-{i}") for i in range(12)]],
                                    workers=2, completion_order=True)
        try:
            early = [next(results) for _ in range(8)]
            self.assertTrue(all(Path(result.path).name != "slow" for result in early))
            # Eight fast results exceed the seven fast tasks initially prefetched.
            # Thus at least one refill has completed while the head remains blocked.
            self.assertEqual(len({result.path for result in early}), 8)
        finally:
            release.set()
        all_results = early + list(results)
        self.assertEqual(len(all_results), 13)
        self.assertEqual(len({result.path for result in all_results}), 13)

    def test_prefetch_is_bounded_and_default_keeps_input_order(self):
        scanner = Scanner()
        consumed = []
        def source():
            for i in range(100):
                consumed.append(i)
                yield Path(str(i))
        scanner.scan = lambda path: ScanResult(str(path), "scanned", "no_detection")
        results = scanner.scan_many(source(), workers=2, completion_order=True)
        try:
            next(results)
            self.assertEqual(len(consumed), 8)
        finally:
            results.close()
        ordered = list(scanner.scan_many([Path(str(i)) for i in range(20)], workers=4))
        self.assertEqual([result.path for result in ordered], [str(i) for i in range(20)])

    def test_completion_order_cancellation_and_worker_exception(self):
        scanner = Scanner()
        cancellation = threading.Event()
        cancellation.set()
        self.assertEqual(list(scanner.scan_many([Path("unused")], completion_order=True, cancel_event=cancellation)), [])
        cancellation.clear()
        calls = []
        def cancel(path):
            calls.append(path)
            cancellation.set()
            return ScanResult(str(path), "scanned", "no_detection")
        scanner.scan = cancel
        list(scanner.scan_many([Path(str(i)) for i in range(100)], workers=1,
                               completion_order=True, cancel_event=cancellation))
        self.assertEqual(len(calls), 1)
        def fail(path):
            raise ValueError("worker failed")
        scanner.scan = fail
        with self.assertRaisesRegex(ValueError, "worker failed"):
            list(scanner.scan_many([Path("failure")], completion_order=True))


if __name__ == "__main__":
    unittest.main()
