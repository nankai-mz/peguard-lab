import json
from pathlib import Path
import tempfile
import unittest

from peguard.fuzzy import FuzzyDatabase, FuzzySignature, parse_ssdeep_block_size


class FuzzyDatabaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_parse_ssdeep_block_size(self):
        self.assertEqual(parse_ssdeep_block_size("49152:abc:def"), 49152)
        self.assertEqual(parse_ssdeep_block_size("3:a:b"), 3)
        self.assertIsNone(parse_ssdeep_block_size("invalid"))

    def test_load_and_match_fuzzy(self):
        db_file = self.root / "fuzzy_db.json"
        db_content = {
            "schema_version": 1,
            "signatures": [
                {
                    "id": "SIG-01",
                    "name": "TestMalware",
                    "family": "TestFamily",
                    "severity": "high",
                    "ssdeep": "48:abcdefghijklmnopqrstuvwxyz012345:abcdefghijklmnop",
                    "tlsh": "T165751286B198DCB5E1444538883BE26693F7FE124D63864757C19D836E35F4C742A979",
                    "min_ssdeep_score": 50,
                    "max_tlsh_distance": 50,
                    "description": "Test fixture malware",
                }
            ]
        }
        db_file.write_text(json.dumps(db_content), encoding="utf-8")
        db = FuzzyDatabase.from_file(db_file)
        self.assertEqual(len(db.signatures), 1)

        # Match identical ssdeep
        matches = db.match_ssdeep("48:abcdefghijklmnopqrstuvwxyz012345:abcdefghijklmnop")
        self.assertTrue(len(matches) > 0)
        self.assertEqual(matches[0].family, "TestFamily")
        self.assertEqual(matches[0].score, 100)

        # Match identical tlsh
        tlsh_matches = db.match_tlsh("T165751286B198DCB5E1444538883BE26693F7FE124D63864757C19D836E35F4C742A979")
        self.assertTrue(len(tlsh_matches) > 0)
        self.assertEqual(tlsh_matches[0].score, 0)
