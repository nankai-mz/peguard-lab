import unittest,runpy
from peguard.signatures import PROJECT_ROOT

portable=runpy.run_path(str(PROJECT_ROOT/'scripts/export-evaluation-evidence.py'))['portable_ai']

class ScoreExportTests(unittest.TestCase):
    def test_score_and_equality(self):
        row=dict(status='scanned',ai_score=0.9843295140312757,ai_status='scored',evidence=[dict(engine='ember2024')])
        self.assertEqual(portable(row,row['ai_score']),(row['ai_score'],'scored'))
        for bad in (True,1.1,-1,float('nan'),float('inf'),None,'path'):
            with self.assertRaises(ValueError):
                portable(dict(row,ai_score=bad),0.9)
        with self.assertRaises(ValueError):
            portable(dict(row,evidence=[]),0.9)

    def test_explicit_scan_states(self):
        row = dict(status="scanned", evidence=[], ai_status="disabled")
        self.assertEqual(portable(row, None), (None, "disabled"))
        self.assertEqual(portable(dict(row, status="not_pe", ai_status="not_scored"), 0.8),
                         (None, "not_scored"))
        hit = dict(row, ai_status="hash_short_circuit", evidence=[dict(engine="sha256")])
        self.assertEqual(portable(hit, 0.8), (None, "hash_short_circuit"))
        with self.assertRaises(ValueError):
            portable(dict(hit, evidence=[]), 0.8)

    def test_missing_scores(self):
        row=dict(status='scanned',evidence=[])
        self.assertEqual(portable(row,None),(None,'disabled'))
        self.assertEqual(portable(dict(row,status='engine_error'),0.8),(None,'not_scored'))
        self.assertEqual(portable(dict(row,status='partial_scan',ai_status='skipped_oversize'),0.8),(None,'skipped_oversize'))
        self.assertEqual(portable(dict(row,evidence=[dict(engine='sha256')]),0.8),(None,'hash_short_circuit'))
        for bad in (None,'scored','C:/private'):
            with self.assertRaises(ValueError):
                portable(dict(row,ai_status=bad),0.8)
