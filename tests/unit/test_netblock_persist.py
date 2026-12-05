#!/usr/bin/env python3
"""Unit tests: NetBlocker persistence + restart replay (v0.6.3, ADR-050 piggyback 1).

Coverage:
  - block -> snapshot persisted to disk (atomic tmp+rename)
  - unblock -> removed from snapshot
  - new instance load_persisted restores blocked table (restart recovery)
  - replay() replays iptables FORWARD DROP (subprocess command assertions)
"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
for p in (ROOT, ROOT / "src"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from core.netblock import NetBlocker


class TestNetBlockerPersist(unittest.TestCase):

    def test_block_persists_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            snap = str(Path(td) / "netblock_rules.json")
            nb = NetBlocker(persist_path=snap)
            with patch("subprocess.run") as mock_run:
                mock_run.return_value.returncode = 0
                self.assertTrue(nb.block("1.2.3.4", 4444))
            data = json.load(open(snap))
            self.assertIn("1.2.3.4:4444", data["blocks"])
            self.assertTrue(os.path.exists(snap))

    def test_unblock_removes_from_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            snap = str(Path(td) / "netblock_rules.json")
            nb = NetBlocker(persist_path=snap)
            with patch("subprocess.run") as mock_run:
                mock_run.return_value.returncode = 0
                nb.block("1.2.3.4", 4444)
                nb.unblock("1.2.3.4", 4444)
            data = json.load(open(snap))
            self.assertNotIn("1.2.3.4:4444", data["blocks"])

    def test_load_persisted_restores_after_restart(self):
        # Acceptance anchor: block rules persist after restart (new instance restores from same snapshot)
        with tempfile.TemporaryDirectory() as td:
            snap = str(Path(td) / "netblock_rules.json")
            nb1 = NetBlocker(persist_path=snap)
            with patch("subprocess.run") as mock_run:
                mock_run.return_value.returncode = 0
                nb1.block("5.6.7.8", 22)
            nb2 = NetBlocker(persist_path=snap)  # simulate guard restart
            n = nb2.load_persisted()
            self.assertEqual(n, 1)
            self.assertTrue(nb2.is_blocked("5.6.7.8", 22))

    def test_replay_reapplies_drop_rules(self):
        with tempfile.TemporaryDirectory() as td:
            snap = str(Path(td) / "netblock_rules.json")
            nb1 = NetBlocker(persist_path=snap)
            with patch("subprocess.run") as mock_run:
                mock_run.return_value.returncode = 0
                nb1.block("10.0.0.9", 9999)
            nb2 = NetBlocker(persist_path=snap)
            calls = []
            def fake_run(args, **kw):
                calls.append(args)
                # -C (check) returns non-zero: rule absent -> should execute -I insert
                class _R:
                    returncode = 1 if "-C" in args else 0
                return _R()
            with patch("subprocess.run", side_effect=fake_run) as mock_run:
                ok = nb2.replay()
            self.assertEqual(ok, 1)
            self.assertTrue(any(
                "iptables" in c and "-I" in c and "10.0.0.9" in c
                and "9999" in c for c in calls))

    def test_replay_skips_existing_rules(self):
        # Idempotent: old rules remain after host network restart, -C hits -> skip -I, no duplicate insert
        with tempfile.TemporaryDirectory() as td:
            snap = str(Path(td) / "netblock_rules.json")
            nb1 = NetBlocker(persist_path=snap)
            with patch("subprocess.run") as mock_run:
                mock_run.return_value.returncode = 0
                nb1.block("10.0.0.9", 9999)
            nb2 = NetBlocker(persist_path=snap)
            calls = []
            def fake_run(args, **kw):
                calls.append(args)
                class _R:
                    returncode = 0  # -C hit: rule already exists
                return _R()
            with patch("subprocess.run", side_effect=fake_run) as mock_run:
                ok = nb2.replay()
            self.assertEqual(ok, 1)
            self.assertFalse(any(
                "iptables" in c and "-I" in c for c in calls))
            self.assertTrue(any(
                "iptables" in c and "-C" in c for c in calls))


if __name__ == "__main__":
    unittest.main()