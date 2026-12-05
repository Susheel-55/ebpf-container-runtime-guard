#!/usr/bin/env python3
"""Unit tests: isolation_backend / main._NsenterNetBlocker (v0.6.4, H2).

Review fix verification:
  - Raw os.system calls -> subprocess.run(shell=False) with list arguments
  - Return actual execution status -- no more silent failures where iptables fails yet reports isolation/blocking success
  - Idempotent semantics: -C probe already exists -> succeeds without duplicate insert/delete

Coverage:
  - isolate/unisolate command sequences and return statuses (exists / absent / failure states)
  - in_cluster -> nsenter prefix argv
  - empty pod_ip -> short-circuits to False without calling subprocess
  - main.py _NsenterNetBlocker (AST-extracted class, avoiding top-level docker/libbpf imports)
"""
import ast
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
for p in (ROOT, ROOT / "src"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from responder.isolation_backend import NsenterIptablesBackend


def _mock_run(returncodes):
    """Construct subprocess.run fake -- returns rc sequence in call order.

    check=True and rc != 0 -> raises CalledProcessError (simulates real iptables failure).
    """
    state = {"n": 0}
    rc_seq = list(returncodes)

    def fake_run(argv, **kw):
        rc = rc_seq[state["n"] % len(rc_seq)] if rc_seq else 1
        state["n"] += 1
        if kw.get("check") and rc != 0:
            raise subprocess.CalledProcessError(rc, argv)
        return types.SimpleNamespace(returncode=rc)

    return fake_run


def _load_main_blocker_cls():
    """Extract _NsenterNetBlocker class from main.py via AST (without executing top-level import chain)."""
    src = (ROOT / "main.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    cls_node = next(n for n in tree.body
                    if isinstance(n, ast.ClassDef)
                    and n.name == "_NsenterNetBlocker")
    ns = {"subprocess": subprocess, "os": __import__("os"),
          "sys": sys, "time": __import__("time"), "Path": Path}
    exec(compile(ast.Module(body=[cls_node], type_ignores=[]),
                 "main.py", "exec"), ns)
    return ns["_NsenterNetBlocker"]


class TestNsenterIptablesBackend(unittest.TestCase):

    def _backend(self):
        b = NsenterIptablesBackend()
        b._in_cluster = False  # host mode (test default)
        return b

    # ---- isolate ----

    def test_isolate_inserts_when_rule_absent(self):
        # -C rc=1 (absent) -> execute -I insert -> True
        b = self._backend()
        with patch("subprocess.run", side_effect=_mock_run([1, 0])) as m:
            self.assertTrue(b.isolate("ns", "pod", "10.1.2.3"))
        self.assertEqual(m.call_count, 2)
        insert_argv = m.call_args_list[1].args[0]
        self.assertEqual(insert_argv[:5],
                         ["iptables", "-I", "FORWARD", "1", "-s"])
        self.assertEqual(insert_argv, ["iptables", "-I", "FORWARD", "1",
                                       "-s", "10.1.2.3", "-j", "DROP"])

    def test_isolate_idempotent_when_rule_exists(self):
        # -C rc=0 (already exists) -> True without executing -I
        b = self._backend()
        with patch("subprocess.run", side_effect=_mock_run([0])) as m:
            self.assertTrue(b.isolate("ns", "pod", "10.1.2.3"))
        self.assertEqual(m.call_count, 1)

    def test_isolate_failure_returns_false(self):
        # Core regression: iptables insert failure -> returns False (old implementation silently returned True)
        b = self._backend()
        with patch("subprocess.run", side_effect=_mock_run([1, 1])) as m:
            self.assertFalse(b.isolate("ns", "pod", "10.1.2.3"))
        self.assertEqual(m.call_count, 2)

    def test_isolate_empty_pod_ip_short_circuit(self):
        b = self._backend()
        with patch("subprocess.run", side_effect=_mock_run([0])) as m:
            self.assertFalse(b.isolate("ns", "pod", ""))
        m.assert_not_called()

    # ---- unisolate ----

    def test_unisolate_deletes_when_rule_exists(self):
        b = self._backend()
        with patch("subprocess.run", side_effect=_mock_run([0, 0])) as m:
            self.assertTrue(b.unisolate("ns", "pod", "10.1.2.3"))
        delete_argv = m.call_args_list[1].args[0]
        self.assertEqual(delete_argv, ["iptables", "-D", "FORWARD",
                                       "-s", "10.1.2.3", "-j", "DROP"])

    def test_unisolate_idempotent_when_rule_absent(self):
        # Rule already absent -> treated as restored (idempotent)
        b = self._backend()
        with patch("subprocess.run", side_effect=_mock_run([1])) as m:
            self.assertTrue(b.unisolate("ns", "pod", "10.1.2.3"))
        self.assertEqual(m.call_count, 1)

    def test_unisolate_delete_failure_returns_false(self):
        b = self._backend()
        with patch("subprocess.run", side_effect=_mock_run([0, 1])) as m:
            self.assertFalse(b.unisolate("ns", "pod", "10.1.2.3"))
        self.assertEqual(m.call_count, 2)

    # ---- in_cluster nsenter prefix ----

    def test_in_cluster_prepends_nsenter(self):
        b = NsenterIptablesBackend()
        b._in_cluster = True
        with patch("subprocess.run", side_effect=_mock_run([1, 0])) as m:
            self.assertTrue(b.isolate("ns", "pod", "10.1.2.3"))
        insert_argv = m.call_args_list[1].args[0]
        self.assertEqual(insert_argv[:6],
                         ["nsenter", "-t", "1", "-m", "-n", "iptables"])
        self.assertEqual(insert_argv[-4:],
                         ["-s", "10.1.2.3", "-j", "DROP"])

    def test_argv_never_uses_shell(self):
        # All subprocess calls must use shell=False with list args (no shell injection surface)
        b = self._backend()
        with patch("subprocess.run", side_effect=_mock_run([1, 0])) as m:
            b.isolate("ns", "pod", "10.1.2.3")
        for call in m.call_args_list:
            self.assertIsInstance(call.args[0], list)
            self.assertFalse(call.kwargs.get("shell", False))


class TestNsenterNetBlockerMain(unittest.TestCase):
    """main.py _NsenterNetBlocker -- AST-extracted class + patched subprocess.run."""

    @classmethod
    def setUpClass(cls):
        cls.Cls = _load_main_blocker_cls()

    def _blocker(self):
        return self.Cls()

    def test_block_inserts_rule_and_marks_blocked(self):
        with tempfile.TemporaryDirectory() as td:
            nb = self._blocker()
            with patch("subprocess.run",
                       side_effect=_mock_run([1, 0])) as m:
                self.assertTrue(nb.block("1.2.3.4", 4444))
            self.assertIn("1.2.3.4:4444", nb.blocked)
            insert_argv = m.call_args_list[1].args[0]
            self.assertEqual(insert_argv[:2], ["nsenter", "-t"])
            self.assertEqual(insert_argv[-8:],
                             ["-d", "1.2.3.4", "-p", "tcp", "--dport",
                              "4444", "-j", "DROP"])

    def test_block_idempotent_existing_rule(self):
        nb = self._blocker()
        with patch("subprocess.run", side_effect=_mock_run([0])) as m:
            self.assertTrue(nb.block("1.2.3.4", 4444))
        self.assertEqual(m.call_count, 1)

    def test_block_failure_does_not_report_blocked(self):
        # Core regression: iptables failure -> False and does not mark blocked (old implementation falsely reported success)
        nb = self._blocker()
        with patch("subprocess.run", side_effect=_mock_run([1, 1])) as m:
            self.assertFalse(nb.block("1.2.3.4", 4444))
        self.assertNotIn("1.2.3.4:4444", nb.blocked)
        self.assertEqual(m.call_count, 2)

    def test_block_short_circuit_bad_port(self):
        nb = self._blocker()
        with patch("subprocess.run", side_effect=_mock_run([0])) as m:
            self.assertFalse(nb.block("1.2.3.4", 0))
        m.assert_not_called()

    def test_unblock_deletes_and_clears(self):
        nb = self._blocker()
        with patch("subprocess.run",
                   side_effect=_mock_run([1, 0])) as m:
            nb.block("1.2.3.4", 4444)
        nb.blocked["1.2.3.4:4444"] = 1234567.0  # pre-populate snapshot state
        with patch("subprocess.run",
                   side_effect=_mock_run([0, 0])) as m:
            self.assertTrue(nb.unblock("1.2.3.4", 4444))
        self.assertNotIn("1.2.3.4:4444", nb.blocked)
        delete_argv = m.call_args_list[1].args[0]
        self.assertEqual(delete_argv[:7], ["nsenter", "-t", "1", "-m", "-n",
                                           "iptables", "-D"])

    def test_unblock_idempotent_absent_rule(self):
        nb = self._blocker()
        with patch("subprocess.run", side_effect=_mock_run([1])) as m:
            self.assertTrue(nb.unblock("1.2.3.4", 4444))
        self.assertEqual(m.call_count, 1)


if __name__ == "__main__":
    unittest.main()
