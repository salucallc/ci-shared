"""Tests for the host slot (one heavy gate stage at a time on a host) and the lowered priority.

2026-12-10: two agents' gates ran Docker semgrep scans at once on Cristian's desk machine, each under
its own 4-core cap, and together they held the CPU at 100 %. These tests use real processes and real
OS locks in a temporary directory, never the host-wide one, so they cannot block a real gate.

    python -m unittest gate.tests.test_hostslot -v
"""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import time
import types
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from gate import hostslot  # noqa: E402

# A child that takes the slot in `slot_dir`, logs when it enters and leaves, and holds it for `hold` seconds.
CHILD = textwrap.dedent("""
    import json, os, sys, time
    sys.path.insert(0, sys.argv[1])
    from gate import hostslot
    hostslot.SLOT_DIR = __import__("pathlib").Path(sys.argv[2])
    log, hold, go = sys.argv[3], float(sys.argv[4]), sys.argv[5]
    while not os.path.exists(go):
        time.sleep(0.01)
    def note(what):
        with open(log, "a", encoding="utf-8") as f:
            f.write(json.dumps({"pid": os.getpid(), "what": what, "t": time.time()}) + "\\n")
    try:
        with hostslot.host_slot("test-stage", "test-repo"):
            note("enter")
            time.sleep(hold)
            note("exit")
    except hostslot.SlotUnavailable as e:
        note("unavailable: " + str(e))
""")


def make_repo(repo: Path) -> Path:
    """A one-commit git repo for a whole-gate run."""
    repo.mkdir(parents=True)
    (repo / "app.py").write_text("print('hi')\n", encoding="utf-8")
    git = ["git", "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", "-C",
           str(repo)]
    subprocess.run(git + ["init", "-q", "-b", "main"], check=True, capture_output=True)
    subprocess.run(git + ["add", "-A"], check=True, capture_output=True)
    subprocess.run(git + ["commit", "-q", "-m", "init"], check=True, capture_output=True)
    return repo


class HostSlot(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(prefix="hostslot-")
        self.addCleanup(self.td.cleanup)
        self.dir = Path(self.td.name) / "slots"
        self.log = Path(self.td.name) / "log.jsonl"
        self.go = Path(self.td.name) / "go"
        self.procs = []
        self.addCleanup(self._reap)

    def _reap(self):
        for p in self.procs:
            if p.poll() is None:
                p.kill()
            p.wait(timeout=30)
            for s in (p.stdout, p.stderr):
                if s:
                    s.close()

    def child(self, hold: float, wait: str | None) -> subprocess.Popen:
        env = dict(os.environ)
        env.pop("GATE_HOST_SLOTS", None)
        if wait is None:
            env.pop("GATE_HOST_SLOT_WAIT", None)
        else:
            env["GATE_HOST_SLOT_WAIT"] = wait
        p = subprocess.Popen([sys.executable, "-c", CHILD, str(ROOT), str(self.dir), str(self.log), str(hold),
                              str(self.go)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             encoding="utf-8", errors="replace")
        self.procs.append(p)
        return p

    def events(self) -> list[dict]:
        if not self.log.exists():
            return []
        return [json.loads(x) for x in self.log.read_text(encoding="utf-8").splitlines() if x.strip()]

    def wait_for(self, pred, seconds: float = 30.0):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if pred():
                return
            time.sleep(0.05)
        self.fail(f"timed out; events so far: {self.events()}")

    def test_two_concurrent_acquirers_only_one_proceeds(self):
        """Both start at the same instant with no wait allowed: exactly one runs, the other is refused."""
        a, b = self.child(2.0, "0"), self.child(2.0, "0")
        self.go.touch()
        for p in (a, b):
            p.wait(timeout=60)
        ev = self.events()
        entered = [e for e in ev if e["what"] == "enter"]
        refused = [e for e in ev if e["what"].startswith("unavailable")]
        self.assertEqual(len(entered), 1, ev)
        self.assertEqual(len(refused), 1, ev)
        self.assertNotEqual(entered[0]["pid"], refused[0]["pid"])
        self.assertIn(f"pid {entered[0]['pid']}", refused[0]["what"], "the refusal must name the holder")

    def test_a_waiting_acquirer_runs_after_the_holder_and_says_who_holds_it(self):
        """With a wait allowed, the second stage runs only after the first leaves (no overlap) and prints the holder."""
        a, b = self.child(2.0, "60"), self.child(2.0, "60")
        self.go.touch()
        outs = {p.pid: p.communicate(timeout=90) for p in (a, b)}
        ev = self.events()
        spans = {}
        for e in ev:
            spans.setdefault(e["pid"], {})[e["what"]] = e["t"]
        self.assertEqual(len(spans), 2, ev)
        (p1, s1), (p2, s2) = sorted(spans.items(), key=lambda kv: kv[1]["enter"])
        self.assertIn("exit", s1, ev)
        self.assertGreaterEqual(s2["enter"], s1["exit"], f"the two stages overlapped: {ev}")
        self.assertIn(f"waiting for host slot held by pid {p1}", outs[p2][1])

    def test_a_lock_held_by_a_killed_process_is_reclaimed(self):
        """A gate killed outright (no cleanup ran) leaves its holder record naming a dead pid; the OS released its lock,
        so the next stage gets the slot at once and records itself."""
        holder = self.child(600.0, "0")
        self.go.touch()
        self.wait_for(lambda: any(e["what"] == "enter" for e in self.events()))
        with mock.patch.object(hostslot, "SLOT_DIR", self.dir), mock.patch.dict(os.environ, {"GATE_HOST_SLOT_WAIT": "0"}):
            with self.assertRaises(hostslot.SlotUnavailable, msg="the slot was not actually held"):
                with hostslot.host_slot("probe"):
                    pass
        rec = json.loads((self.dir / "slot-0.holder.json").read_text(encoding="utf-8"))
        self.assertEqual(rec["pid"], holder.pid)
        holder.kill()  # TerminateProcess / SIGKILL: no finally, no atexit
        holder.wait(timeout=30)
        t0 = time.monotonic()
        with mock.patch.object(hostslot, "SLOT_DIR", self.dir), mock.patch.dict(os.environ, {"GATE_HOST_SLOT_WAIT": "20"}):
            with redirect_stderr(io.StringIO()), hostslot.host_slot("after-crash"):
                rec = json.loads((self.dir / "slot-0.holder.json").read_text(encoding="utf-8"))
        self.assertLess(time.monotonic() - t0, 15, "a dead holder must not keep the slot")
        self.assertEqual(rec["pid"], os.getpid())
        self.assertEqual(rec["stage"], "after-crash")

    def test_a_stale_holder_record_with_no_lock_does_not_block(self):
        """A holder record left on disk by a dead pid, with nobody holding the lock, is no obstacle."""
        self.dir.mkdir(parents=True, mode=0o700)  # what _ensure_dir requires on POSIX
        (self.dir / "slot-0.lock").write_bytes(b"")
        (self.dir / "slot-0.holder.json").write_text(json.dumps({"pid": 999999, "stage": "x", "since": 0}),
                                                      encoding="utf-8")
        with mock.patch.object(hostslot, "SLOT_DIR", self.dir), mock.patch.dict(os.environ, {"GATE_HOST_SLOT_WAIT": "0"}):
            with hostslot.host_slot("fresh") as idx:
                self.assertEqual(idx, 0)

    def test_wait_timeout_is_cannot_tell_exit_2_and_the_scan_never_runs(self):
        """The whole gate, in process: semgrep cannot get the slot within GATE_HOST_SLOT_WAIT, so the verdict is
        cannot tell (exit 2) and semgrep is never started."""
        from gate import cli
        from gate.checks import sast as sast_mod

        holder = self.child(600.0, "0")
        self.go.touch()
        self.wait_for(lambda: any(e["what"] == "enter" for e in self.events()))
        repo = make_repo(Path(self.td.name) / "repo")
        ran = mock.Mock(side_effect=AssertionError("semgrep was started without a host slot"))
        err = io.StringIO()
        with mock.patch.object(hostslot, "SLOT_DIR", self.dir), \
                mock.patch.dict(os.environ, {"GATE_HOST_SLOT_WAIT": "2"}), \
                mock.patch.object(hostslot, "lower_priority", return_value="test: priority untouched"), \
                mock.patch.object(sast_mod, "semgrep_command", return_value=(["semgrep"], "")), \
                mock.patch.object(sast_mod, "_scan", ran), redirect_stderr(err), \
                redirect_stdout(io.StringIO()) as out:
            code = cli.main(["run", "--only", "semgrep", "--repo", str(repo)])
        self.assertEqual(code, 2, out.getvalue())
        ran.assert_not_called()
        self.assertIn(f"waiting for host slot held by pid {holder.pid}", err.getvalue())
        self.assertIn("no host slot for semgrep", out.getvalue())

    def test_mutation_waits_for_the_slot_too(self):
        from gate.checks import mutation

        self.child(600.0, "0")
        self.go.touch()
        self.wait_for(lambda: any(e["what"] == "enter" for e in self.events()))
        repo = types.SimpleNamespace(root=Path(self.td.name), config={"mutation": {"targets": ["x.py"]}})
        ran = mock.Mock(side_effect=AssertionError("mutation ran without a host slot"))
        with mock.patch.object(hostslot, "SLOT_DIR", self.dir), mock.patch.dict(os.environ, {"GATE_HOST_SLOT_WAIT": "1"}), \
                mock.patch.object(mutation, "_mutate", ran), redirect_stderr(io.StringIO()):
            res = mutation.run(repo, types.SimpleNamespace(fast=False))
        self.assertEqual(res.status, "cannot-tell", res.notes)
        ran.assert_not_called()

    def test_config_only_narrows(self):
        with mock.patch.dict(os.environ, {"GATE_HOST_SLOTS": "8", "GATE_HOST_SLOT_WAIT": "999999"}):
            self.assertEqual(hostslot.host_slots(), hostslot.HOST_SLOTS_MAX)
            self.assertEqual(hostslot.host_slot_wait(), hostslot.HOST_SLOT_MAX_WAIT_SECONDS)
        self.assertEqual(hostslot.HOST_SLOTS_MAX, 1, "one heavy stage at a time on a host")
        with mock.patch.dict(os.environ, {"GATE_HOST_SLOT_WAIT": "5"}):
            self.assertEqual(hostslot.host_slot_wait(), 5)
        for bad in ({"GATE_HOST_SLOTS": "0"}, {"GATE_HOST_SLOTS": "many"}, {"GATE_HOST_SLOT_WAIT": "-1"},
                    {"GATE_HOST_SLOT_WAIT": "soon"}):
            with mock.patch.dict(os.environ, bad), self.assertRaises(hostslot.SlotUnavailable, msg=str(bad)):
                hostslot.host_slots(), hostslot.host_slot_wait()

    def test_the_slot_directory_is_not_configurable(self):
        src = (ROOT / "gate" / "hostslot.py").read_text(encoding="utf-8")
        self.assertNotIn("GATE_HOST_SLOT_DIR", src)
        self.assertIsNone(hostslot.SLOT_DIR)


class Priority(unittest.TestCase):
    def test_children_of_the_gate_run_below_normal_priority(self):
        """After lower_priority(), a child process the gate starts reports a below-normal priority class (Windows) or a
        nice value of at least 10 (POSIX)."""
        code = textwrap.dedent("""
            import subprocess, sys
            sys.path.insert(0, sys.argv[1])
            from gate import hostslot
            print(hostslot.lower_priority(), file=sys.stderr)
            probe = "import sys; sys.path.insert(0, sys.argv[1]); from gate import hostslot; print(hostslot.current_priority())"
            print(subprocess.run([sys.executable, "-c", probe, sys.argv[1]], capture_output=True, text=True).stdout.strip())
        """)
        out = subprocess.run([sys.executable, "-c", code, str(ROOT)], capture_output=True, text=True, timeout=120)
        self.assertEqual(out.returncode, 0, out.stderr)
        child = int(out.stdout.strip())
        if hostslot.IS_WINDOWS:
            self.assertIn(child, (hostslot.BELOW_NORMAL_PRIORITY_CLASS, hostslot.IDLE_PRIORITY_CLASS), out.stderr)
        else:
            self.assertGreaterEqual(child, hostslot.POSIX_NICE, out.stderr)

    def test_the_gate_lowers_its_priority_before_any_check_runs(self):
        from gate import cli

        td = tempfile.TemporaryDirectory(prefix="hostslot-prio-")
        self.addCleanup(td.cleanup)
        repo = make_repo(Path(td.name) / "repo")
        order = []
        with mock.patch.object(hostslot, "lower_priority", side_effect=lambda: order.append("lower") or "x"), \
                mock.patch.object(cli, "run_checks", side_effect=lambda *a, **k: order.append("checks") or []), \
                redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            cli.main(["run", "--only", "style", "--repo", str(repo)])
        self.assertEqual(order[:2], ["lower", "checks"], order)


if __name__ == "__main__":
    unittest.main()
