"""One heavy gate stage at a time on a host, and every gate child below normal priority.

Why (2026-12-10, waynemanor, Cristian's desk machine): ci-shared #34 capped ONE Docker semgrep scan at
`--cpus 4`, but nothing limited how many gates ran at once. Two agents' gates ran semgrep together
(saluca-gate-semgrep-55180-* and saluca-gate-semgrep-44360-*, about 3.4 cores each), the CPU sat at
100 %, and the Manto runner's resource gate held its dispatch. A per-scan cap is not a host cap.

The host slot. A heavy stage (the semgrep scan, the mutation smoke: the stages that start a container
or run a test suite over and over) runs only while it holds one of HOST_SLOTS_MAX slots. A slot is an
OS lock on a file in a host-wide directory (flock on POSIX, msvcrt.locking on Windows). The kernel
releases the lock when its holder dies, however it dies, so a crashed or killed gate cannot hold the
slot: that is the PID liveness check, done by the operating system and with no window for a reused
pid. A small holder file next to each lock says who holds it, so a waiter can print
"waiting for host slot held by pid X". The holder file is information, never authority: the lock is.

Config may only NARROW. GATE_HOST_SLOTS may lower HOST_SLOTS_MAX (it cannot raise it) and
GATE_HOST_SLOT_WAIT may shorten HOST_SLOT_MAX_WAIT_SECONDS; an unparseable or non-positive slot count
raises. The lock directory is a constant, not configurable: pointing it at an empty directory would be
a way around the limit.

Waiting is bounded. A stage that cannot get a slot within the wait raises SlotUnavailable, and the
check turns it into cannot tell (exit 2): never a silent pass, never a scan that runs anyway.

Scope: one OS, one kernel. Gates inside separate containers on one host do not see each other's
locks; every gate on waynemanor runs on the host itself, which is the case this covers.
"""
from __future__ import annotations

import contextlib
import json
import os
import platform
import sys
import time
from pathlib import Path

HOST_SLOTS_MAX = 1                      # heavy stages at once on one host; GATE_HOST_SLOTS may only lower it
HOST_SLOT_MAX_WAIT_SECONDS = 7200       # two full semgrep caps (3600 s each); GATE_HOST_SLOT_WAIT may only lower it
HOST_SLOT_POLL_SECONDS = 1.0
HOST_SLOT_REPORT_SECONDS = 60           # how often a waiter repeats its "waiting for host slot" line
IS_WINDOWS = platform.system() == "Windows"
SLOT_DIR: Path | None = None  # None = the host-wide default (slot_dir). Tests set it; nothing reads it from the environment.


def _common_app_data() -> Path:
    """C:/ProgramData on Windows, read from the shell rather than from an environment variable a caller could point
    elsewhere. Every user may create files there, so gates of different users on one host share the slots."""
    import ctypes
    buf = ctypes.create_unicode_buffer(260)
    if ctypes.windll.shell32.SHGetFolderPathW(None, 0x23, None, 0, buf) != 0:  # type: ignore[attr-defined]  # CSIDL_COMMON_APPDATA
        raise SlotUnavailable("cannot find the Windows common application data folder for the host slot")
    return Path(buf.value)


class SlotUnavailable(RuntimeError):
    """No host slot within the wait, or the slot machinery cannot be used. The caller reports cannot tell."""


def slot_dir() -> Path:
    if SLOT_DIR is not None:
        return SLOT_DIR
    if IS_WINDOWS:
        return _common_app_data() / "saluca-gate" / "host-slots"
    # nosec B108: a fixed, well-known name is the point (every gate on the host must find the same locks). _ensure_dir
    # creates it 0700 and refuses it unless it is a real directory (not a symlink) owned by this user, so nobody else
    # can plant a file or a link in it.
    return Path("/tmp/saluca-gate-host-slots")  # nosec B108



def _narrowing_int(name: str, ceiling: int, minimum: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return ceiling
    try:
        n = int(raw.strip())
    except ValueError:
        raise SlotUnavailable(f"{name}={raw!r} is not an integer") from None
    if n < minimum:
        raise SlotUnavailable(f"{name}={n} is below {minimum}")
    return min(n, ceiling)


def host_slots() -> int:
    return _narrowing_int("GATE_HOST_SLOTS", HOST_SLOTS_MAX, 1)


def host_slot_wait() -> int:
    return _narrowing_int("GATE_HOST_SLOT_WAIT", HOST_SLOT_MAX_WAIT_SECONDS, 0)


def _try_lock(path: Path):
    """An open file object holding the lock on `path`, or None when another process holds it."""
    f = open(path, "a+b")  # noqa: SIM115 - held open for the life of the slot
    try:
        if IS_WINDOWS:
            import msvcrt
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    except BaseException:
        f.close()
        raise
    return f


def _unlock(f) -> None:
    try:
        if IS_WINDOWS:
            import msvcrt
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass  # closing the file releases it anyway
    finally:
        f.close()


def pid_alive(pid: int) -> bool:
    """Is `pid` a running process? Cannot tell counts as alive: a live gate's scan must never be removed. (Moved here
    from checks/sast.py, which still uses it, so the host slot can tell a live holder record from a stale one.)"""
    if pid <= 0:
        return False
    if platform.system() == "Windows":
        try:
            import ctypes
            k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            h = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
            if not h:
                return k32.GetLastError() == 5  # access denied: it exists
            try:
                code = ctypes.c_ulong()
                return bool(k32.GetExitCodeProcess(h, ctypes.byref(code))) and code.value == 259  # STILL_ACTIVE
            finally:
                k32.CloseHandle(h)
        except Exception:  # noqa: BLE001
            return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def _holder_path(d: Path, i: int) -> Path:
    return d / f"slot-{i}.holder.json"


def _read_holders(d: Path, n: int, settle: float = 1.0) -> list[str]:
    """Who holds each slot, from the holder records. A record is written just AFTER its lock is taken, so a missing
    record, or one naming a dead pid (the previous holder's), is re-read for up to `settle` seconds before it is
    reported as unknown."""
    end = time.monotonic() + settle
    while True:
        out, unsure = [], False
        for i in range(n):
            try:
                h = json.loads(_holder_path(d, i).read_text(encoding="utf-8"))
                pid = int(h["pid"])
                if not pid_alive(pid):
                    raise ValueError("stale record")
                since = time.strftime("%H:%M:%S", time.localtime(float(h.get("since", 0))))
                out.append(f"pid {pid} ({h.get('stage', '?')} on {h.get('repo', '?')}, since {since})")
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                unsure = True
                out.append("pid unknown (its holder record is missing or stale)")
        if not unsure or time.monotonic() >= end:
            return out
        time.sleep(0.05)


def _ensure_dir(d: Path) -> None:
    try:
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as e:
        raise SlotUnavailable(f"cannot create the host slot directory {d}: {e}") from None
    if not IS_WINDOWS:
        # In a world-writable parent another user could pre-create the directory, or a link in its place, and plant
        # links where the locks and holder records go. So it must be a real directory owned by this user and closed to
        # others; anything else is cannot tell. (On POSIX the slot is therefore shared by the gates of ONE user, which
        # is every gate on a CI runner.)
        st = os.lstat(d)
        import stat as _stat
        if not _stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise SlotUnavailable(f"refusing the host slot directory {d}: it must be a directory owned by uid "
                                  f"{os.getuid()} with mode 0700 (it is uid {st.st_uid}, mode {oct(st.st_mode)})")


@contextlib.contextmanager
def host_slot(stage: str, repo: str = "", out=None):
    """Hold one host slot for the block. Waits up to host_slot_wait() seconds, printing who holds the slots, then
    raises SlotUnavailable. `out` is where the waiting lines go (stderr by default)."""
    out = out if out is not None else sys.stderr
    n, wait = host_slots(), host_slot_wait()
    d = slot_dir()
    _ensure_dir(d)
    start = time.monotonic()
    last_report = None
    held = idx = None
    while True:
        for i in range(n):
            try:
                held = _try_lock(d / f"slot-{i}.lock")
            except OSError as e:
                raise SlotUnavailable(f"cannot open the host slot lock in {d}: {e}") from None
            if held is not None:
                idx = i
                break
        if held is not None:
            break
        waited = time.monotonic() - start
        if waited >= wait:
            raise SlotUnavailable(f"no host slot for {stage} after {int(waited)} s (limit {wait} s): held by "
                                  + "; ".join(_read_holders(d, n)))
        if last_report is None or time.monotonic() - last_report >= HOST_SLOT_REPORT_SECONDS:
            print(f"gate: {stage}: waiting for host slot held by {'; '.join(_read_holders(d, n))} "
                  f"({int(waited)} s waited, gives up at {wait} s)", file=out, flush=True)
            last_report = time.monotonic()
        time.sleep(min(HOST_SLOT_POLL_SECONDS, max(0.05, wait - waited)))
    hp = _holder_path(d, idx)
    try:
        tmp = hp.with_name(f"{hp.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps({"pid": os.getpid(), "stage": stage, "repo": repo, "since": time.time()}),
                       encoding="utf-8")
        os.replace(tmp, hp)
    except OSError:
        pass  # the record is information for waiters; the lock is what counts
    try:
        yield idx
    finally:
        _unlock(held)


# --- priority ------------------------------------------------------------------------------------------------------

BELOW_NORMAL_PRIORITY_CLASS = 0x4000
IDLE_PRIORITY_CLASS = 0x40
POSIX_NICE = 10


def lower_priority() -> str:
    """Put this process, and so every child it starts afterwards, below normal priority. Never raises it: a process
    already at idle or below normal (or niced further) is left alone. Returns what it did, for the log."""
    try:
        if IS_WINDOWS:
            k32, h = _k32()
            cur = k32.GetPriorityClass(h)
            if cur in (IDLE_PRIORITY_CLASS, BELOW_NORMAL_PRIORITY_CLASS):
                return "priority already below normal"
            # A child created without a priority flag inherits BELOW_NORMAL from its parent (CreateProcess docs).
            return "priority below normal" if k32.SetPriorityClass(h, BELOW_NORMAL_PRIORITY_CLASS) else                 f"priority unchanged (SetPriorityClass refused, error {ctypes_last_error()})"
        cur = os.nice(0)
        if cur >= POSIX_NICE:
            return f"nice already {cur}"
        os.nice(POSIX_NICE - cur)
        return f"nice {POSIX_NICE}"
    except (OSError, AttributeError) as e:
        return f"priority unchanged ({type(e).__name__})"


def current_priority() -> int:
    """The priority class (Windows) or nice value (POSIX) of this process; used by the tests."""
    if IS_WINDOWS:
        k32, h = _k32()
        return int(k32.GetPriorityClass(h))
    return os.nice(0)


def _k32():
    """A private kernel32 with real prototypes. GetCurrentProcess returns a pseudo-handle (-1) that ctypes' default
    int conversion truncates to 32 bits, so without these SetPriorityClass silently fails on a 64-bit Python."""
    import ctypes
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.GetCurrentProcess.restype = wintypes.HANDLE
    k32.GetPriorityClass.argtypes = [wintypes.HANDLE]
    k32.GetPriorityClass.restype = wintypes.DWORD
    k32.SetPriorityClass.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k32.SetPriorityClass.restype = wintypes.BOOL
    return k32, k32.GetCurrentProcess()


def ctypes_last_error() -> int:
    import ctypes
    return ctypes.get_last_error()
