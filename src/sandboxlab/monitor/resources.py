"""Resource monitor: peak memory, CPU time, process count.

Every value comes from a real measurement (spec section 2.1.6): cgroup
files when delegated, or /proc otherwise. Never estimates.
"""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from typing import Self

_CLK_TCK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
_PAGE_MB = (
    os.sysconf("SC_PAGE_SIZE") / (1024 * 1024) if hasattr(os, "sysconf") else 0.004
)


def _read_proc(pid: int) -> tuple[float, int]:
    """Read (rss_mb, cpu_time_ms) for one pid via /proc. 0s when gone."""
    rss_mb = 0.0
    cpu_ms = 0
    try:
        statm = Path(f"/proc/{pid}/statm").read_text().split()
        rss_mb = int(statm[1]) * _PAGE_MB
    except (OSError, ValueError, IndexError):
        pass
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        # field after comm (may contain spaces/parens) is 'state'; utime/stime
        # are fields 14 and 15 overall.
        rest = stat.rsplit(")", 1)[1].split()
        utime, stime = int(rest[11]), int(rest[12])
        cpu_ms = int((utime + stime) * 1000 / _CLK_TCK)
    except (OSError, ValueError, IndexError):
        pass
    return rss_mb, cpu_ms


def _descendants(root_pid: int) -> list[int]:
    """Best-effort list of all descendants of root_pid (whole tree)."""
    seen: set[int] = {root_pid}
    frontier = [root_pid]
    procs: list[int] = []
    proc_dir = Path("/proc")
    while frontier:
        pid = frontier.pop()
        procs.append(pid)
        try:
            for child_dir in proc_dir.glob("[0-9]*"):
                stat = child_dir / "stat"
                if not stat.is_file():
                    continue
                text = stat.read_text()
                ppid = int(text.rsplit(")", 1)[1].split()[1])
                if ppid == pid and int(child_dir.name) not in seen:
                    seen.add(int(child_dir.name))
                    frontier.append(int(child_dir.name))
        except (OSError, ValueError, IndexError):
            continue
    return procs


class ResourceSampler:
    """Sample rss/cpu of the whole process tree while the program runs."""

    def __init__(self, pid: int, interval_s: float = 0.05) -> None:
        self._pid = pid
        self._interval = interval_s
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.peak_memory_mb = 0.0
        self.cpu_time_ms = 0
        self.max_processes = 0
        self.oom_kills = 0  # from cgroup memory.events (spec §8.3.5)
        self._cgroup: Path | None = None

    def _find_cgroup(self) -> None:
        """Locate the cgroup v2 path of the sandboxed process (once)."""
        try:
            for line in Path(f"/proc/{self._pid}/cgroup").read_text().splitlines():
                if line.startswith("0::"):
                    self._cgroup = Path("/sys/fs/cgroup") / line[3:].strip()
                    return
        except OSError:
            pass

    def _read_oom_kills(self) -> None:
        if self._cgroup is None:
            return
        try:
            for line in (self._cgroup / "memory.events").read_text().splitlines():
                key, _, val = line.partition(" ")
                if key == "oom_kill":
                    self.oom_kills = max(self.oom_kills, int(val))
        except (OSError, ValueError):
            pass

    def __enter__(self) -> Self:
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=1.0)

    def _loop(self) -> None:
        while not self._stop.is_set():
            if self._cgroup is None:
                self._find_cgroup()
            self._read_oom_kills()
            pids = _descendants(self._pid)
            total_rss = 0.0
            total_cpu = 0
            for pid in pids:
                rss, cpu = _read_proc(pid)
                total_rss += rss
                total_cpu += cpu
            self.peak_memory_mb = max(self.peak_memory_mb, total_rss)
            self.cpu_time_ms = max(self.cpu_time_ms, total_cpu)
            self.max_processes = max(self.max_processes, len(pids))
            time.sleep(self._interval)


def read_cgroup_stats(cgroup_path: Path) -> tuple[float, int, int]:
    """Read memory.peak, cpu.stat and pids.current from a cgroup v2 dir."""
    peak_mb = 0.0
    cpu_ms = 0
    procs = 0
    try:
        peak = cgroup_path / "memory.peak"
        if peak.is_file():
            peak_mb = int(peak.read_text().strip()) / (1024 * 1024)
        cpu_stat = cgroup_path / "cpu.stat"
        if cpu_stat.is_file():
            for line in cpu_stat.read_text().splitlines():
                key, _, val = line.partition(" ")
                if key == "usage_usec":
                    cpu_ms = int(val) // 1000
        pids = cgroup_path / "pids.current"
        if pids.is_file():
            procs = int(pids.read_text().strip())
    except (OSError, ValueError):
        pass
    return peak_mb, cpu_ms, procs
