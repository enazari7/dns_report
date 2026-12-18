"""External commands for the health center.

Each one runs at the lowest CPU and disk priority, has a time limit, and ends
together with everything it started: a script that is stopped must not leave a
`dig` or a `curl` behind, and the dashboard must not wait for one when it is
restarted.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import threading


class Stopped(Exception):
    """The dashboard is shutting down; nothing more is started."""


class Quiet:
    """Call it like `subprocess.run`. One command at a time."""

    def __init__(self):
        self._proc: subprocess.Popen | None = None
        self._lock = threading.Lock()
        self.stopping = False

    @staticmethod
    def lowest(cmd: list[str]) -> list[str]:
        """The same command, behind everything else on this machine."""
        out = []
        if shutil.which("nice"):
            out += ["nice", "-n", "19"]
        if shutil.which("ionice"):
            out += ["ionice", "-c", "3"]
        return out + cmd

    def run(self, cmd: list[str], timeout: float, capture_output: bool = True,
            text: bool = True, errors: str = "replace",
            pass_fds: tuple = ()) -> subprocess.CompletedProcess:
        # `nice` would start, and then say itself that there is no such
        # command.
        if shutil.which(cmd[0]) is None:
            raise FileNotFoundError(f"{cmd[0]} not found")
        with self._lock:
            if self.stopping:
                raise Stopped
            proc = self._proc = subprocess.Popen(
                self.lowest(cmd), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=text,
                errors=errors, pass_fds=pass_fds, start_new_session=True)
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            self._end(proc)
            raise
        finally:
            self._proc = None
        if self.stopping:
            raise Stopped
        return subprocess.CompletedProcess(cmd, proc.returncode, out, err)

    @staticmethod
    def _signal(proc: subprocess.Popen, sig: int) -> None:
        try:
            os.killpg(proc.pid, sig)       # its own session, so its own group
        except (ProcessLookupError, PermissionError):
            pass

    def _end(self, proc: subprocess.Popen) -> None:
        """Ask first: a script may have something to tidy up."""
        self._signal(proc, signal.SIGTERM)
        try:
            proc.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            self._signal(proc, signal.SIGKILL)
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                # Something that left the group still holds the pipes: do not
                # wait for it, or no check would ever run again.
                for pipe in (proc.stdout, proc.stderr):
                    if pipe is not None:
                        pipe.close()
                proc.wait(timeout=5)

    def stop(self) -> None:
        """End what is running, and start nothing more."""
        with self._lock:
            self.stopping = True
            proc = self._proc
        if proc is not None and proc.poll() is None:
            self._signal(proc, signal.SIGTERM)
