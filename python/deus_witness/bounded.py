"""Every reading of a line that a stranger wrote ends. Two things hold it, whatever the line is:

  Ahead    a loop that walks a text asks it for the next place: `go = Ahead()`, `while (i := go(i)) < n:`. A turn that did not move is moved
           one sign on, so no line can hold a loop in one place (one with a no-break space did: it never ended, and took all the memory).
  hard     `with hard(seconds):` raises TimeoutError after that much processor time, wherever it is: in a loop, in a regular expression, in
           a masker. If something inside swallowed the error, it is raised again at the end: a line that ran out of time is never "read".
           The outermost one counts. Without the timer (not the main thread, no such signal on this system) Ahead looks at the clock.

Stdlib only."""
from __future__ import annotations

import signal
import threading
import time

CALL = 3.0                 # seconds of processor time for one call of a history (a command of 1 MB takes about 1.5)
AGAIN = 0.25               # what swallowed the first error is stopped by the next one
_STATE = {"on": False, "out": False, "end": 0.0}


class Ahead:
    __slots__ = ("at", "n")

    def __init__(self):
        self.at, self.n = -1, 0

    def __call__(self, i):
        if i <= self.at:
            i = self.at + 1
        self.at = i
        self.n += 1
        if not self.n & 1023 and _STATE["on"] and time.process_time() > _STATE["end"]:
            _STATE["out"] = True
            raise TimeoutError("time")
        return i


def _ring(*_):
    if _STATE["on"]:
        _STATE["out"] = True
        raise TimeoutError("time")


class hard:
    def __init__(self, sec=CALL):
        self.sec, self.mine, self.timer, self.old = sec, False, False, None

    def __enter__(self):
        if _STATE["on"]:
            return self                                      # inside another one: that one counts
        self.mine = True
        _STATE.update(on=True, out=False, end=time.process_time() + self.sec)
        if hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread():
            try:
                self.old = signal.signal(signal.SIGPROF, _ring)
                self.timer = True
                signal.setitimer(signal.ITIMER_PROF, self.sec, AGAIN)
            except (ValueError, OSError, AttributeError):
                pass
        return self

    def __exit__(self, kind, *_):
        if not self.mine:
            return False
        _STATE["on"] = False
        if self.timer:
            signal.setitimer(signal.ITIMER_PROF, 0)
            signal.signal(signal.SIGPROF, self.old if self.old is not None else signal.SIG_DFL)
        if _STATE["out"] and (kind is None or issubclass(kind, Exception)):
            raise TimeoutError("time")
        return False
