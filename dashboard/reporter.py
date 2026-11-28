"""
dashboard/reporter.py

A minimal, dependency-free, thread-safe event bus -- PLUS a playback
"gate" that lets the browser control the pace of the running simulation
(pause, resume, single-step, and a speed slider), so the dashboard can
be genuinely interactive rather than just a read-only progress log.

The demo script (scripts/run_dashboard_demo.py) calls:
  - reporter.emit(...)       to report a stage's status/detail
  - reporter.chain_call(...) to report an on-chain read/write it just made
  - reporter.gate(...)       before/after meaningful steps -- this call
                              blocks in the simulation's own thread while
                              the dashboard is paused, and resumes the
                              instant the browser sends "play" or "step"

The Flask server (dashboard/server.py) subscribes to the same reporter
and pushes every event to connected browsers over Server-Sent Events,
and exposes /api/control so the browser can drive the gate above.

Nothing here talks to the network. It's in-memory queue fan-out plus a
condition-variable-style gate, all within a single Python process.
"""

from __future__ import annotations

import itertools
import queue
import threading
import time
from typing import Any, Dict, List, Optional

# Overall status values for a stage
PENDING = "pending"
RUNNING = "running"
SUCCESS = "success"
FAILED = "failed"
BLOCKED = "blocked"  # used for "attack correctly rejected" style outcomes

# Speed presets (seconds paused at each gate in "auto-play" mode)
SPEED_PRESETS = {"slow": 2.5, "normal": 1.1, "fast": 0.35, "instant": 0.0}
DEFAULT_SPEED = "normal"


class DashboardReporter:
    """Collects stage/log/chain-call events, fans them out to live
    subscribers, and gates the simulation thread on browser input."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events: List[Dict[str, Any]] = []
        self._subscribers: List[queue.Queue] = []
        self._counter = itertools.count(1)
        self._started_at: Optional[float] = None
        self._finished_at: Optional[float] = None
        self._run_status = PENDING  # pending | running | success | failed

        # -- playback control state --------------------------------
        self._paused = False
        self._speed = DEFAULT_SPEED
        self._gate_tokens: "queue.Queue[bool]" = queue.Queue()

    # -- lifecycle -----------------------------------------------------
    def reset(self) -> None:
        with self._lock:
            self._events.clear()
            self._counter = itertools.count(1)
            self._started_at = None
            self._finished_at = None
            self._run_status = PENDING
            self._paused = False
            self._speed = DEFAULT_SPEED
            while not self._gate_tokens.empty():
                try:
                    self._gate_tokens.get_nowait()
                except queue.Empty:
                    break
        self._broadcast({"type": "reset"})

    def start_run(self) -> None:
        with self._lock:
            self._started_at = time.time()
            self._run_status = RUNNING

    def finish_run(self, success: bool) -> None:
        with self._lock:
            self._finished_at = time.time()
            self._run_status = SUCCESS if success else FAILED
        self._broadcast({"type": "run_finished", "success": success, "ts": self._finished_at})

    # -- emitting events -------------------------------------------------
    def emit(
        self,
        stage: int,
        title: str,
        status: str,
        message: str = "",
        detail: Optional[Dict[str, Any]] = None,
        group: str = "protocol",
        actors: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Record + broadcast one stage/log event.

        stage:   integer stage number matching the README's stage list
        title:   short human title, e.g. "Registering devices"
        status:  PENDING / RUNNING / SUCCESS / FAILED / BLOCKED
        message: one-line human readable detail for the live log feed
        detail:  optional structured payload the UI can render richly
        group:   logical grouping ("setup", "chain", "registration",
                 "exchange", "attack", "update", "revocation")
        actors:  which system components are involved right now, for the
                 architecture diagram -- any of "device", "ra",
                 "contract", "chain"
        """
        event = {
            "type": "event",
            "id": next(self._counter),
            "stage": stage,
            "title": title,
            "status": status,
            "message": message,
            "detail": detail or {},
            "group": group,
            "actors": actors or [],
            "ts": time.time(),
        }
        with self._lock:
            self._events.append(event)
        self._broadcast(event)
        return event

    def chain_call(self, kind: str, function: str, detail: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Record a single on-chain interaction (read or write) against
        the DeviceRegistry contract, for the Blockchain / Smart Contract
        tabs. kind is "read" or "write"."""
        event = {
            "type": "chain_call",
            "id": next(self._counter),
            "kind": kind,
            "function": function,
            "detail": detail or {},
            "ts": time.time(),
        }
        with self._lock:
            self._events.append(event)
        self._broadcast(event)
        return event

    def substep(self, stage: int, label: str, detail: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Record one fine-grained sub-operation within a stage (e.g. one
        line of the Algorithm-1 device-ID derivation, or one message of
        the Fig. 4 handshake), without changing the stage's overall
        status. Rendered as a mini step trace under the stage detail."""
        event = {
            "type": "substep",
            "id": next(self._counter),
            "stage": stage,
            "label": label,
            "detail": detail or {},
            "ts": time.time(),
        }
        with self._lock:
            self._events.append(event)
        self._broadcast(event)
        return event

    def log(self, message: str, level: str = "info") -> Dict[str, Any]:
        """A free-form log line not tied to a specific stage (e.g. banner text)."""
        event = {"type": "log", "id": next(self._counter), "message": message, "level": level, "ts": time.time()}
        with self._lock:
            self._events.append(event)
        self._broadcast(event)
        return event

    # -- subscribers -----------------------------------------------------
    def subscribe(self) -> "queue.Queue":
        q: "queue.Queue" = queue.Queue()
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: "queue.Queue") -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def _broadcast(self, event: Dict[str, Any]) -> None:
        with self._lock:
            subs = list(self._subscribers)
        for q in subs:
            q.put(event)

    # -- snapshot for a freshly-connected client -------------------------
    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "events": list(self._events),
                "started_at": self._started_at,
                "finished_at": self._finished_at,
                "run_status": self._run_status,
                "paused": self._paused,
                "speed": self._speed,
            }

    # -- playback control (called from the Flask request thread) --------
    def set_speed(self, speed: str) -> None:
        if speed not in SPEED_PRESETS:
            return
        with self._lock:
            self._speed = speed
        self._broadcast({"type": "control", "paused": self._paused, "speed": self._speed})

    def pause(self) -> None:
        with self._lock:
            self._paused = True
        self._broadcast({"type": "control", "paused": True, "speed": self._speed})

    def play(self) -> None:
        with self._lock:
            self._paused = False
        self._gate_tokens.put(True)  # wake up a currently-blocked gate(), if any
        self._broadcast({"type": "control", "paused": False, "speed": self._speed})

    def step(self) -> None:
        # stays paused; just releases exactly one gate() call
        self._gate_tokens.put(True)
        self._broadcast({"type": "control", "paused": True, "speed": self._speed, "stepping": True})

    # -- playback control (called from the simulation thread) -----------
    def gate(self, stage: Optional[int] = None, label: str = "") -> None:
        """Block here while the dashboard is paused; otherwise pause for
        the current speed preset's duration. Call this between
        meaningful steps of the simulation so a person watching can
        follow (or manually drive) each one."""
        with self._lock:
            paused = self._paused
            speed = self._speed
        if paused:
            self._broadcast({"type": "waiting", "stage": stage, "label": label})
            self._gate_tokens.get()  # blocks until /api/control sends play or step
            with self._lock:
                speed = self._speed
            self._broadcast({"type": "resumed", "stage": stage})
        delay = SPEED_PRESETS.get(speed, SPEED_PRESETS[DEFAULT_SPEED])
        if delay > 0:
            time.sleep(delay)


# A single process-wide reporter instance, shared by the demo script and
# the Flask server that runs in a background thread inside the same process.
reporter = DashboardReporter()
