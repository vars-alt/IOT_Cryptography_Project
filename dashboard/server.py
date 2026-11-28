"""
dashboard/server.py

A tiny Flask app that:
  - serves the single-page dashboard UI (dashboard/static/index.html)
  - exposes GET /api/state       -> full snapshot (for first load / refresh)
  - exposes GET /api/stream      -> Server-Sent Events, live updates
  - exposes POST /api/reset      -> clears state (used by the "Run again"
                                     button once the demo script has looped)

Runs in a background thread inside the same Python process as
scripts/run_dashboard_demo.py, so it shares the in-memory `reporter`
directly -- no HTTP hop between the simulation and the dashboard's data
source.
"""

from __future__ import annotations

import json
import queue
import threading
from pathlib import Path

from flask import Flask, Response, jsonify, send_from_directory

from dashboard.reporter import reporter

STATIC_DIR = Path(__file__).resolve().parent / "static"

app = Flask(__name__, static_folder=None)


@app.get("/")
def index():
    return send_from_directory(STATIC_DIR, "index.html")


@app.get("/static/<path:filename>")
def static_files(filename):
    return send_from_directory(STATIC_DIR, filename)


@app.get("/api/state")
def api_state():
    return jsonify(reporter.snapshot())


@app.get("/api/stream")
def api_stream():
    def gen():
        q = reporter.subscribe()
        try:
            # Tell the client it's connected; it will follow up with
            # GET /api/state to render anything that already happened.
            yield "event: connected\ndata: {}\n\n"
            while True:
                try:
                    event = q.get(timeout=15)
                    yield f"data: {json.dumps(event)}\n\n"
                except queue.Empty:
                    # heartbeat keeps proxies/browsers from closing the
                    # connection during quiet periods
                    yield ": heartbeat\n\n"
        finally:
            reporter.unsubscribe(q)

    return Response(
        gen(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


@app.post("/api/reset")
def api_reset():
    reporter.reset()
    return jsonify({"ok": True})


@app.post("/api/control")
def api_control():
    from flask import request

    payload = request.get_json(silent=True) or {}
    action = payload.get("action")
    if action == "pause":
        reporter.pause()
    elif action == "play":
        reporter.play()
    elif action == "step":
        reporter.step()
    elif action == "speed":
        reporter.set_speed(payload.get("value", "normal"))
    else:
        return jsonify({"ok": False, "error": f"unknown action {action!r}"}), 400
    return jsonify({"ok": True})


def run_server(host: str = "127.0.0.1", port: int = 5050) -> threading.Thread:
    """Start the Flask app in a daemon background thread and return it."""

    def _serve():
        # use_reloader must stay off: it would try to re-exec this
        # process from inside a background thread.
        app.run(host=host, port=port, debug=False, use_reloader=False, threaded=True)

    thread = threading.Thread(target=_serve, daemon=True, name="dashboard-server")
    thread.start()
    return thread
