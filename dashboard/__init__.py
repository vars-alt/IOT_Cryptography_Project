"""
dashboard/

A small, self-contained live dashboard for watching the BEdX25519
simulation (scripts/main_demo.py) run in real time.

- reporter.py  : in-process event bus the demo script reports stage
                 progress to (no external services, no extra network
                 calls beyond the local Ganache connection the demo
                 already makes).
- server.py    : a tiny Flask app that serves the dashboard page and
                 streams reporter events to the browser over
                 Server-Sent Events (SSE).
- static/      : the dashboard's HTML/CSS/JS (single-page, no build
                 step, no external CDN dependencies).

Usage: run `python scripts/run_dashboard_demo.py` instead of
`scripts/main_demo.py` and open the printed URL (default
http://127.0.0.1:5050).
"""
