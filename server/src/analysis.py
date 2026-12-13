"""analysis.py - Network analysis module.

Started by server.py (analysis.start()). It collects statistics about every
client command the server handles and stores them so they can be reviewed
offline for the report:

    * upload / download data rate (MB/s)
    * file transfer time (seconds)
    * system response time (seconds between the server receiving a request
      and sending its first reply)

Every command becomes one row. Rows are kept in memory (a list of
dictionaries) and appended to results/server_stats.csv. The client keeps a
matching file (client/results/client_stats.csv) that measures the same things
from the client's point of view. tools/make_graphs.py turns the CSV files
into the graphs used in the report.
"""

import csv
import threading
from datetime import datetime
from pathlib import Path

MB = 1_048_576  # bytes in one MB (MiB), same value the client uses

RESULTS_DIR = Path(__file__).parent / "results"
STATS_FILE = RESULTS_DIR / "server_stats.csv"
FIELDS = [
    "timestamp",         # when the command finished (server clock)
    "user",              # logged-in user name
    "client",            # client address ip:port (one per connection)
    "operation",         # upload, download, dir, delete or subfolder
    "target",            # file name, directory or folder that was used
    "size_bytes",        # bytes moved (uploads and downloads only)
    "duration_s",        # transfer time (uploads and downloads only)
    "mb_per_s",          # size / duration (uploads and downloads only)
    "response_time_s",   # request received -> first reply sent
    "status",            # final status code (201, 200, 404, 422 ...)
]

_lock = threading.Lock()   # many client threads write at the same time
stats: list[dict] = []     # in-memory copy of every row (dictionary list)


def start() -> None:
    """Create the results folder and CSV header. Called once by the server."""
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    if not STATS_FILE.exists():
        with open(STATS_FILE, "w", newline="") as f:
            csv.DictWriter(f, fieldnames=FIELDS).writeheader()
    print(f"[analysis] saving statistics to {STATS_FILE}")


def record(user, client, operation, target, size_bytes, duration_s,
           response_time_s, status) -> None:
    """Store one command's statistics (safe to call from any thread)."""
    mb_per_s = ""
    if size_bytes not in ("", None) and duration_s not in ("", None) and duration_s > 0:
        mb_per_s = round(size_bytes / MB / duration_s, 3)
    row = {
        "timestamp": datetime.now().isoformat(timespec="milliseconds"),
        "user": user,
        "client": client,
        "operation": operation,
        "target": target,
        "size_bytes": "" if size_bytes is None else size_bytes,
        "duration_s": "" if duration_s in ("", None) else round(duration_s, 4),
        "mb_per_s": mb_per_s,
        "response_time_s": "" if response_time_s in ("", None) else round(response_time_s, 5),
        "status": status,
    }
    with _lock:
        stats.append(row)
        with open(STATS_FILE, "a", newline="") as f:
            csv.DictWriter(f, fieldnames=FIELDS).writerow(row)


def summary() -> None:
    """Print averages per operation (called when the server shuts down)."""
    with _lock:
        rows = list(stats)
    if not rows:
        print("[analysis] no commands were recorded this session")
        return
    print("\n[analysis] session summary")
    for op in sorted({r["operation"] for r in rows}):
        op_rows = [r for r in rows if r["operation"] == op]
        resp = [r["response_time_s"] for r in op_rows if r["response_time_s"] != ""]
        speed = [r["mb_per_s"] for r in op_rows if r["mb_per_s"] != ""]
        line = f"  {op:<10} count={len(op_rows)}"
        if resp:
            line += f"  avg response={sum(resp) / len(resp) * 1000:.1f} ms"
        if speed:
            line += f"  avg speed={sum(speed) / len(speed):.1f} MB/s"
        print(line)
    print(f"[analysis] full data: {STATS_FILE}")
