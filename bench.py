#!/usr/bin/env python3
"""ScanPilot metrics: run N jobs through the live pipeline and measure them.

Usage (from the repo folder, after terraform apply):
    python3 bench.py                    # 20 jobs, 5 at a time
    python3 bench.py --jobs 30 --concurrency 10

Measures, per job:
  - create latency : POST /jobs round trip
  - time to start  : upload finished -> pipeline running (first status past STARTED)
  - end to end     : upload finished -> DONE / PARTIAL / FAILED
and overall: completion rate, plus the SAST counts each job reported.
Writes every job to metrics_<jobs>jobs_<concurrency>at-a-time.csv.
The API throttles at 10 requests/s (burst 20), so 429s are counted and retried. Standard library only, no installs needed.
"""
import argparse
import csv
import io
import json
import os
import random
import statistics
import subprocess
import threading
import time
import urllib.error
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
WAITING = {"QUEUED", "STARTED"}
FINAL = {"DONE", "PARTIAL", "FAILED"}
RETRY_CODES = {429, 500, 502, 503, 504}
print_lock = threading.Lock()
stats = {"throttled": 0, "server_errors": 0, "network_retries": 0}


def api_url():
    out = subprocess.run(["terraform", "output", "-raw", "api_url"], cwd=HERE,
                         capture_output=True, text=True, check=True)
    return out.stdout.strip()


def sample_zip():
    buf = io.BytesIO()
    root = os.path.join(HERE, "sample-app")
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for folder, _, files in os.walk(root):
            for name in files:
                full = os.path.join(folder, name)
                zf.write(full, os.path.relpath(full, root))
    return buf.getvalue()


def call(method, url, key=None, body=None, content_type="application/json"):
    """One HTTP request. 429 (our API throttle) and 5xx are retried with backoff and jitter."""
    headers = {"content-type": content_type}
    if key:
        headers["x-api-key"] = key
    for attempt in range(8):
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw and content_type == "application/json" else None)
        except urllib.error.HTTPError as err:
            if err.code not in RETRY_CODES or attempt == 7:
                raise
            with print_lock:
                stats["throttled" if err.code == 429 else "server_errors"] += 1
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            if attempt == 7:
                raise
            with print_lock:
                stats["network_retries"] += 1
        time.sleep(min(8, 0.5 * 2 ** attempt) * random.uniform(0.5, 1.0))


def run_job(n, api, key, mode, payload_zip, poll, timeout):
    row = {"n": n, "job_id": "", "final_status": "ERROR", "create_s": None,
           "time_to_start_s": None, "end_to_end_s": None, "sast_findings": "", "sast_high": "", "error": ""}
    try:
        t0 = time.time()
        _, job = call("POST", f"{api}/jobs", key, json.dumps({"mode": mode}).encode())
        row["create_s"] = round(time.time() - t0, 3)
        row["job_id"] = job["job_id"]

        status, _ = call("PUT", job["upload_url"], body=payload_zip, content_type="application/zip")
        if status != 200:
            raise RuntimeError(f"upload returned HTTP {status}")
        t_up = time.time()

        while time.time() - t_up < timeout:
            _, rec = call("GET", f"{api}/jobs/{job['job_id']}", key)
            st = rec.get("status")
            if row["time_to_start_s"] is None and st not in WAITING:
                row["time_to_start_s"] = round(time.time() - t_up, 2)
            if st in FINAL:
                row["final_status"] = st
                row["end_to_end_s"] = round(time.time() - t_up, 2)
                summary = rec.get("sast_summary") or {}
                row["sast_findings"] = summary.get("totalVulnerabilities", "")
                row["sast_high"] = summary.get("high", "")
                break
            time.sleep(poll)
        else:
            row["final_status"] = "TIMEOUT"
    except Exception as err:  # record it and keep the other jobs going
        row["error"] = str(err)[:200]

    with print_lock:
        print(f"  job {n:>2}  {row['final_status']:<8} start {row['time_to_start_s']}s  "
              f"total {row['end_to_end_s']}s  findings {row['sast_findings']}")
    return row


def pct(values, p):
    values = sorted(values)
    if not values:
        return None
    k = max(0, min(len(values) - 1, round(p / 100 * len(values) + 0.5) - 1))
    return values[k]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--jobs", type=int, default=20)
    ap.add_argument("--concurrency", type=int, default=5)
    ap.add_argument("--mode", default="full", choices=["full", "sast_only", "pentest_only"])
    ap.add_argument("--key", default=os.environ.get("SCANPILOT_KEY", "sp-demo-key-123"))
    ap.add_argument("--api", help="API URL (default: terraform output api_url)")
    ap.add_argument("--poll", type=float, default=0.5, help="seconds between status checks")
    ap.add_argument("--timeout", type=float, default=180)
    args = ap.parse_args()

    api = args.api or api_url()
    payload = sample_zip()
    print(f"Running {args.jobs} jobs ({args.concurrency} at a time, mode={args.mode}) against {api}")
    started = time.time()
    with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        rows = list(pool.map(lambda n: run_job(n, api, args.key, args.mode, payload, args.poll, args.timeout),
                             range(1, args.jobs + 1)))
    wall = time.time() - started

    out_name = f"metrics_{args.jobs}jobs_{args.concurrency}at-a-time.csv"
    with open(os.path.join(HERE, out_name), "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    done = [r for r in rows if r["final_status"] == "DONE"]
    starts = [r["time_to_start_s"] for r in rows if r["time_to_start_s"] is not None]
    totals = [r["end_to_end_s"] for r in done]
    creates = [r["create_s"] for r in rows if r["create_s"] is not None]
    counts = sorted({(r["sast_findings"], r["sast_high"]) for r in done})

    def line(label, vals):
        if not vals:
            return f"{label:<26} n/a"
        return (f"{label:<26} median {statistics.median(vals):.2f}s   p95 {pct(vals, 95):.2f}s   "
                f"max {max(vals):.2f}s")

    print("\n=== ScanPilot metrics ===")
    print(f"{'Jobs run':<26} {len(rows)} in {wall:.0f}s ({args.concurrency} at a time)")
    print(f"{'Completion rate':<26} {len(done)}/{len(rows)} DONE = {100 * len(done) / len(rows):.0f}%   (target 95%)")
    print(line("Time to start a scan", starts) + "   (target 10s or less)")
    print(line("End to end", totals))
    print(line("POST /jobs latency", creates))
    print(f"{'SAST findings per job':<26} {', '.join(f'{c} total / {h} high' for c, h in counts) or 'n/a'}"
          "   (same zip every time, so this should be one value)")
    print(f"{'Throttled by API (429)':<26} {stats['throttled']} responses, all retried with backoff"
          "   (API limit: 10 req/s, burst 20)")
    if stats["server_errors"] or stats["network_retries"]:
        print(f"{'Other retries':<26} {stats['server_errors']} server errors, {stats['network_retries']} network errors")
    others = {r['final_status'] for r in rows} - {"DONE"}
    if others:
        print(f"{'Not DONE':<26} " + ", ".join(f"{s}: {sum(r['final_status'] == s for r in rows)}" for s in sorted(others)))
    print(f"Every job is in {out_name}")


if __name__ == "__main__":
    main()
