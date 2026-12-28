"""How many checks can the site handle? Uses only .example links, so no
registry or other outside service is contacted.

Start the site with a high limit first, then run this in another terminal:
  SCANS_PER_MINUTE=100000 SCANS_PER_DAY=1000000 python -m uvicorn app.main:app --port 8001 --no-access-log
  python tools/load_test.py http://localhost:8001 PROCESS_ID
"""
import statistics
import subprocess
import sys
import threading
import time

import httpx

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8001"
PID = sys.argv[2] if len(sys.argv) > 2 else ""
MAIL = "Dear customer, your account will be blocked. Please verify your account at https://mybannk-login.example/kyc and share the OTP. " * 8


def usage() -> tuple[float, float]:
    """(memory in MB, processor seconds used so far)"""
    if not PID:
        return 0.0, 0.0
    rss, cpu = subprocess.run(["ps", "-o", "rss=,time=", "-p", PID], capture_output=True, text=True).stdout.split()
    parts = [float(x) for x in cpu.replace("-", ":").split(":")]
    return int(rss) / 1024, sum(p * 60 ** i for i, p in enumerate(reversed(parts)))


def run(name: str, people: int, seconds: float, send) -> None:
    times, bad, lock, end = [], [], threading.Lock(), time.time() + seconds

    def person(n):
        with httpx.Client(base_url=BASE, headers={"Origin": BASE, "X-Fragment": "1"}, timeout=60) as c:
            i = 0
            while time.time() < end:
                i += 1
                start = time.time()
                r = send(c, f"{n}-{i}")
                with lock:
                    times.append(time.time() - start)
                    if r.status_code != 200:
                        bad.append(r.status_code)
    before = usage()[1]
    began = time.time()
    threads = [threading.Thread(target=person, args=(n,)) for n in range(people)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    took, (memory, cpu) = time.time() - began, usage()
    times.sort()
    print(f"{name:22s} {people:3d} at once  {len(times) / took:6.1f}/s  middle {statistics.median(times) * 1000:5.0f} ms  "
          f"slowest 5% {times[int(len(times) * .95)] * 1000:5.0f} ms  errors {len(bad)}  processor {1000 * (cpu - before) / len(times):5.1f} ms each  memory {memory:.0f} MB", flush=True)


if __name__ == "__main__":
    print(f"start: memory {usage()[0]:.0f} MB")
    run("home page", 20, 4, lambda c, k: c.get("/"))
    for people in (1, 10, 40):
        run("one link", people, 6, lambda c, k: c.post("/check", data={"text": f"https://shop-{k}.example/login"}))
    run("one email", 10, 6, lambda c, k: c.post("/check", data={"text": MAIL + k}))
    run("50 links", 4, 6, lambda c, k: c.post("/check/bulk", data={"urls": "\n".join(f"https://a{i}-{k}.example/x" for i in range(50))}))
    page = httpx.post(BASE + "/check", data={"text": "https://shop.example/login"}, headers={"Origin": BASE, "X-Fragment": "1"}, timeout=30).text
    token = page.split('name="token" value="')[1].split('"')[0]
    start = time.time()
    r = httpx.post(BASE + "/report.pdf", data={"token": token}, headers={"Origin": BASE}, timeout=60)
    print(f"one PDF: {r.status_code}, {(time.time() - start) * 1000:.0f} ms, memory {usage()[0]:.0f} MB")
