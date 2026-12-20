"""Regression tests for the shared multi-process DB-backed sliding-window rate limiter."""
import json
import logging
import os
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from main import app  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.core.rate_limiter import SlidingWindowRateLimiter, limiter  # noqa: E402
from app.db import base as db_base  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_global_limiter():
    limiter.reset()
    yield
    limiter.reset()


def _make_request(
    *,
    path: str = "/api/v1/projects",
    method: str = "GET",
    client_host: str = "198.51.100.10",
    headers: dict[str, str] | None = None,
):
    raw_headers = {k.lower(): v for k, v in (headers or {}).items()}
    return SimpleNamespace(
        url=SimpleNamespace(path=path),
        method=method,
        client=SimpleNamespace(host=client_host),
        headers=SimpleNamespace(get=lambda key, default=None: raw_headers.get(key.lower(), default)),
    )


def _shared_sqlite_engines(tmp_path, name: str = "shared_rl.db"):
    db_file = tmp_path / name
    url = f"sqlite:///{db_file.as_posix()}"
    e1 = create_engine(url, connect_args={"check_same_thread": False, "timeout": 15})
    e2 = create_engine(url, connect_args={"check_same_thread": False, "timeout": 15})
    db_base.init_db(e1)
    return db_file, url, e1, e2


def test_shared_limiter_enforces_combined_api_limit_across_independent_instances(tmp_path, monkeypatch):
    """Concurrent requests across two independent limiter instances never exceed RATE_LIMIT_PER_MINUTE."""
    _, _, e1, e2 = _shared_sqlite_engines(tmp_path)
    try:
        monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", True)
        monkeypatch.setattr(settings, "RATE_LIMIT_PER_MINUTE", 10)
        monkeypatch.setattr(settings, "SCAN_RATE_LIMIT_PER_MINUTE", 5)

        l1 = SlidingWindowRateLimiter(engine=e1, now_fn=lambda: 1_800_000_010.0)
        l2 = SlidingWindowRateLimiter(engine=e2, now_fn=lambda: 1_800_000_010.0)

        barrier = threading.Barrier(24)

        def worker(idx: int) -> int:
            lim = l1 if idx % 2 == 0 else l2
            req = _make_request(path="/api/v1/projects", client_host="203.0.113.42")
            barrier.wait(timeout=5.0)
            resp = lim.check(req)
            return 200 if resp is None else resp.status_code

        with ThreadPoolExecutor(max_workers=24) as pool:
            statuses = list(pool.map(worker, range(24)))

        assert statuses.count(200) == 10
        assert statuses.count(429) == 14
    finally:
        e1.dispose()
        e2.dispose()


def test_shared_limiter_concurrent_os_subprocesses(tmp_path):
    """Real separate Python worker processes share exact atomic counters via the shared DB."""
    db_file, url, e1, _ = _shared_sqlite_engines(tmp_path, name="multiproc_rl.db")
    e1.dispose()

    script = r"""
import os, sys, time
sys.path.insert(0, os.getcwd())
from types import SimpleNamespace
from sqlalchemy import create_engine
from app.core.config import settings
from app.core.rate_limiter import SlidingWindowRateLimiter

settings.ENABLE_RATE_LIMITING = True
settings.RATE_LIMIT_PER_MINUTE = 12
settings.SCAN_RATE_LIMIT_PER_MINUTE = 5

db_url = sys.argv[1]
start_file = sys.argv[2]
eng = create_engine(db_url, connect_args={"check_same_thread": False, "timeout": 15})
lim = SlidingWindowRateLimiter(engine=eng, now_fn=lambda: 1800000120.0)

deadline = time.time() + 10.0
while not os.path.exists(start_file) and time.time() < deadline:
    time.sleep(0.01)

req = SimpleNamespace(
    url=SimpleNamespace(path="/api/v1/projects"),
    method="GET",
    client=SimpleNamespace(host="198.51.100.77"),
    headers=SimpleNamespace(get=lambda k, d=None: d),
)
allowed = 0
denied = 0
for _ in range(12):
    res = lim.check(req)
    if res is None:
        allowed += 1
    else:
        assert res.status_code == 429
        denied += 1
eng.dispose()
print(f"{allowed},{denied}")
"""
    backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    start_flag = tmp_path / "go.flag"
    env = {**os.environ, "SCS_ENVIRONMENT": "test"}

    p1 = subprocess.Popen(
        [sys.executable, "-c", script, url, str(start_flag)],
        cwd=backend_dir,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    p2 = subprocess.Popen(
        [sys.executable, "-c", script, url, str(start_flag)],
        cwd=backend_dir,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        start_flag.write_text("start", encoding="utf-8")
        out1, err1 = p1.communicate(timeout=20)
        out2, err2 = p2.communicate(timeout=20)
        assert p1.returncode == 0, err1
        assert p2.returncode == 0, err2

        a1, d1 = [int(x) for x in out1.strip().splitlines()[-1].split(",")]
        a2, d2 = [int(x) for x in out2.strip().splitlines()[-1].split(",")]
        assert a1 + a2 == 12
        assert d1 + d2 == 12
    finally:
        for p in (p1, p2):
            if p.poll() is None:
                p.kill()


def test_scan_limit_shared_across_workers_and_separate_from_api_reads(tmp_path, monkeypatch):
    """Scan POST quota is shared across independent workers without breaking remaining general GET calls."""
    _, _, e1, e2 = _shared_sqlite_engines(tmp_path, name="scan_rl.db")
    try:
        monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", True)
        monkeypatch.setattr(settings, "RATE_LIMIT_PER_MINUTE", 10)
        monkeypatch.setattr(settings, "SCAN_RATE_LIMIT_PER_MINUTE", 3)

        l1 = SlidingWindowRateLimiter(engine=e1, now_fn=lambda: 1_800_000_020.0)
        l2 = SlidingWindowRateLimiter(engine=e2, now_fn=lambda: 1_800_000_020.0)

        # GET /scans must NOT consume scan creation slots
        assert l1.check(_make_request(path="/api/v1/projects/p1/scans", method="GET")) is None
        assert l2.check(_make_request(path="/api/v1/projects/p1/scans", method="GET")) is None

        # Alternating POST .../scans across workers allows strictly 3 total
        assert l1.check(_make_request(path="/api/v1/projects/p1/scans", method="POST")) is None
        assert l2.check(_make_request(path="/api/v1/projects/p1/scans", method="POST")) is None
        assert l1.check(_make_request(path="/api/v1/projects/p1/scans", method="POST")) is None

        blocked = l2.check(_make_request(path="/api/v1/projects/p1/scans", method="POST"))
        assert blocked is not None
        assert blocked.status_code == 429
        assert json.loads(blocked.body)["code"] == "SCAN_RATE_LIMIT_EXCEEDED"
        assert "Retry-After" in blocked.headers

        # Non-scan GET API calls still have capacity remaining under RATE_LIMIT_PER_MINUTE=10 (6 used so far)
        for _ in range(4):
            assert l2.check(_make_request(path="/api/v1/projects", method="GET")) is None
        api_blocked = l1.check(_make_request(path="/api/v1/projects", method="GET"))
        assert api_blocked is not None
        assert api_blocked.status_code == 429
        assert json.loads(api_blocked.body)["code"] == "RATE_LIMIT_EXCEEDED"
    finally:
        e1.dispose()
        e2.dispose()


def test_trusted_proxy_ip_handling_shared_across_workers(tmp_path, monkeypatch):
    """TRUST_PROXY_HEADERS determines whether forwarded headers isolate client buckets across workers."""
    _, _, e1, e2 = _shared_sqlite_engines(tmp_path, name="proxy_rl.db")
    try:
        monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", True)
        monkeypatch.setattr(settings, "RATE_LIMIT_PER_MINUTE", 2)

        l1 = SlidingWindowRateLimiter(engine=e1, now_fn=lambda: 1_800_000_030.0)
        l2 = SlidingWindowRateLimiter(engine=e2, now_fn=lambda: 1_800_000_030.0)

        # Untrusted proxy headers -> spoofed X-Forwarded-For shares socket IP across workers
        monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", False)
        assert l1.check(_make_request(client_host="198.51.100.5", headers={"X-Forwarded-For": "1.1.1.1"})) is None
        assert l2.check(_make_request(client_host="198.51.100.5", headers={"X-Forwarded-For": "2.2.2.2"})) is None
        spoof_blocked = l1.check(
            _make_request(client_host="198.51.100.5", headers={"X-Forwarded-For": "3.3.3.3"})
        )
        assert spoof_blocked is not None and spoof_blocked.status_code == 429

        l1.reset()

        # Trusted proxy headers -> distinct client IPs behind proxy get independent shared quotas
        monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", True)
        assert l1.check(_make_request(client_host="10.0.0.1", headers={"X-Forwarded-For": "203.0.113.10, 10.0.0.1"})) is None
        assert l2.check(_make_request(client_host="10.0.0.1", headers={"X-Forwarded-For": "203.0.113.10"})) is None
        assert l1.check(_make_request(client_host="10.0.0.1", headers={"X-Forwarded-For": "203.0.113.10"})).status_code == 429

        # Different forwarded IP still allowed across both workers
        assert l2.check(_make_request(client_host="10.0.0.1", headers={"X-Real-IP": "203.0.113.20"})) is None
        assert l1.check(_make_request(client_host="10.0.0.1", headers={"X-Real-IP": "203.0.113.20"})) is None
    finally:
        e1.dispose()
        e2.dispose()


def test_sliding_window_prevents_boundary_burst_and_guards_clock_skew(tmp_path, monkeypatch):
    """Verify weighted carryover prevents fixed-window double bursts and backward clock skew cannot reset counts."""
    _, _, e1, e2 = _shared_sqlite_engines(tmp_path, name="slide_rl.db")
    try:
        monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", True)
        monkeypatch.setattr(settings, "RATE_LIMIT_PER_MINUTE", 5)

        clock = {"now": 1_800_000_055.0}  # 55s into window W0 (1800000000)
        l1 = SlidingWindowRateLimiter(engine=e1, now_fn=lambda: clock["now"])
        l2 = SlidingWindowRateLimiter(engine=e2, now_fn=lambda: clock["now"])
        req = _make_request(client_host="198.51.100.88")

        for _ in range(5):
            assert l1.check(req) is None
        assert l2.check(req).status_code == 429

        # Cross minute boundary (+6s -> t=61s, elapsed=1s in W1, prev_weight=59/60):
        # 5 * (59/60) + 1 = 5.917 > 5 -> STILL blocked (no fixed-window 2x burst!)
        clock["now"] = 1_800_000_061.0
        assert l2.check(req).status_code == 429

        # Simulated slight worker NTP lag back into W0 while DB is at W1 must not wipe W1/prev counts
        clock["now"] = 1_800_000_059.5
        assert l1.check(req).status_code == 429

        # Advance to 13s into W1 -> 5 * (47/60) + 1 = 4.917 <= 5 -> 1 request allowed, next blocked
        clock["now"] = 1_800_000_073.0
        assert l1.check(req) is None
        assert l2.check(req).status_code == 429

        # After 2+ full windows idle, bucket resets cleanly to full limit
        clock["now"] = 1_800_000_250.0
        for _ in range(5):
            assert l2.check(req) is None
        assert l1.check(req).status_code == 429
    finally:
        e1.dispose()
        e2.dispose()


def test_distinct_client_cap_accounting_preserves_existing_clients_and_blocks_new_with_503(
    tmp_path, monkeypatch
):
    """Distinct client_ip cap counts 1 per IP across api+scan, allows existing clients, and fails closed (503) for new IPs."""
    _, _, e1, e2 = _shared_sqlite_engines(tmp_path, name="cap_accounting_rl.db")
    try:
        monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", True)
        monkeypatch.setattr(settings, "RATE_LIMIT_PER_MINUTE", 10)
        monkeypatch.setattr(settings, "SCAN_RATE_LIMIT_PER_MINUTE", 3)
        monkeypatch.setattr(settings, "RATE_LIMIT_MAX_TRACKED_CLIENTS", 2)
        monkeypatch.setattr(settings, "RATE_LIMIT_CLEANUP_INTERVAL_SECONDS", 60)

        clock = {"now": 1_800_000_000.0}
        l1 = SlidingWindowRateLimiter(engine=e1, now_fn=lambda: clock["now"])
        l2 = SlidingWindowRateLimiter(engine=e2, now_fn=lambda: clock["now"])

        # Client 1 uses BOTH api and scan scopes -> creates 2 bucket rows but consumes only 1 distinct client slot
        assert l1.check(_make_request(path="/api/v1/projects", method="GET", client_host="203.0.113.1")) is None
        assert l2.check(_make_request(path="/api/v1/projects/p1/scans", method="POST", client_host="203.0.113.1")) is None

        # Client 2 fills the 2nd distinct client slot via API
        assert l1.check(_make_request(path="/api/v1/projects", method="GET", client_host="203.0.113.2")) is None

        with e1.connect() as conn:
            row_cnt = conn.execute(text("SELECT COUNT(*) FROM rate_limit_buckets")).scalar()
            ip_cnt = conn.execute(text("SELECT COUNT(DISTINCT client_ip) FROM rate_limit_buckets")).scalar()
            assert row_cnt == 3  # api:ip1, scan:ip1, api:ip2
            assert ip_cnt == 2

        # Existing Client 2 can still create its 2nd (scan) scope when cap is already full (count remains 2)
        assert l2.check(_make_request(path="/api/v1/projects/p1/scans", method="POST", client_host="203.0.113.2")) is None
        assert l1.check(_make_request(path="/api/v1/projects", method="GET", client_host="203.0.113.1")) is None

        # Exhaust Client 2's scan limit cleanly while cap is full -> 429 SCAN_RATE_LIMIT_EXCEEDED
        assert l1.check(_make_request(path="/api/v1/projects/p1/scans", method="POST", client_host="203.0.113.2")) is None
        assert l2.check(_make_request(path="/api/v1/projects/p1/scans", method="POST", client_host="203.0.113.2")) is None
        scan_blocked = l1.check(_make_request(path="/api/v1/projects/p1/scans", method="POST", client_host="203.0.113.2"))
        assert scan_blocked is not None and scan_blocked.status_code == 429

        # New Client 3 must be rejected with HTTP 503 RATE_LIMIT_CAPACITY_EXCEEDED + Retry-After
        with e1.connect() as conn:
            snapshot_before = conn.execute(
                text("SELECT bucket_key, curr_count FROM rate_limit_buckets ORDER BY bucket_key")
            ).fetchall()

        for attempt_lim in (l1, l2):
            cap_denied = attempt_lim.check(_make_request(path="/api/v1/projects", method="GET", client_host="203.0.113.3"))
            assert cap_denied is not None
            assert cap_denied.status_code == 503
            assert json.loads(cap_denied.body)["code"] == "RATE_LIMIT_CAPACITY_EXCEEDED"
            assert int(cap_denied.headers["Retry-After"]) >= 1

        # Rejected new clients MUST NOT evict or reset existing active buckets
        with e1.connect() as conn:
            snapshot_after = conn.execute(
                text("SELECT bucket_key, curr_count FROM rate_limit_buckets ORDER BY bucket_key")
            ).fetchall()
        assert snapshot_after == snapshot_before
    finally:
        e1.dispose()
        e2.dispose()


def test_cleanup_expired_never_evicts_or_resets_exhausted_active_buckets(tmp_path, monkeypatch):
    """cleanup_expired() only removes expired entries; exhausted active buckets keep blocking until real expiry."""
    _, _, e1, e2 = _shared_sqlite_engines(tmp_path, name="no_evict_rl.db")
    try:
        monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", True)
        monkeypatch.setattr(settings, "RATE_LIMIT_PER_MINUTE", 2)
        monkeypatch.setattr(settings, "RATE_LIMIT_MAX_TRACKED_CLIENTS", 2)
        monkeypatch.setattr(settings, "RATE_LIMIT_CLEANUP_INTERVAL_SECONDS", 10)

        clock = {"now": 1_800_000_000.0}
        l1 = SlidingWindowRateLimiter(engine=e1, now_fn=lambda: clock["now"])
        l2 = SlidingWindowRateLimiter(engine=e2, now_fn=lambda: clock["now"])

        # Client 1 exhausts quota at t=0
        req1 = _make_request(client_host="203.0.113.11")
        assert l1.check(req1) is None
        assert l2.check(req1) is None
        assert l1.check(req1).status_code == 429

        # Client 2 takes slot 2 at t=10s
        clock["now"] = 1_800_000_010.0
        assert l2.check(_make_request(client_host="203.0.113.12")) is None

        # Even if cleanup_expired() runs while cap=2 and both active, 0 rows may be deleted and Client 1 stays 429!
        assert l1.cleanup_expired(now=clock["now"]) == 0
        assert l2.check(_make_request(client_host="203.0.113.13")).status_code == 503
        assert l1.check(req1).status_code == 429

        # Advance past Client 1's expiry (t=125s > t=120s), while Client 2 expires at t=130s (> 125s)
        # Expired Client 1 is purged before capacity evaluation, freeing slot 2 for new Client 3
        clock["now"] = 1_800_000_125.0
        assert l1.check(_make_request(client_host="203.0.113.13")) is None
        with e1.connect() as conn:
            active_ips = sorted(r[0] for r in conn.execute(text("SELECT DISTINCT client_ip FROM rate_limit_buckets")).fetchall())
        assert active_ips == ["203.0.113.12", "203.0.113.13"]
    finally:
        e1.dispose()
        e2.dispose()


def test_concurrent_client_cap_across_independent_engines_and_same_client_dual_scope(tmp_path, monkeypatch):
    """Concurrent multi-engine new clients never exceed cap, and concurrent api+scan for one IP shares 1 slot."""
    _, url, e1, e2 = _shared_sqlite_engines(tmp_path, name="conc_cap_rl.db")
    try:
        monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", True)
        monkeypatch.setattr(settings, "RATE_LIMIT_PER_MINUTE", 50)
        monkeypatch.setattr(settings, "SCAN_RATE_LIMIT_PER_MINUTE", 50)
        monkeypatch.setattr(settings, "RATE_LIMIT_MAX_TRACKED_CLIENTS", 3)

        l1 = SlidingWindowRateLimiter(engine=e1, now_fn=lambda: 1_800_000_010.0)
        l2 = SlidingWindowRateLimiter(engine=e2, now_fn=lambda: 1_800_000_010.0)

        # 1. Race 12 distinct IPs simultaneously across 2 independent limiter instances with cap=3
        barrier_ips = threading.Barrier(12)

        def hit_distinct(idx: int) -> int:
            lim = l1 if idx % 2 == 0 else l2
            req = _make_request(path="/api/v1/projects", method="GET", client_host=f"198.51.100.{idx + 1}")
            barrier_ips.wait(timeout=5.0)
            res = lim.check(req)
            return 200 if res is None else res.status_code

        with ThreadPoolExecutor(max_workers=12) as pool:
            statuses = list(pool.map(hit_distinct, range(12)))

        assert statuses.count(200) == 3
        assert statuses.count(503) == 9
        with e1.connect() as conn:
            assert conn.execute(text("SELECT COUNT(DISTINCT client_ip) FROM rate_limit_buckets")).scalar() == 3

        # 2. Reset with cap=1 and race concurrent api GET + scan POST for the EXACT SAME IP across independent engines
        l1.reset()
        monkeypatch.setattr(settings, "RATE_LIMIT_MAX_TRACKED_CLIENTS", 1)
        barrier_dual = threading.Barrier(8)

        def hit_same_ip(idx: int) -> int:
            lim = l1 if idx % 2 == 0 else l2
            is_scan = idx % 2 == 1
            req = _make_request(
                path="/api/v1/projects/p1/scans" if is_scan else "/api/v1/projects",
                method="POST" if is_scan else "GET",
                client_host="203.0.113.200",
            )
            barrier_dual.wait(timeout=5.0)
            res = lim.check(req)
            return 200 if res is None else res.status_code

        with ThreadPoolExecutor(max_workers=8) as pool:
            dual_statuses = list(pool.map(hit_same_ip, range(8)))

        assert all(code == 200 for code in dual_statuses)
        with e1.connect() as conn:
            assert conn.execute(text("SELECT COUNT(DISTINCT client_ip) FROM rate_limit_buckets")).scalar() == 1
            assert conn.execute(text("SELECT COUNT(*) FROM rate_limit_buckets")).scalar() == 2

        # 3. Verify cap enforcement across independent OS Python worker processes
        l1.reset()
        monkeypatch.setattr(settings, "RATE_LIMIT_MAX_TRACKED_CLIENTS", 2)
        mp_script = r"""
import os, sys, time
sys.path.insert(0, os.getcwd())
from types import SimpleNamespace
from sqlalchemy import create_engine
from app.core.config import settings
from app.core.rate_limiter import SlidingWindowRateLimiter

settings.ENABLE_RATE_LIMITING = True
settings.RATE_LIMIT_PER_MINUTE = 10
settings.SCAN_RATE_LIMIT_PER_MINUTE = 10
settings.RATE_LIMIT_MAX_TRACKED_CLIENTS = 2

db_url, start_file, proc_idx = sys.argv[1], sys.argv[2], int(sys.argv[3])
eng = create_engine(db_url, connect_args={"check_same_thread": False, "timeout": 15})
lim = SlidingWindowRateLimiter(engine=eng, now_fn=lambda: 1800000100.0)
deadline = time.time() + 10.0
while not os.path.exists(start_file) and time.time() < deadline:
    time.sleep(0.01)

ok = cap503 = 0
for i in range(4):
    ip = f"192.0.2.{proc_idx * 10 + i + 1}"
    req = SimpleNamespace(
        url=SimpleNamespace(path="/api/v1/projects"),
        method="GET",
        client=SimpleNamespace(host=ip),
        headers=SimpleNamespace(get=lambda k, d=None: d),
    )
    res = lim.check(req)
    if res is None:
        ok += 1
    else:
        assert res.status_code == 503
        cap503 += 1
eng.dispose()
print(f"{ok},{cap503}")
"""
        backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        flag = tmp_path / "mp_cap.flag"
        env = {**os.environ, "SCS_ENVIRONMENT": "test"}
        p1 = subprocess.Popen(
            [sys.executable, "-c", mp_script, url, str(flag), "1"],
            cwd=backend_dir, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        p2 = subprocess.Popen(
            [sys.executable, "-c", mp_script, url, str(flag), "2"],
            cwd=backend_dir, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            flag.write_text("go", encoding="utf-8")
            o1, e_out1 = p1.communicate(timeout=20)
            o2, e_out2 = p2.communicate(timeout=20)
            assert p1.returncode == 0, e_out1
            assert p2.returncode == 0, e_out2
            ok1, c1 = [int(x) for x in o1.strip().splitlines()[-1].split(",")]
            ok2, c2 = [int(x) for x in o2.strip().splitlines()[-1].split(",")]
            assert ok1 + ok2 == 2
            assert c1 + c2 == 6
            with e1.connect() as conn:
                assert conn.execute(text("SELECT COUNT(DISTINCT client_ip) FROM rate_limit_buckets")).scalar() == 2
        finally:
            for p in (p1, p2):
                if p.poll() is None:
                    p.kill()
    finally:
        e1.dispose()
        e2.dispose()


def test_fail_closed_when_shared_store_unavailable_never_falls_back_unrestricted(
    tmp_path, monkeypatch, caplog
):
    """Store outage or missing table returns HTTP 503 fail-closed without leaking secrets or allowing unrestricted bypass."""
    monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", True)

    # 1. Missing table on an uninitialized DB fails closed (503) rather than silent bypass
    uninit_engine = create_engine(
        f"sqlite:///{(tmp_path / 'no_schema.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    try:
        lim_uninit = SlidingWindowRateLimiter(engine=uninit_engine)
        res_uninit = lim_uninit.check(_make_request(path="/api/v1/projects"))
        assert res_uninit is not None
        assert res_uninit.status_code == 503
        assert json.loads(res_uninit.body)["code"] == "RATE_LIMIT_UNAVAILABLE"
        assert res_uninit.headers.get("Retry-After") == "5"
    finally:
        uninit_engine.dispose()

    # 2. Simulated shared DB outage fails closed (503) with secret-free log; health probes remain exempt
    class _BrokenEngine:
        dialect = SimpleNamespace(name="postgresql")

        def begin(self):
            raise OperationalError(
                "connect failed to postgresql://sentinel:SuperSecretDbPw!@db.internal:5432/sentinel",
                params={},
                orig=RuntimeError("connection refused"),
            )

    caplog.set_level(logging.ERROR)
    lim_broken = SlidingWindowRateLimiter(engine=_BrokenEngine())
    for _ in range(3):
        denied = lim_broken.check(_make_request(path="/api/v1/projects"))
        assert denied is not None
        assert denied.status_code == 503
        body = json.loads(denied.body)
        assert body["code"] == "RATE_LIMIT_UNAVAILABLE"
        assert "SuperSecretDbPw" not in str(denied.body)

    # Health and root probes remain accessible even during store error
    assert lim_broken.check(_make_request(path="/health/live")) is None
    assert lim_broken.check(_make_request(path="/")) is None

    assert "SuperSecretDbPw" not in caplog.text
    assert "OperationalError" in caplog.text

    # 3. End-to-end FastAPI middleware fail-closed verification via TestClient
    def _boom(*args, **kwargs):
        raise OperationalError("SELECT 1", {}, RuntimeError("db down"))

    monkeypatch.setattr(limiter, "_try_consume_slot", _boom)
    client = TestClient(app)
    res_api = client.get("/api/v1/projects")
    assert res_api.status_code == 503
    assert res_api.json()["code"] == "RATE_LIMIT_UNAVAILABLE"
    assert client.get("/health/live").status_code == 200
