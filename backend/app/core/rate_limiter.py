"""Thread-safe sliding window rate limiter with trusted proxy handling & bounded memory."""
import threading
import time
from collections import defaultdict
from typing import Dict, List, Optional

from fastapi import Request, status
from fastapi.responses import JSONResponse

from app.core.config import settings
from app.core.security import get_client_ip


class SlidingWindowRateLimiter:
    """Thread-safe sliding window rate limiter for FastAPI requests."""

    def __init__(self):
        self._lock = threading.Lock()
        self._requests: Dict[str, List[float]] = defaultdict(list)
        self._scan_requests: Dict[str, List[float]] = defaultdict(list)

    def _prune_stale_clients(self, cutoff: float) -> None:
        """Evict inactive client entries to bound memory usage."""
        max_clients = settings.RATE_LIMIT_MAX_TRACKED_CLIENTS
        for store in (self._requests, self._scan_requests):
            if len(store) > max_clients:
                stale_keys = [
                    ip for ip, ts in store.items() if not ts or ts[-1] <= cutoff
                ]
                for ip in stale_keys:
                    del store[ip]
                # If still over limit (active attack from many IPs), drop oldest half
                if len(store) > max_clients:
                    ordered = sorted(store.items(), key=lambda kv: kv[1][-1] if kv[1] else 0.0)
                    for ip, _ in ordered[: len(store) // 2]:
                        del store[ip]

    def check(self, request: Request) -> Optional[JSONResponse]:
        """Check if request is within allowed limits. Returns 429 JSONResponse if exceeded, else None."""
        if not settings.ENABLE_RATE_LIMITING:
            return None

        path = request.url.path
        if path.startswith("/health") or path == "/":
            return None

        client_ip = get_client_ip(request)
        now = time.time()
        window_size = 60.0
        cutoff = now - window_size

        with self._lock:
            self._prune_stale_clients(cutoff)

            timestamps = [t for t in self._requests[client_ip] if t > cutoff]
            self._requests[client_ip] = timestamps

            if len(timestamps) >= settings.RATE_LIMIT_PER_MINUTE:
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={
                        "code": "RATE_LIMIT_EXCEEDED",
                        "message": f"Rate limit exceeded. Maximum {settings.RATE_LIMIT_PER_MINUTE} requests per minute.",
                    },
                    headers={"Retry-After": "60"},
                )

            self._requests[client_ip].append(now)

            if request.method == "POST" and "/scans" in path:
                scan_timestamps = [t for t in self._scan_requests[client_ip] if t > cutoff]
                self._scan_requests[client_ip] = scan_timestamps

                if len(scan_timestamps) >= settings.SCAN_RATE_LIMIT_PER_MINUTE:
                    return JSONResponse(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        content={
                            "code": "SCAN_RATE_LIMIT_EXCEEDED",
                            "message": f"Scan creation limit exceeded. Maximum {settings.SCAN_RATE_LIMIT_PER_MINUTE} scans per minute.",
                        },
                        headers={"Retry-After": "60"},
                    )

                self._scan_requests[client_ip].append(now)

        return None

    def reset(self) -> None:
        """Reset all rate limiter states (useful for testing)."""
        with self._lock:
            self._requests.clear()
            self._scan_requests.clear()


limiter = SlidingWindowRateLimiter()
