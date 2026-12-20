"""AI Provider abstraction layer.

Integrates NVIDIA NIM (OpenAI-compatible Chat Completions API) as the primary
LLM provider with bounded jittered retries, telemetry tracking, rate/traffic
controls, and a guaranteed deterministic Security Analyst fallback.
"""
import abc
import collections
import email.utils
import hashlib
import json
import logging
import random
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any, Deque, Dict, Optional, Tuple

import httpx

from app.core.config import settings

logger = logging.getLogger(__name__)

_THINK_TAG_RE = re.compile(r"<think>.*?</think>", re.IGNORECASE | re.DOTALL)

# Thread-safe module telemetry & traffic controls for AI runtime status and cost protection
_RUNTIME_LOCK = threading.Lock()
_AI_CALL_TIMESTAMPS: Deque[float] = collections.deque()
_AI_RESPONSE_CACHE: Dict[str, Tuple[float, str, Optional[Dict[str, Any]]]] = {}
_AI_RUNTIME_STATS: Dict[str, Any] = {
    "last_provider": None,
    "last_model": None,
    "last_latency_ms": None,
    "last_usage": None,
    "last_fallback_used": None,
    "last_fallback_reason": None,
    "last_called_at": None,
    "total_nim_calls": 0,
    "total_nim_failures": 0,
    "total_cache_hits": 0,
}


def reset_ai_runtime_controls() -> None:
    """Clear in-memory rate limit and cache buckets (intended for isolated test runs)."""
    with _RUNTIME_LOCK:
        _AI_CALL_TIMESTAMPS.clear()
        _AI_RESPONSE_CACHE.clear()


def record_ai_runtime_outcome(
    *,
    provider: str,
    model: Optional[str],
    fallback_used: bool,
    fallback_reason: Optional[str] = None,
    latency_ms: Optional[float] = None,
    usage: Optional[Dict[str, Any]] = None,
) -> None:
    with _RUNTIME_LOCK:
        _AI_RUNTIME_STATS["last_provider"] = provider
        _AI_RUNTIME_STATS["last_model"] = model
        _AI_RUNTIME_STATS["last_fallback_used"] = bool(fallback_used)
        _AI_RUNTIME_STATS["last_fallback_reason"] = fallback_reason
        if latency_ms is not None:
            _AI_RUNTIME_STATS["last_latency_ms"] = round(float(latency_ms), 2)
        if usage is not None:
            _AI_RUNTIME_STATS["last_usage"] = dict(usage)
        _AI_RUNTIME_STATS["last_called_at"] = datetime.now(timezone.utc).isoformat()


def get_ai_runtime_status() -> Dict[str, Any]:
    """Return safe, secret-free runtime status for the AI analyst subsystem."""
    nim = NVIDIANIMProvider()
    nim_ready = bool(settings.ENABLE_LLM) and nim.is_available()
    with _RUNTIME_LOCK:
        stats = dict(_AI_RUNTIME_STATS)
    return {
        "active_provider": "nvidia-nim" if nim_ready else "deterministic-security-analyst",
        "provider": nim.name if nim_ready else "deterministic-security-analyst",
        "model": nim.model if nim_ready else None,
        "nim_configured": nim_ready,
        "base_url": nim.base_url if nim_ready else None,
        "timeout_seconds": nim.timeout_seconds if nim_ready else None,
        "max_tokens": int(getattr(settings, "AI_MAX_TOKENS", 2048)),
        "rate_limit_per_minute": int(getattr(settings, "AI_MAX_REQUESTS_PER_MINUTE", 60)),
        "fallback_active": (not nim_ready) or bool(stats.get("last_fallback_used")),
        "last_fallback_reason": stats.get("last_fallback_reason"),
        "last_latency_ms": stats.get("last_latency_ms"),
        "last_usage": stats.get("last_usage"),
        "last_called_at": stats.get("last_called_at"),
        "total_nim_calls": stats.get("total_nim_calls", 0),
        "total_nim_failures": stats.get("total_nim_failures", 0),
        "total_cache_hits": stats.get("total_cache_hits", 0),
        "privacy_notice": (
            "External LLM trial endpoints may log prompts and completions under provider trial terms. "
            "Never include credentials or proprietary source code; Sentinel sends normalized evidence summaries only."
        ),
    }


def _strip_thinking_tags(content: str) -> str:
    """Remove any model <think>...</think> preamble if returned."""
    if not content:
        return ""
    cleaned = _THINK_TAG_RE.sub("", content)
    return cleaned.strip()


def _parse_retry_after_seconds(raw_header: Optional[str]) -> Optional[float]:
    """Parse numeric seconds or HTTP-date Retry-After headers safely."""
    if not raw_header:
        return None
    val = raw_header.strip()
    try:
        secs = float(val)
        return max(0.0, secs)
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(val)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt - datetime.now(timezone.utc)).total_seconds()
        return max(0.0, delta)
    except Exception:
        return None


class AIProvider(abc.ABC):
    """Abstract base class for all AI providers."""

    @property
    @abc.abstractmethod
    def name(self) -> str:
        """Provider identifier."""
        pass

    @abc.abstractmethod
    def is_available(self) -> bool:
        """Check locally whether provider configuration is ready."""
        pass

    @abc.abstractmethod
    def generate(
        self,
        prompt: str,
        system_prompt: str,
        expect_json: bool = True,
        deep_reasoning: bool = False,
        use_cache: bool = True,
    ) -> Optional[str]:
        """Generate response given a system prompt and user prompt."""
        pass


class NVIDIANIMProvider(AIProvider):
    """NVIDIA NIM OpenAI-compatible Chat Completions provider."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        timeout_seconds: Optional[float] = None,
        max_tokens: Optional[int] = None,
        max_retries: int = 2,
        retry_backoff_seconds: float = 0.25,
    ):
        raw_key = api_key if api_key is not None else settings.NVIDIA_NIM_API_KEY
        self.api_key: Optional[str] = raw_key.strip() if isinstance(raw_key, str) and raw_key.strip() else None

        raw_url = (base_url if base_url is not None else settings.NVIDIA_NIM_BASE_URL) or "https://integrate.api.nvidia.com/v1"
        self.base_url: str = _validate_ai_base_url(raw_url.strip().rstrip("/"))

        raw_model = (model if model is not None else settings.NVIDIA_NIM_MODEL) or "nvidia/nemotron-3.5-lightning-30b-a3b"
        self.model: str = raw_model.strip()

        raw_timeout = timeout_seconds if timeout_seconds is not None else settings.NVIDIA_NIM_TIMEOUT_SECONDS
        try:
            parsed_timeout = float(raw_timeout)
        except (TypeError, ValueError):
            parsed_timeout = 90.0
        self.timeout_seconds: float = parsed_timeout if parsed_timeout > 0 else 90.0

        cfg_max_tokens = max_tokens if max_tokens is not None else getattr(settings, "AI_MAX_TOKENS", 2048)
        self.max_tokens: int = max(1, min(int(cfg_max_tokens), 32768))
        self.max_retries: int = max(0, min(int(max_retries), 3))
        self.retry_backoff_seconds: float = max(0.0, float(retry_backoff_seconds))

        self.last_error_code: Optional[str] = None
        self.last_error_message: Optional[str] = None
        self.last_latency_ms: Optional[float] = None
        self.last_usage: Optional[Dict[str, Any]] = None
        self.last_finish_reason: Optional[str] = None
        self.last_cache_hit: bool = False

    def __repr__(self) -> str:
        return (
            f"NVIDIANIMProvider(base_url={self.base_url!r}, model={self.model!r}, "
            f"configured={bool(self.api_key)})"
        )

    @property
    def name(self) -> str:
        return f"nvidia-nim/{self.model}"

    @property
    def completions_url(self) -> str:
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        return f"{self.base_url}/chat/completions"

    def is_available(self) -> bool:
        """Verify locally that API key, base URL, and model are configured (no network call)."""
        return bool(self.api_key and self.base_url and self.model)

    def _build_payload(
        self,
        prompt: str,
        system_prompt: str,
        *,
        expect_json: bool = True,
        deep_reasoning: bool = False,
        include_response_format: bool = True,
        include_thinking_toggle: bool = True,
    ) -> Dict[str, Any]:
        """Construct OpenAI-compatible NIM payload using model-documented sampling params."""
        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt},
            ],
            "temperature": 1.0,
            "top_p": 0.95,
            "max_tokens": self.max_tokens,
            "stream": False,
        }
        if include_thinking_toggle and "nemotron" in self.model.lower():
            payload["chat_template_kwargs"] = {"enable_thinking": bool(deep_reasoning)}
        if expect_json and include_response_format:
            payload["response_format"] = {"type": "json_object"}
        return payload

    def _parse_completion_response(self, res: httpx.Response) -> Optional[str]:
        """Validate and extract choices[0].message.content plus usage telemetry from 200 NIM JSON response."""
        max_bytes = int(getattr(settings, "INTELLIGENCE_MAX_RESPONSE_BYTES", 25 * 1024 * 1024))
        if res.content and len(res.content) > max_bytes:
            self.last_error_code = "response_too_large"
            self.last_error_message = "NVIDIA NIM response exceeded safe size limit."
            return None

        try:
            data = res.json()
        except (ValueError, json.JSONDecodeError):
            self.last_error_code = "malformed_response"
            self.last_error_message = "NVIDIA NIM returned invalid JSON in HTTP response."
            logger.warning("NVIDIA NIM returned malformed JSON body; falling back to deterministic analyst.")
            return None

        if not isinstance(data, dict):
            self.last_error_code = "malformed_response"
            self.last_error_message = "NVIDIA NIM returned non-object JSON payload."
            logger.warning("NVIDIA NIM returned non-object payload; falling back to deterministic analyst.")
            return None

        usage = data.get("usage")
        if isinstance(usage, dict):
            self.last_usage = {
                "prompt_tokens": usage.get("prompt_tokens"),
                "completion_tokens": usage.get("completion_tokens"),
                "total_tokens": usage.get("total_tokens"),
            }

        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            self.last_error_code = "empty_response"
            self.last_error_message = "NVIDIA NIM response did not include any completion choices."
            logger.warning("NVIDIA NIM returned empty choices; falling back to deterministic analyst.")
            return None

        first_choice = choices[0]
        if not isinstance(first_choice, dict):
            self.last_error_code = "malformed_response"
            self.last_error_message = "NVIDIA NIM choice entry has invalid structure."
            return None

        self.last_finish_reason = first_choice.get("finish_reason")
        message = first_choice.get("message")
        if not isinstance(message, dict):
            self.last_error_code = "malformed_response"
            self.last_error_message = "NVIDIA NIM completion choice missing message object."
            return None

        content = message.get("content")
        if not isinstance(content, str):
            self.last_error_code = "empty_response"
            self.last_error_message = "NVIDIA NIM message content was empty or non-text."
            logger.warning("NVIDIA NIM message content missing; falling back to deterministic analyst.")
            return None

        cleaned = _strip_thinking_tags(content)
        if not cleaned:
            self.last_error_code = "empty_response"
            self.last_error_message = "NVIDIA NIM returned blank completion text."
            logger.warning("NVIDIA NIM returned blank completion text; falling back to deterministic analyst.")
            return None

        return cleaned

    def _sleep_backoff(self, attempt: int, retry_after: Optional[str] = None) -> bool:
        """Sleep with jittered exponential backoff or Retry-After; return False if wait exceeds threshold."""
        parsed_ra = _parse_retry_after_seconds(retry_after)
        if parsed_ra is not None and parsed_ra > 10.0:
            logger.warning("NVIDIA NIM Retry-After (%ss) exceeds interactive threshold; failing over.", parsed_ra)
            return False

        if self.retry_backoff_seconds <= 0 and (parsed_ra is None or parsed_ra <= 0):
            return True

        jitter = random.uniform(0.75, 1.25)
        delay = (self.retry_backoff_seconds * (2 ** attempt)) * jitter
        if parsed_ra is not None:
            delay = max(delay, min(parsed_ra, 5.0))
        if delay > 0:
            time.sleep(min(delay, 5.0))
        return True

    def _consume_rate_budget(self) -> bool:
        limit = int(getattr(settings, "AI_MAX_REQUESTS_PER_MINUTE", 60))
        if limit <= 0:
            return True
        now = time.monotonic()
        with _RUNTIME_LOCK:
            while _AI_CALL_TIMESTAMPS and (now - _AI_CALL_TIMESTAMPS[0]) >= 60.0:
                _AI_CALL_TIMESTAMPS.popleft()
            if len(_AI_CALL_TIMESTAMPS) >= limit:
                return False
            _AI_CALL_TIMESTAMPS.append(now)
            return True

    def generate(
        self,
        prompt: str,
        system_prompt: str,
        expect_json: bool = True,
        deep_reasoning: bool = False,
        use_cache: bool = True,
    ) -> Optional[str]:
        """Invoke NVIDIA NIM /chat/completions synchronously with bounded jittered retries & telemetry."""
        self.last_error_code = None
        self.last_error_message = None
        self.last_latency_ms = None
        self.last_usage = None
        self.last_finish_reason = None
        self.last_cache_hit = False

        if not self.is_available():
            self.last_error_code = "not_configured"
            self.last_error_message = "NVIDIA NIM API key is not configured."
            return None

        cache_key = hashlib.sha256(
            f"{self.base_url}|{self.model}|{expect_json}|{deep_reasoning}|{system_prompt}|{prompt}".encode("utf-8")
        ).hexdigest()

        if use_cache:
            now_mono = time.monotonic()
            with _RUNTIME_LOCK:
                cached = _AI_RESPONSE_CACHE.get(cache_key)
                if cached and (now_mono - cached[0]) <= 120.0:
                    self.last_cache_hit = True
                    self.last_latency_ms = 0.0
                    self.last_usage = cached[2]
                    _AI_RUNTIME_STATS["total_cache_hits"] = _AI_RUNTIME_STATS.get("total_cache_hits", 0) + 1
                    return cached[1]

        if not self._consume_rate_budget():
            self.last_error_code = "rate_limited_local"
            self.last_error_message = "AI request budget exceeded (SCS_AI_MAX_REQUESTS_PER_MINUTE); using deterministic fallback."
            logger.warning("Local AI request rate limit exceeded; skipping remote NIM call.")
            return None

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        timeout = httpx.Timeout(self.timeout_seconds, connect=min(10.0, self.timeout_seconds))

        include_response_format = bool(expect_json)
        include_thinking_toggle = True
        compat_downgraded = False
        started = time.perf_counter()

        with _RUNTIME_LOCK:
            _AI_RUNTIME_STATS["total_nim_calls"] = _AI_RUNTIME_STATS.get("total_nim_calls", 0) + 1

        for attempt in range(self.max_retries + 1):
            payload = self._build_payload(
                prompt,
                system_prompt,
                expect_json=expect_json,
                deep_reasoning=deep_reasoning,
                include_response_format=include_response_format,
                include_thinking_toggle=include_thinking_toggle,
            )
            try:
                with httpx.Client(timeout=timeout) as client:
                    res = client.post(self.completions_url, json=payload, headers=headers)
            except httpx.TimeoutException:
                self.last_error_code = "timeout"
                self.last_error_message = f"NVIDIA NIM request timed out after {self.timeout_seconds}s."
                if attempt < self.max_retries:
                    logger.warning(
                        "NVIDIA NIM request timed out (attempt %d/%d); retrying.",
                        attempt + 1,
                        self.max_retries + 1,
                    )
                    self._sleep_backoff(attempt)
                    continue
                self.last_latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
                with _RUNTIME_LOCK:
                    _AI_RUNTIME_STATS["total_nim_failures"] = _AI_RUNTIME_STATS.get("total_nim_failures", 0) + 1
                logger.warning("NVIDIA NIM request timed out after retries; falling back to deterministic analyst.")
                return None
            except httpx.RequestError as exc:
                self.last_error_code = "network_error"
                self.last_error_message = f"NVIDIA NIM network error ({type(exc).__name__})."
                if attempt < self.max_retries:
                    logger.warning(
                        "NVIDIA NIM network error %s (attempt %d/%d); retrying.",
                        type(exc).__name__,
                        attempt + 1,
                        self.max_retries + 1,
                    )
                    self._sleep_backoff(attempt)
                    continue
                self.last_latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
                with _RUNTIME_LOCK:
                    _AI_RUNTIME_STATS["total_nim_failures"] = _AI_RUNTIME_STATS.get("total_nim_failures", 0) + 1
                logger.warning(
                    "NVIDIA NIM network error (%s) after retries; falling back to deterministic analyst.",
                    type(exc).__name__,
                )
                return None
            except Exception as exc:
                self.last_error_code = "unexpected_error"
                self.last_error_message = f"NVIDIA NIM invocation failed ({type(exc).__name__})."
                self.last_latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
                with _RUNTIME_LOCK:
                    _AI_RUNTIME_STATS["total_nim_failures"] = _AI_RUNTIME_STATS.get("total_nim_failures", 0) + 1
                logger.warning(
                    "NVIDIA NIM invocation failed (%s); falling back to deterministic analyst.",
                    type(exc).__name__,
                )
                return None

            status = res.status_code
            if status == 200:
                self.last_latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
                parsed_text = self._parse_completion_response(res)
                if parsed_text and use_cache:
                    with _RUNTIME_LOCK:
                        if len(_AI_RESPONSE_CACHE) >= 64:
                            _AI_RESPONSE_CACHE.pop(next(iter(_AI_RESPONSE_CACHE)))
                        _AI_RESPONSE_CACHE[cache_key] = (time.monotonic(), parsed_text, self.last_usage)
                elif not parsed_text:
                    with _RUNTIME_LOCK:
                        _AI_RUNTIME_STATS["total_nim_failures"] = _AI_RUNTIME_STATS.get("total_nim_failures", 0) + 1
                return parsed_text

            if status in (401, 403):
                self.last_latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
                self.last_error_code = f"http_{status}"
                self.last_error_message = (
                    "NVIDIA NIM rejected credentials (HTTP 401)."
                    if status == 401
                    else "NVIDIA NIM access forbidden for configured model/key (HTTP 403)."
                )
                with _RUNTIME_LOCK:
                    _AI_RUNTIME_STATS["total_nim_failures"] = _AI_RUNTIME_STATS.get("total_nim_failures", 0) + 1
                logger.warning(
                    "NVIDIA NIM authorization failure (HTTP %d); falling back to deterministic analyst.",
                    status,
                )
                return None

            if status in (400, 422) and not compat_downgraded and (include_response_format or include_thinking_toggle):
                err_text = (res.text or "").lower()
                if any(tok in err_text for tok in ("response_format", "chat_template_kwargs", "extra_forbidden", "additional properties")):
                    compat_downgraded = True
                    if "response_format" in err_text:
                        include_response_format = False
                    elif "chat_template_kwargs" in err_text:
                        include_thinking_toggle = False
                    else:
                        include_response_format = False
                        include_thinking_toggle = False
                    logger.info(
                        "NVIDIA NIM rejected optional request field (HTTP %d); retrying with compatible payload.",
                        status,
                    )
                    try:
                        compat_payload = self._build_payload(
                            prompt,
                            system_prompt,
                            expect_json=expect_json,
                            deep_reasoning=deep_reasoning,
                            include_response_format=include_response_format,
                            include_thinking_toggle=include_thinking_toggle,
                        )
                        with httpx.Client(timeout=timeout) as client:
                            compat_res = client.post(self.completions_url, json=compat_payload, headers=headers)
                        if compat_res.status_code == 200:
                            self.last_latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
                            parsed_text = self._parse_completion_response(compat_res)
                            if parsed_text and use_cache:
                                with _RUNTIME_LOCK:
                                    if len(_AI_RESPONSE_CACHE) >= 64:
                                        _AI_RESPONSE_CACHE.pop(next(iter(_AI_RESPONSE_CACHE)))
                                    _AI_RESPONSE_CACHE[cache_key] = (time.monotonic(), parsed_text, self.last_usage)
                            return parsed_text
                        status = compat_res.status_code
                        res = compat_res
                    except httpx.RequestError:
                        self.last_latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
                        self.last_error_code = "network_error"
                        self.last_error_message = "NVIDIA NIM network error during compatible retry."
                        with _RUNTIME_LOCK:
                            _AI_RUNTIME_STATS["total_nim_failures"] = _AI_RUNTIME_STATS.get("total_nim_failures", 0) + 1
                        return None

            if status == 429 or 500 <= status < 600:
                self.last_error_code = f"http_{status}"
                self.last_error_message = (
                    "NVIDIA NIM rate limit exceeded (HTTP 429)."
                    if status == 429
                    else f"NVIDIA NIM server error (HTTP {status})."
                )
                if attempt < self.max_retries:
                    logger.warning(
                        "NVIDIA NIM transient HTTP %d (attempt %d/%d); retrying.",
                        status,
                        attempt + 1,
                        self.max_retries + 1,
                    )
                    if self._sleep_backoff(attempt, retry_after=res.headers.get("Retry-After")):
                        continue
                self.last_latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
                with _RUNTIME_LOCK:
                    _AI_RUNTIME_STATS["total_nim_failures"] = _AI_RUNTIME_STATS.get("total_nim_failures", 0) + 1
                logger.warning(
                    "NVIDIA NIM unavailable after retries (HTTP %d); falling back to deterministic analyst.",
                    status,
                )
                return None

            self.last_latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
            self.last_error_code = f"http_{status}"
            self.last_error_message = f"NVIDIA NIM rejected request (HTTP {status})."
            with _RUNTIME_LOCK:
                _AI_RUNTIME_STATS["total_nim_failures"] = _AI_RUNTIME_STATS.get("total_nim_failures", 0) + 1
            logger.warning(
                "NVIDIA NIM request failed (HTTP %d); falling back to deterministic analyst.",
                status,
            )
            return None

        return None


class DeterministicAnalystProvider(AIProvider):
    """Guaranteed deterministic analyst provider.

    Always available, never hallucinates, mathematically grounded in backend evidence.
    """

    @property
    def name(self) -> str:
        return "deterministic-security-analyst"

    def is_available(self) -> bool:
        return True

    def generate(
        self,
        prompt: str,
        system_prompt: str,
        expect_json: bool = True,
        deep_reasoning: bool = False,
        use_cache: bool = True,
    ) -> Optional[str]:
        return None


def _validate_ai_base_url(url: str) -> str:
    """Validate NVIDIA NIM base URL against SSRF / metadata targets (ISS-44)."""
    import ipaddress
    from urllib.parse import urlparse

    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("Invalid NVIDIA NIM base URL: missing hostname")
    is_prod = (settings.ENVIRONMENT or "").lower() == "production"
    if scheme != "https":
        if is_prod or not (scheme == "http" and host in ("localhost", "127.0.0.1")):
            raise ValueError("NVIDIA NIM base URL must use HTTPS.")
    if host in ("metadata.google.internal", "169.254.169.254"):
        raise ValueError("NVIDIA NIM base URL cannot target metadata endpoints.")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_link_local or ip.is_multicast or (is_prod and (ip.is_private or ip.is_loopback)):
            raise ValueError("NVIDIA NIM base URL cannot target private or link-local addresses.")
    except ValueError as exc:
        if "cannot target" in str(exc):
            raise
    return url


def get_ai_provider() -> AIProvider:
    """Retrieve active AI provider: NVIDIA NIM ONLY when ENABLE_LLM=True and configured, else deterministic fallback."""
    if not settings.ENABLE_LLM:
        return DeterministicAnalystProvider()
    nim = NVIDIANIMProvider()
    if nim.is_available():
        return nim
    return DeterministicAnalystProvider()
