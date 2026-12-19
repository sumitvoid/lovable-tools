#!/usr/bin/env python3
"""Fast, multi-threaded Lovable.dev cookie parser and session validator."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

import requests
from requests.adapters import HTTPAdapter

WORKSPACES_URL = "https://api.lovable.dev/user/workspaces"
CREDIT_BALANCE_URL_TEMPLATE = "https://api.lovable.dev/workspaces/{workspace_id}/credit-balance"
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)
LOVABLE_DOMAINS = ("lovable.dev", "gptengineer.app")
BEARER_COOKIE_KEYS = (
    "__session",
    "lovable_session",
    "sb-access-token",
    "firebase_token",
    "access_token",
    "id_token",
)
PLAN_PRIORITY = {
    "lovable_enterprise": 8,
    "lovable_business": 7,
    "lovable_teams": 6,
    "lovable_scale": 5,
    "lovable_pro": 4,
    "lovable_launch": 3,
    "lovable_starter": 2,
    "lovable_free": 1,
}

from proxy_pool import ProxyPool, build_free_proxy_pool  # noqa: E402

_thread_local = threading.local()


@dataclass
class CheckResult:
    """Result of checking a single Lovable cookie source."""

    source: str
    valid: bool
    status: str
    http_status: int | None = None
    email: str | None = None
    name: str | None = None
    plan: str | None = None
    points: float | None = None
    workspace_count: int = 0
    has_session_token: bool = False
    expired_locally: bool = False
    error: str | None = None
    elapsed_ms: int = 0
    details: dict[str, Any] = field(default_factory=dict)


def _get_session(pool_size: int = 32) -> requests.Session:
    """Return a thread-local requests.Session with connection pooling."""
    session = getattr(_thread_local, "session", None)
    if session is None:
        session = requests.Session()
        adapter = HTTPAdapter(pool_connections=pool_size, pool_maxsize=pool_size)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        session.headers.update(
            {
                "User-Agent": DEFAULT_USER_AGENT,
                "Accept": "application/json",
                "Accept-Language": "en-US,en;q=0.9",
                "Referer": "https://lovable.dev/",
                "Origin": "https://lovable.dev",
            }
        )
        _thread_local.session = session
    return session


def _is_lovable_domain(domain: str) -> bool:
    cleaned = domain.strip().lstrip(".").lower()
    if not cleaned:
        return True
    return any(
        cleaned == allowed or cleaned.endswith(f".{allowed}")
        for allowed in LOVABLE_DOMAINS
    )


def _is_session_cookie_name(key: str) -> bool:
    lower = key.lower()
    return (
        key in BEARER_COOKIE_KEYS
        or "session" in lower
        or "auth" in lower
        or lower.startswith("sb-")
        or lower.startswith("firebase")
    )


def _has_session_token(cookies: dict[str, str]) -> bool:
    return any(_is_session_cookie_name(k) for k in cookies)


def _extract_bearer_token(cookies: dict[str, str]) -> str | None:
    for key in BEARER_COOKIE_KEYS:
        val = cookies.get(key)
        if val and val.count(".") == 2:
            return val
    for val in cookies.values():
        if val and val.startswith("eyJ") and val.count(".") == 2:
            return val
    return None


def parse_json_cookies(raw: str) -> tuple[dict[str, str], bool]:
    """Parse cookies from JSON (browser extension list or key-value dict)."""
    data = json.loads(raw)
    cookies: dict[str, str] = {}
    now = time.time()
    expired_session = False

    if isinstance(data, dict):
        for k, v in data.items():
            if isinstance(k, str) and v is not None:
                cookies[k] = str(v)
        return cookies, False

    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            domain = str(item.get("domain", ""))
            if domain and not _is_lovable_domain(domain):
                continue
            name = item.get("name")
            value = item.get("value")
            if not name or value is None:
                continue
            exp = item.get("expirationDate") or item.get("expires")
            if isinstance(exp, (int, float)) and 0 < exp < now:
                if _is_session_cookie_name(str(name)):
                    expired_session = True
            cookies[str(name)] = str(value)
        return cookies, expired_session

    raise ValueError("Unsupported JSON cookie structure.")


def parse_netscape_cookies(raw: str) -> tuple[dict[str, str], bool]:
    """Parse cookies from Netscape HTTP Cookie File format."""
    cookies: dict[str, str] = {}
    now = time.time()
    expired_session = False

    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#HttpOnly_"):
            stripped = stripped[len("#HttpOnly_") :]
        elif stripped.startswith("#"):
            continue

        parts = stripped.split("\t")
        if len(parts) < 7:
            continue

        domain, _flag, _path, _secure, exp_str, name, value = parts[:7]
        if not _is_lovable_domain(domain):
            continue

        try:
            exp = float(exp_str)
        except ValueError:
            exp = 0.0

        if 0 < exp < now and _is_session_cookie_name(name):
            expired_session = True

        cookies[name] = value

    return cookies, expired_session


def parse_header_cookies(raw: str) -> dict[str, str]:
    """Parse cookies from a raw 'Cookie:' header string."""
    text = raw.strip()
    if text.lower().startswith("cookie:"):
        text = text.split(":", 1)[1].strip()

    cookies: dict[str, str] = {}
    for pair in text.split(";"):
        pair = pair.strip()
        if not pair or "=" not in pair:
            continue
        name, value = pair.split("=", 1)
        cookies[name.strip()] = value.strip()
    return cookies


def load_cookies_from_text(raw: str) -> tuple[dict[str, str], bool]:
    """Auto-detect cookie format and return (cookies_dict, expired_locally)."""
    stripped = raw.strip()
    if not stripped:
        raise ValueError("Cookie input is empty.")

    if stripped.startswith("{") or stripped.startswith("["):
        return parse_json_cookies(stripped)

    if "\t" in stripped:
        cookies, expired = parse_netscape_cookies(stripped)
        if cookies:
            return cookies, expired

    cookies = parse_header_cookies(stripped)
    if not cookies:
        raise ValueError("Could not parse any cookies from input.")
    return cookies, False


def load_cookies_from_file(path: Path) -> tuple[dict[str, str], bool]:
    """Read and parse cookies from a file."""
    content = path.read_text(encoding="utf-8", errors="replace")
    return load_cookies_from_text(content)


def normalize_plan_name(raw_plan: str | None) -> str:
    """Normalize Lovable plan identifiers into clean folder names."""
    if not raw_plan:
        return "unknown"
    cleaned = raw_plan.strip().lower()
    mapping = {
        "free": "lovable_free",
        "starter": "lovable_starter",
        "launch": "lovable_launch",
        "scale": "lovable_scale",
        "pro": "lovable_pro",
        "team": "lovable_teams",
        "teams": "lovable_teams",
        "business": "lovable_business",
        "enterprise": "lovable_enterprise",
    }
    if cleaned in mapping:
        return mapping[cleaned]
    slug = re.sub(r"[^a-z0-9]+", "_", cleaned).strip("_")
    if not slug:
        return "unknown"
    return slug if slug.startswith("lovable_") else f"lovable_{slug}"


def categorise_points(points: float | None) -> str:
    """Categorise account points/credits into range folders."""
    if points is None:
        return "unknown"
    if points < 10:
        return "0-10"
    if points < 100:
        return "10-100"
    if points < 200:
        return "100-200"
    if points < 500:
        return "200-500"
    return "500+"


def _extract_numeric_points(obj: dict[str, Any]) -> float | None:
    """Extract credits/points balance from a workspace or balance dict."""
    for key in (
        "total_remaining",
        "available_balance",
        "credits",
        "credit_balance",
        "credits_remaining",
        "remaining_credits",
        "available_credits",
        "credits_left",
        "points",
        "balance",
        "remaining",
        "available",
        "total",
    ):
        val = obj.get(key)
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            return float(val)
        if isinstance(val, dict):
            nested = _extract_numeric_points(val)
            if nested is not None:
                return nested
    return None


def extract_best_plan_and_info(
    payload: Any,
) -> tuple[str, int, str | None, str | None, float | None]:
    """Extract highest-tier plan, workspace count, email, name, and points."""
    workspaces: list[dict[str, Any]] = []
    email: str | None = None
    name: str | None = None
    point_values: list[float] = []

    if isinstance(payload, list):
        workspaces = [w for w in payload if isinstance(w, dict)]
    elif isinstance(payload, dict):
        if isinstance(payload.get("workspaces"), list):
            workspaces = [w for w in payload["workspaces"] if isinstance(w, dict)]
        elif isinstance(payload.get("data"), list):
            workspaces = [w for w in payload["data"] if isinstance(w, dict)]
        elif "plan" in payload or "tier" in payload or "id" in payload:
            workspaces = [payload]
        email = payload.get("email")
        name = payload.get("name")
        top_pts = _extract_numeric_points(payload)
        if top_pts is not None and not workspaces:
            point_values.append(top_pts)

    candidates: list[str] = []
    for ws in workspaces:
        for key in ("plan", "tier", "subscription_tier", "subscription_plan", "plan_type"):
            val = ws.get(key)
            if isinstance(val, str) and val.strip():
                candidates.append(normalize_plan_name(val))
        sub = ws.get("subscription")
        if isinstance(sub, dict):
            for key in ("plan", "tier", "plan_type"):
                val = sub.get(key)
                if isinstance(val, str) and val.strip():
                    candidates.append(normalize_plan_name(val))
            sub_pts = _extract_numeric_points(sub)
            if sub_pts is not None:
                point_values.append(sub_pts)
        ws_pts = _extract_numeric_points(ws)
        if ws_pts is not None:
            point_values.append(ws_pts)
        if not email and isinstance(ws.get("owner_email"), str):
            email = ws.get("owner_email")
        if not name and isinstance(ws.get("name"), str):
            name = ws.get("name")

    best_plan = (
        max(candidates, key=lambda p: PLAN_PRIORITY.get(p, 0))
        if candidates
        else "unknown"
    )
    best_points = max(point_values) if point_values else None
    return best_plan, len(workspaces), email, name, best_points


def _extract_workspace_ids(payload: Any) -> list[str]:
    """Extract workspace IDs from /user/workspaces response."""
    workspaces: list[dict[str, Any]] = []
    if isinstance(payload, list):
        workspaces = [w for w in payload if isinstance(w, dict)]
    elif isinstance(payload, dict):
        if isinstance(payload.get("workspaces"), list):
            workspaces = [w for w in payload["workspaces"] if isinstance(w, dict)]
        elif isinstance(payload.get("data"), list):
            workspaces = [w for w in payload["data"] if isinstance(w, dict)]
        elif "id" in payload:
            workspaces = [payload]

    ids: list[str] = []
    for ws in workspaces:
        ws_id = ws.get("id")
        if isinstance(ws_id, str) and ws_id.strip():
            ids.append(ws_id.strip())
    return ids


def _fetch_workspace_credits(
    session: requests.Session,
    workspace_ids: list[str],
    *,
    cookies: dict[str, str],
    bearer: str | None,
    proxy: str | None,
    timeout: float,
) -> tuple[float | None, str | None]:
    """Query /workspaces/{id}/credit-balance to get total_remaining credits and plan."""
    proxies = {"http": proxy, "https": proxy} if proxy else None
    headers = {"Authorization": f"Bearer {bearer}"} if bearer else {}
    best_points: float | None = None
    best_plan: str | None = None

    for ws_id in workspace_ids[:3]:
        try:
            resp = session.get(
                CREDIT_BALANCE_URL_TEMPLATE.format(workspace_id=ws_id),
                cookies=cookies,
                headers=headers,
                proxies=proxies,
                timeout=(min(5.0, timeout), timeout),
            )
            if resp.status_code != 200:
                continue
            data = resp.json()
            if not isinstance(data, dict):
                continue
            pts = _extract_numeric_points(data)
            if pts is not None and (best_points is None or pts > best_points):
                best_points = pts
            raw_plan = data.get("workspace_plan")
            if isinstance(raw_plan, str) and raw_plan.strip():
                norm = normalize_plan_name(raw_plan)
                if best_plan is None or PLAN_PRIORITY.get(norm, 0) > PLAN_PRIORITY.get(best_plan, 0):
                    best_plan = norm
        except (requests.RequestException, ValueError):
            continue

    return best_points, best_plan


def _request_workspaces(
    session: requests.Session,
    cookies: dict[str, str],
    bearer: str | None,
    proxy: str | None,
    timeout: float,
) -> requests.Response:
    proxies = {"http": proxy, "https": proxy} if proxy else None
    headers = {"Authorization": f"Bearer {bearer}"} if bearer else {}
    return session.get(
        WORKSPACES_URL,
        cookies=cookies,
        headers=headers,
        proxies=proxies,
        timeout=(min(5.0, timeout), timeout),
    )


def check_cookie_session(
    cookies: dict[str, str],
    source: str,
    *,
    timeout: float = 15.0,
    proxy: str | None = None,
    proxy_pool: ProxyPool | None = None,
    expired_locally: bool = False,
    pool_size: int = 32,
) -> CheckResult:
    """Validate Lovable cookies against api.lovable.dev/user/workspaces."""
    start = time.perf_counter()
    has_token = _has_session_token(cookies)
    if not cookies:
        return CheckResult(
            source=source,
            valid=False,
            status="empty",
            has_session_token=False,
            expired_locally=expired_locally,
            error="No Lovable cookies found.",
        )

    if not has_token:
        return CheckResult(
            source=source,
            valid=False,
            status="missing_session_token",
            has_session_token=False,
            expired_locally=expired_locally,
            error="Missing Lovable session/auth cookie (not loginable).",
        )

    session = _get_session(pool_size=pool_size)
    bearer = _extract_bearer_token(cookies)
    active_proxy = proxy or (proxy_pool.get() if proxy_pool else None)

    resp: requests.Response | None = None
    last_exc: requests.RequestException | None = None

    for attempt in range(2):
        try:
            resp = _request_workspaces(session, cookies, bearer, active_proxy, timeout)
            last_exc = None
            if (
                attempt == 0
                and proxy_pool is not None
                and proxy is None
                and resp.status_code in (403, 429)
            ):
                proxy_pool.report_bad(active_proxy)
                active_proxy = proxy_pool.get()
                continue
            break
        except requests.RequestException as exc:
            last_exc = exc
            if attempt == 0 and proxy_pool is not None and proxy is None:
                proxy_pool.report_bad(active_proxy)
                active_proxy = proxy_pool.get()
                continue
            break

    elapsed_ms = int((time.perf_counter() - start) * 1000)
    if last_exc is not None or resp is None:
        return CheckResult(
            source=source,
            valid=False,
            status="network_error",
            has_session_token=has_token,
            expired_locally=expired_locally,
            error=str(last_exc or "Request failed"),
            elapsed_ms=elapsed_ms,
        )

    cf_mitigated = resp.headers.get("cf-mitigated", "").lower() == "challenge"
    if resp.status_code == 403 and (
        cf_mitigated or "just a moment" in resp.text.lower()
    ):
        return CheckResult(
            source=source,
            valid=False,
            status="cloudflare_blocked",
            http_status=resp.status_code,
            has_session_token=has_token,
            expired_locally=expired_locally,
            error="Blocked by Cloudflare challenge.",
            elapsed_ms=elapsed_ms,
        )

    if resp.status_code == 429:
        return CheckResult(
            source=source,
            valid=False,
            status="rate_limited",
            http_status=resp.status_code,
            has_session_token=has_token,
            expired_locally=expired_locally,
            error="Rate limited (HTTP 429).",
            elapsed_ms=elapsed_ms,
        )

    if resp.status_code in (401, 403):
        return CheckResult(
            source=source,
            valid=False,
            status="unauthorized",
            http_status=resp.status_code,
            has_session_token=has_token,
            expired_locally=expired_locally,
            error=f"HTTP {resp.status_code} (expired or invalid session).",
            elapsed_ms=elapsed_ms,
        )

    if resp.status_code != 200:
        return CheckResult(
            source=source,
            valid=False,
            status="unexpected_status",
            http_status=resp.status_code,
            has_session_token=has_token,
            expired_locally=expired_locally,
            error=f"Unexpected HTTP {resp.status_code}.",
            elapsed_ms=elapsed_ms,
        )

    try:
        payload = resp.json()
    except ValueError:
        return CheckResult(
            source=source,
            valid=False,
            status="not_loginable",
            http_status=resp.status_code,
            has_session_token=has_token,
            expired_locally=expired_locally,
            error="Response was not valid JSON.",
            elapsed_ms=elapsed_ms,
        )

    plan, ws_count, email, name, points = extract_best_plan_and_info(payload)
    if ws_count == 0 and not isinstance(payload, (list, dict)):
        return CheckResult(
            source=source,
            valid=False,
            status="not_loginable",
            http_status=resp.status_code,
            has_session_token=has_token,
            expired_locally=expired_locally,
            error="No workspace data returned.",
            elapsed_ms=elapsed_ms,
        )

    if points is None:
        ws_ids = _extract_workspace_ids(payload)
        if ws_ids:
            fetched_pts, fetched_plan = _fetch_workspace_credits(
                session,
                ws_ids,
                cookies=cookies,
                bearer=bearer,
                proxy=active_proxy,
                timeout=timeout,
            )
            if fetched_pts is not None:
                points = fetched_pts
            if plan == "unknown" and fetched_plan:
                plan = fetched_plan
        elapsed_ms = int((time.perf_counter() - start) * 1000)

    return CheckResult(
        source=source,
        valid=True,
        status="valid",
        http_status=resp.status_code,
        email=email,
        name=name,
        plan=plan,
        points=points,
        workspace_count=ws_count,
        has_session_token=has_token,
        expired_locally=expired_locally,
        elapsed_ms=elapsed_ms,
    )


def check_file(
    target: Path,
    *,
    timeout: float = 15.0,
    proxy: str | None = None,
    proxy_pool: ProxyPool | None = None,
    pool_size: int = 32,
) -> CheckResult:
    """Load and check a single cookie file."""
    try:
        if not target.exists():
            return CheckResult(
                source=str(target),
                valid=False,
                status="file_not_found",
                error="File does not exist.",
            )

        try:
            cookies, expired_locally = load_cookies_from_file(target)
        except Exception as exc:
            return CheckResult(
                source=str(target),
                valid=False,
                status="parse_error",
                error=str(exc),
            )

        return check_cookie_session(
            cookies,
            str(target),
            timeout=timeout,
            proxy=proxy,
            proxy_pool=proxy_pool,
            expired_locally=expired_locally,
            pool_size=pool_size,
        )
    except Exception as exc:
        return CheckResult(
            source=str(target),
            valid=False,
            status="unexpected_error",
            error=str(exc),
        )


def check_files_parallel(
    targets: list[Path],
    *,
    workers: int = 16,
    timeout: float = 15.0,
    proxy: str | None = None,
    proxy_pool: ProxyPool | None = None,
    results_dir: Path | None = None,
    on_result: Callable[[CheckResult, int, int], None] | None = None,
) -> list[CheckResult]:
    """Check multiple cookie files concurrently using a bounded thread pool."""
    total = len(targets)
    if total == 0:
        return []

    effective_workers = max(1, min(workers, total))
    max_in_flight = effective_workers * 4
    indexed_results: dict[int, CheckResult] = {}
    completed = 0

    writer = StreamingResultWriter(results_dir) if results_dir is not None else None
    try:
        with ThreadPoolExecutor(max_workers=effective_workers) as executor:
            target_iter = iter(enumerate(targets))
            in_flight: dict[Any, int] = {}

            for _ in range(min(max_in_flight, total)):
                idx, target = next(target_iter)
                fut = executor.submit(
                    check_file,
                    target,
                    timeout=timeout,
                    proxy=proxy,
                    proxy_pool=proxy_pool,
                    pool_size=effective_workers,
                )
                in_flight[fut] = idx

            while in_flight:
                done_futs, _ = wait(in_flight.keys(), return_when=FIRST_COMPLETED)
                for fut in done_futs:
                    idx = in_flight.pop(fut)
                    try:
                        result = fut.result()
                    except Exception as exc:
                        result = CheckResult(
                            source=str(targets[idx]),
                            valid=False,
                            status="unexpected_error",
                            error=str(exc),
                        )
                    indexed_results[idx] = result
                    completed += 1

                    if writer is not None:
                        writer.write(result)
                    if on_result is not None:
                        on_result(result, completed, total)

                    try:
                        next_idx, next_target = next(target_iter)
                        next_fut = executor.submit(
                            check_file,
                            next_target,
                            timeout=timeout,
                            proxy=proxy,
                            proxy_pool=proxy_pool,
                            pool_size=effective_workers,
                        )
                        in_flight[next_fut] = next_idx
                    except StopIteration:
                        pass
    finally:
        if writer is not None:
            writer.close()

    return [indexed_results[i] for i in range(total)]


def collect_targets(paths: list[str]) -> list[Path]:
    """Expand file and directory paths into a sorted list of cookie files."""
    files: list[Path] = []
    for raw_path in paths:
        p = Path(raw_path)
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and not child.name.startswith("."):
                    files.append(child)
        else:
            files.append(p)
    return files


def _unique_dest(directory: Path, filename: str) -> Path:
    candidate = directory / filename
    if not candidate.exists():
        return candidate
    stem = Path(filename).stem
    suffix = Path(filename).suffix
    counter = 1
    while True:
        candidate = directory / f"{stem}_{counter}{suffix}"
        if not candidate.exists():
            return candidate
        counter += 1


class StreamingResultWriter:
    """Thread-safe writer that sorts checked cookies into results/ in real time."""

    def __init__(self, results_dir: Path) -> None:
        self.results_dir = results_dir
        self.active_dir = results_dir / "active"
        self.categorised_dir = results_dir / "categorised"
        self.dead_dir = results_dir / "dead"
        self.active_dir.mkdir(parents=True, exist_ok=True)
        self.categorised_dir.mkdir(parents=True, exist_ok=True)
        self.dead_dir.mkdir(parents=True, exist_ok=True)

        self._lock = threading.Lock()
        self.plan_counts: dict[str, int] = {}
        self.point_counts: dict[str, int] = {}
        self._active_fp = (results_dir / "active_accounts.txt").open(
            "a", encoding="utf-8"
        )
        self._dead_fp = (results_dir / "dead_accounts.txt").open(
            "a", encoding="utf-8"
        )

    def write(self, res: CheckResult) -> None:
        src = Path(res.source)
        is_file = res.source != "<cookie-string>" and src.is_file()

        with self._lock:
            if res.valid:
                plan_folder = normalize_plan_name(res.plan)
                points_bucket = categorise_points(res.points)
                self.plan_counts[plan_folder] = self.plan_counts.get(plan_folder, 0) + 1
                self.point_counts[points_bucket] = self.point_counts.get(points_bucket, 0) + 1

                dest_plan_dir = self.active_dir / plan_folder
                dest_pts_dir = self.categorised_dir / points_bucket
                dest_plan_dir.mkdir(parents=True, exist_ok=True)
                dest_pts_dir.mkdir(parents=True, exist_ok=True)

                if is_file:
                    shutil.copy2(src, _unique_dest(dest_plan_dir, src.name))
                    shutil.copy2(src, _unique_dest(dest_pts_dir, src.name))

                pts_str = f"{res.points:g}" if res.points is not None else "N/A"
                self._active_fp.write(
                    f"{res.source} | plan={plan_folder} | points={pts_str} ({points_bucket}) | workspaces={res.workspace_count} | email={res.email or 'N/A'}\n"
                )
                self._active_fp.flush()
            else:
                if is_file:
                    shutil.copy2(src, _unique_dest(self.dead_dir, src.name))
                self._dead_fp.write(
                    f"{res.source} | status={res.status} | reason={res.error or 'N/A'}\n"
                )
                self._dead_fp.flush()

    def close(self) -> None:
        with self._lock:
            self._active_fp.close()
            self._dead_fp.close()


def save_sorted_results(results: list[CheckResult], results_dir: Path) -> dict[str, int]:
    """Sort checked cookie files into results/active/<plan>/ and results/dead/."""
    writer = StreamingResultWriter(results_dir)
    try:
        for res in results:
            writer.write(res)
        return dict(writer.plan_counts)
    finally:
        writer.close()


def format_human(result: CheckResult) -> str:
    """Format a CheckResult for human-readable terminal output."""
    badge = "[VALID]" if result.valid else "[INVALID]"
    parts = [f"{badge} {result.source} ({result.status})"]
    if result.plan:
        parts.append(f"plan={result.plan}")
    if result.email:
        parts.append(f"email={result.email}")
    if result.error:
        parts.append(f"reason={result.error}")
    return " | ".join(parts)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fast multi-threaded Lovable.dev cookie checker."
    )
    parser.add_argument("paths", nargs="*", help="Cookie file(s) or directory to check.")
    parser.add_argument("-c", "--cookie-string", help="Raw Cookie header string.")
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=16,
        help="Number of concurrent worker threads (default: 16).",
    )
    parser.add_argument("--proxy", help="Optional HTTP/HTTPS/SOCKS proxy URL.")
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Request timeout in seconds (default: 15).",
    )
    parser.add_argument(
        "--json", action="store_true", dest="json_output", help="Print results as JSON."
    )
    parser.add_argument(
        "--results-dir",
        help="Optional directory to sort results into active/<plan>/ and dead/.",
    )
    parser.add_argument(
        "--free-proxies",
        action="store_true",
        help="Fetch and rotate free open-source GitHub proxies.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.paths and not args.cookie_string:
        parser.error("Provide at least one cookie file/directory or --cookie-string.")

    results: list[CheckResult] = []
    proxy_pool = build_free_proxy_pool() if args.free_proxies else None
    results_dir = Path(args.results_dir) if args.results_dir else None

    if args.cookie_string:
        try:
            cookies, expired_locally = load_cookies_from_text(args.cookie_string)
            results.append(
                check_cookie_session(
                    cookies,
                    "<cookie-string>",
                    timeout=args.timeout,
                    proxy=args.proxy,
                    proxy_pool=proxy_pool,
                    expired_locally=expired_locally,
                )
            )
        except Exception as exc:
            results.append(
                CheckResult(
                    source="<cookie-string>",
                    valid=False,
                    status="parse_error",
                    error=str(exc),
                )
            )

    targets = collect_targets(args.paths)
    if targets:
        results.extend(
            check_files_parallel(
                targets,
                workers=args.workers,
                timeout=args.timeout,
                proxy=args.proxy,
                proxy_pool=proxy_pool,
                results_dir=results_dir,
            )
        )

    if results_dir and args.cookie_string and not targets:
        save_sorted_results(results, results_dir)

    if args.json_output:
        print(json.dumps([asdict(r) for r in results], indent=2))
    else:
        for res in results:
            print(format_human(res))

    return 0 if results and all(r.valid for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
