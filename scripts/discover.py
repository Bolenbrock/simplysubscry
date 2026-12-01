#!/usr/bin/env python3
"""Discover candidate VLESS Reality subscription URLs with TTL state tracking."""

from __future__ import annotations

import base64
import email.utils
import hashlib
import html
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT_FILE = ROOT / "discovered_sources.txt"
STATE_FILE = ROOT / "discovered_state.json"
DIRECT_NODES_FILE = ROOT / "public" / "tg_nodes.txt"

TOKEN = (os.getenv("SEARCH_TOKEN") or os.getenv("GITHUB_TOKEN") or "").strip()
OWN_REPO = os.getenv("GITHUB_REPOSITORY", "").strip().lower()
MAX_CANDIDATE_URLS = int(os.getenv("MAX_DISCOVER_URLS", "100"))
MAX_TRANSIENT_FAILS = 3
STATE_TTL_SECONDS = 30 * 24 * 3600  # 30 дней

GITHUB_QUERIES = [
    '"vless://" "security=reality" "pbk=" extension:txt',
    '"vless://" "reality" "yandex" extension:txt',
    '"vless://" "reality" "vk.com" extension:txt',
]

TELEGRAM_CHANNELS = [
    ch.strip().lstrip("@")
    for ch in os.getenv("TELEGRAM_CHANNELS", "zieng2").split(",")
    if ch.strip()
]

POST_SPLIT_RE = re.compile(r'class="tgme_widget_message_wrap')
POST_ID_RE = re.compile(r'data-post="[^"/]+/(\d+)"')
HREF_RE = re.compile(r"""href=["'](https?://[^"']+)["']""", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
VLESS_RE = re.compile(r"vless://[^\s\"'<>)\]]+")
PBK_RE = re.compile(r"^[A-Za-z0-9_-]{32,64}=*$")

ALLOWED_DOMAINS = (
    "raw.githubusercontent.com",
    "github.com",
    "clck.ly",
    "gitlab.com",
    "codeberg.org",
)


def natural_sort_key(text: str) -> list[int | str]:
    return [int(p) if p.isdigit() else p.lower() for p in re.split(r"(\d+)", text)]


def is_allowed_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False
        host = (parsed.hostname or "").lower()
        return any(host == d or host.endswith(f".{d}") for d in ALLOWED_DOMAINS)
    except Exception:
        return False


def is_valid_reality_vless(uri: str) -> bool:
    try:
        u = urllib.parse.urlsplit(uri)
        if u.scheme != "vless" or not u.hostname or not u.port or not u.username:
            return False
        uuid.UUID(u.username)
        q = urllib.parse.parse_qs(u.query)
        sec = q.get("security", [""])[0].lower()
        pbk = q.get("pbk", [""])[0] or q.get("publicKey", [""])[0]
        return sec == "reality" and bool(PBK_RE.fullmatch(pbk))
    except Exception:
        return False


def parse_retry_after(value: str | None) -> int | None:
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return min(int(value), 60)
    try:
        dt = email.utils.parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = int((dt - datetime.now(timezone.utc)).total_seconds())
        return max(1, min(delta, 60))
    except Exception:
        return None


def http_get(
    url: str,
    headers: dict[str, str] | None = None,
    timeout: int = 12,
) -> tuple[str | None, dict[str, str], int, str]:
    req_headers = {"User-Agent": "AutoVPN-Discover/2.5"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            final_url = resp.geturl()
            body = resp.read(2 * 1024 * 1024).decode("utf-8", errors="ignore")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return body, resp_headers, resp.status, final_url
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            return None, resp_headers, 304, url
        raise


def normalize_url(url: str) -> str:
    url = url.strip().rstrip(".,;)")
    m = re.match(r"^https?://github\.com/([^/]+/[^/]+)/blob/[^/]+/(.+)$", url)
    if m:
        repo, path = m.groups()
        return f"https://raw.githubusercontent.com/{repo}/HEAD/{path}"
    return url


def decode_maybe_base64(text: str) -> str:
    if "vless://" in text:
        return text
    compact = re.sub(r"\s+", "", text)
    if not compact or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        return text
    padded = compact + "=" * (-len(compact) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(padded).decode("utf-8", errors="ignore")
            if "vless://" in decoded:
                return decoded
        except Exception:
            continue
    return text


def check_subscription(url: str, prev: dict | None, now_ts: int) -> tuple[bool, dict, str]:
    """Проверяет URL с учётом редиректов, ETag/SHA-256 и временных сетевых сбоев."""
    headers: dict[str, str] = {}
    if prev and prev.get("etag"):
        headers["If-None-Match"] = prev["etag"]

    try:
        raw, resp_headers, status, final_url = http_get(url, headers=headers, timeout=8)
        if status == 304 and prev:
            st = {**prev, "fail_count": 0, "last_seen": now_ts}
            return bool(st.get("valid")), st, "SKIP (304)"

        if not is_allowed_url(final_url):
            return False, {"valid": False, "fail_count": 0, "last_seen": now_ts}, "BAD_REDIRECT"

        if raw is None:
            return False, {"valid": False, "fail_count": 0, "last_seen": now_ts}, "EMPTY"

        ctype = resp_headers.get("content-type", "").lower()
        if "text/html" in ctype or ctype.startswith(("image/", "video/", "audio/")):
            return False, {"valid": False, "fail_count": 0, "last_seen": now_ts}, "HTML/BIN"

        body_hash = hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:16]
        etag = resp_headers.get("etag", "")

        if prev and prev.get("sha256") == body_hash:
            st = {
                "etag": etag or prev.get("etag", ""),
                "sha256": body_hash,
                "valid": bool(prev.get("valid")),
                "fail_count": 0,
                "last_seen": now_ts,
            }
            return bool(st["valid"]), st, "SKIP (unchanged)"

        text = decode_maybe_base64(raw.strip())
        valid = any(
            line.strip().startswith("vless://") and is_valid_reality_vless(line.strip())
            for line in text.splitlines()
        )
        st = {"etag": etag, "sha256": body_hash, "valid": valid, "fail_count": 0, "last_seen": now_ts}
        return valid, st, "OK" if valid else "NO_REALITY"

    except urllib.error.HTTPError as exc:
        if exc.code in (404, 410):
            return False, {"valid": False, "fail_count": MAX_TRANSIENT_FAILS, "last_seen": now_ts}, f"DEAD ({exc.code})"
        fails = (prev.get("fail_count", 0) if prev else 0) + 1
        keep = bool(prev and prev.get("valid") and fails < MAX_TRANSIENT_FAILS)
        st = {**(prev or {}), "valid": keep, "fail_count": fails, "last_seen": now_ts}
        return keep, st, f"KEEP (HTTP {exc.code}, {fails}/{MAX_TRANSIENT_FAILS})" if keep else f"ERR (HTTP {exc.code})"

    except Exception as exc:
        fails = (prev.get("fail_count", 0) if prev else 0) + 1
        keep = bool(prev and prev.get("valid") and fails < MAX_TRANSIENT_FAILS)
        st = {**(prev or {}), "valid": keep, "fail_count": fails, "last_seen": now_ts}
        return keep, st, f"KEEP (net err, {fails}/{MAX_TRANSIENT_FAILS})" if keep else f"ERR ({exc})"


def search_github() -> set[str]:
    """Ищет файлы на GitHub и выбирает 1 файл на репозиторий (эвристика по натуральной сортировке имени)."""
    if not TOKEN:
        print("[github] SEARCH_TOKEN/GITHUB_TOKEN не задан, пропускаем поиск по GitHub API")
        return set()

    repo_paths: dict[str, list[str]] = {}
    headers = {
        "Authorization": f"Bearer {TOKEN}",
        "Accept": "application/vnd.github+json",
    }

    for q in GITHUB_QUERIES:
        api_url = f"https://api.github.com/search/code?q={urllib.parse.quote(q)}&per_page=30"
        for attempt in range(2):
            try:
                body, resp_headers, _, _ = http_get(api_url, headers=headers, timeout=15)
                data = json.loads(body or "{}")
                items = data.get("items", [])
                for item in items:
                    full_name = item.get("repository", {}).get("full_name", "")
                    path = item.get("path", "")
                    if not full_name or not path:
                        continue
                    if OWN_REPO and full_name.lower() == OWN_REPO:
                        continue
                    repo_paths.setdefault(full_name, []).append(path)
                print(f"[github] '{q[:32]}...' -> файлов: {len(items)}")

                if resp_headers.get("x-ratelimit-remaining") == "0":
                    print("[github] достигнут rate limit, останавливаем дальнейшие запросы")
                    break
                time.sleep(6)
                break
            except urllib.error.HTTPError as exc:
                retry_hdr = exc.headers.get("Retry-After") if exc.headers else None
                wait = parse_retry_after(retry_hdr)
                if exc.code in (403, 429) and wait and attempt == 0:
                    print(f"[github] HTTP {exc.code}, ждём {wait}s по Retry-After...")
                    time.sleep(wait)
                    continue
                print(f"[github] HTTP {exc.code}: {exc.reason}")
                break
            except Exception as exc:
                print(f"[github] ошибка: {exc}")
                break

    selected_per_repo: set[str] = set()
    for full_name, paths in repo_paths.items():
        chosen_path = sorted(set(paths), key=natural_sort_key)[-1]
        selected_per_repo.add(f"https://raw.githubusercontent.com/{full_name}/HEAD/{chosen_path}")

    print(f"[github] уникальных репозиториев: {len(selected_per_repo)} (по 1 файлу с каждого)")
    return selected_per_repo


def parse_telegram_channels() -> tuple[set[str], set[str]]:
    """Сортирует посты по числовому data-post ID и берёт ссылку из самого свежего поста."""
    latest_urls: set[str] = set()
    all_vless: set[str] = set()

    for channel in TELEGRAM_CHANNELS:
        ch_vless: set[str] = set()
        post_links: list[tuple[int, str]] = []
        try:
            raw_html, _, _, _ = http_get(f"https://t.me/s/{channel}", timeout=15)
            if not raw_html:
                continue

            posts = POST_SPLIT_RE.split(raw_html)[1:]
            for idx, post_html in enumerate(posts):
                m_id = POST_ID_RE.search(post_html)
                post_id = int(m_id.group(1)) if m_id else idx

                post_urls: list[str] = []
                for href in HREF_RE.findall(post_html):
                    clean = normalize_url(html.unescape(href))
                    if is_allowed_url(clean) and clean not in post_urls:
                        post_urls.append(clean)

                text = html.unescape(re.sub(r"<[^>]+>", "\n", post_html))
                for match in VLESS_RE.findall(text):
                    if is_valid_reality_vless(match.strip()):
                        ch_vless.add(match.strip())

                for link in URL_RE.findall(text):
                    if "..." in link or "…" in link:
                        continue
                    clean = normalize_url(link)
                    if is_allowed_url(clean) and clean not in post_urls:
                        post_urls.append(clean)

                if post_urls:
                    post_links.append((post_id, post_urls[-1]))

            if post_links:
                post_links.sort(key=lambda item: item[0])
                latest_urls.add(post_links[-1][1])

            all_vless |= ch_vless
            print(f"[tg] @{channel}: свежая ссылка={'да' if post_links else 'нет'}, ключей={len(ch_vless)}")
        except Exception as exc:
            print(f"[tg] ошибка @{channel}: {exc}")

    return latest_urls, all_vless


def load_state() -> dict[str, dict]:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    tmp.replace(path)


def main() -> int:
    now_ts = int(time.time())
    prev_state = load_state()

    # Удаляем устаревшие записи, не встречавшиеся более 30 дней
    new_state = {
        url: st
        for url, st in prev_state.items()
        if (now_ts - int(st.get("last_seen", now_ts))) <= STATE_TTL_SECONDS
    }

    candidates = search_github()
    tg_urls, tg_nodes = parse_telegram_channels()
    candidates |= tg_urls

    candidate_list = sorted(candidates)[:MAX_CANDIDATE_URLS]
    print(f"[check] проверяем {len(candidate_list)} кандидатов (лимит={MAX_CANDIDATE_URLS})...")

    valid_urls: list[str] = []
    with ThreadPoolExecutor(max_workers=12) as pool:
        futures = {
            pool.submit(check_subscription, u, prev_state.get(u), now_ts): u
            for u in candidate_list
        }
        for fut in as_completed(futures):
            url = futures[fut]
            try:
                valid, st, label = fut.result()
                if st:
                    new_state[url] = st
                if valid:
                    valid_urls.append(url)
                print(f"  [{label}] {url}")
            except Exception as exc:
                print(f"  [ERR] {url}: {exc}")

    valid_urls.sort()
    if valid_urls:
        header = "# Кандидаты подписок VLESS Reality (по 1 ссылке с источника)\n"
        new_content = header + "\n".join(valid_urls) + "\n"
        old_content = OUTPUT_FILE.read_text(encoding="utf-8") if OUTPUT_FILE.exists() else ""
        if new_content != old_content:
            atomic_write(OUTPUT_FILE, new_content)
            print(f"[done] обновлено {len(valid_urls)} ссылок в {OUTPUT_FILE.name}")
        else:
            print("[skip] список ссылок не изменился, файл не перезаписан")
    else:
        print("[warn] валидных ссылок не найдено, файл не перезаписан")

    if new_state != prev_state:
        atomic_write(STATE_FILE, json.dumps(new_state, indent=2, sort_keys=True) + "\n")

    if tg_nodes:
        nodes_content = "\n".join(sorted(tg_nodes)) + "\n"
        old_nodes = DIRECT_NODES_FILE.read_text(encoding="utf-8") if DIRECT_NODES_FILE.exists() else ""
        if nodes_content != old_nodes:
            atomic_write(DIRECT_NODES_FILE, nodes_content)
            print(f"[done] сохранено {len(tg_nodes)} ключей из TG в {DIRECT_NODES_FILE}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
