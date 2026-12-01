#!/usr/bin/env python3
"""Discover candidate VLESS Reality subscription URLs from GitHub and public Telegram channels."""

from __future__ import annotations

import base64
import email.utils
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
DIRECT_NODES_FILE = ROOT / "public" / "tg_nodes.txt"

TOKEN = (os.getenv("SEARCH_TOKEN") or os.getenv("GITHUB_TOKEN") or "").strip()
OWN_REPO = os.getenv("GITHUB_REPOSITORY", "").strip().lower()
MAX_CANDIDATE_URLS = int(os.getenv("MAX_DISCOVER_URLS", "100"))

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
    """Проверяет структуру VLESS Reality: валидный UUID, порт, security=reality и формат pbk."""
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


def http_get(url: str, headers: dict[str, str] | None = None, timeout: int = 12) -> tuple[str, dict[str, str]]:
    req_headers = {"User-Agent": "AutoVPN-Discover/2.2"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read(2 * 1024 * 1024).decode("utf-8", errors="ignore")
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        return body, resp_headers


def normalize_url(url: str) -> str:
    """Преобразует github.com/.../blob/<ref>/... в raw-ссылку на ветку по умолчанию."""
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


def check_subscription_has_reality(url: str) -> bool:
    try:
        raw, resp_headers = http_get(url, timeout=8)
        ctype = resp_headers.get("content-type", "").lower()
        if "text/html" in ctype or ctype.startswith(("image/", "video/", "audio/")):
            return False
        text = decode_maybe_base64(raw.strip())
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("vless://") and is_valid_reality_vless(s):
                return True
    except Exception:
        pass
    return False


def search_github() -> set[str]:
    found: set[str] = set()
    if not TOKEN:
        print("[github] SEARCH_TOKEN/GITHUB_TOKEN не задан, пропускаем поиск по GitHub API")
        return found

    headers = {
        "Authorization": f"Bearer {TOKEN}",
        "Accept": "application/vnd.github+json",
    }
    for q in GITHUB_QUERIES:
        api_url = f"https://api.github.com/search/code?q={urllib.parse.quote(q)}&per_page=30"
        for attempt in range(2):
            try:
                body, resp_headers = http_get(api_url, headers=headers, timeout=15)
                data = json.loads(body)
                items = data.get("items", [])
                for item in items:
                    full_name = item.get("repository", {}).get("full_name", "")
                    path = item.get("path", "")
                    if not full_name or not path:
                        continue
                    if OWN_REPO and full_name.lower() == OWN_REPO:
                        continue
                    found.add(f"https://raw.githubusercontent.com/{full_name}/HEAD/{path}")
                print(f"[github] '{q[:32]}...' -> файлов: {len(items)}")

                if resp_headers.get("x-ratelimit-remaining") == "0":
                    print("[github] достигнут rate limit, останавливаем дальнейшие запросы")
                    return found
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
    return found


def parse_telegram_channels() -> tuple[set[str], set[str]]:
    all_urls: set[str] = set()
    all_vless: set[str] = set()

    for channel in TELEGRAM_CHANNELS:
        ch_urls: set[str] = set()
        ch_vless: set[str] = set()
        try:
            raw_html, _ = http_get(f"https://t.me/s/{channel}", timeout=15)

            for href in HREF_RE.findall(raw_html):
                clean = normalize_url(html.unescape(href))
                if is_allowed_url(clean):
                    ch_urls.add(clean)

            text = html.unescape(re.sub(r"<[^>]+>", "\n", raw_html))
            for match in VLESS_RE.findall(text):
                if is_valid_reality_vless(match.strip()):
                    ch_vless.add(match.strip())

            for link in URL_RE.findall(text):
                if "..." in link or "…" in link:
                    continue
                clean = normalize_url(link)
                if is_allowed_url(clean):
                    ch_urls.add(clean)

            all_urls |= ch_urls
            all_vless |= ch_vless
            print(f"[tg] @{channel}: ссылок={len(ch_urls)}, ключей={len(ch_vless)}")
        except Exception as exc:
            print(f"[tg] ошибка @{channel}: {exc}")

    return all_urls, all_vless


def atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    tmp.replace(path)


def main() -> int:
    candidates = search_github()
    tg_urls, tg_nodes = parse_telegram_channels()
    candidates |= tg_urls

    candidate_list = sorted(candidates)[:MAX_CANDIDATE_URLS]
    print(f"[check] проверяем {len(candidate_list)} кандидатов (лимит={MAX_CANDIDATE_URLS})...")

    valid_urls: list[str] = []
    with ThreadPoolExecutor(max_workers=12) as pool:
        futures = {pool.submit(check_subscription_has_reality, u): u for u in candidate_list}
        for fut in as_completed(futures):
            url = futures[fut]
            try:
                if fut.result():
                    valid_urls.append(url)
                    print(f"  [OK] {url}")
            except Exception as exc:
                print(f"  [ERR] {url}: {exc}")

    valid_urls.sort()
    if valid_urls:
        header = "# Кандидаты подписок VLESS Reality (прошли проверку формата)\n"
        atomic_write(OUTPUT_FILE, header + "\n".join(valid_urls) + "\n")
        print(f"[done] записано {len(valid_urls)} ссылок в {OUTPUT_FILE.name}")
    else:
        print("[warn] новых ссылок не найдено, файл не перезаписан")

    if tg_nodes:
        atomic_write(DIRECT_NODES_FILE, "\n".join(sorted(tg_nodes)) + "\n")
        print(f"[done] сохранено {len(tg_nodes)} ключей из TG в {DIRECT_NODES_FILE}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
