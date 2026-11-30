#!/usr/bin/env python3
"""Build a tested VLESS Reality Xray config for INCY."""

from __future__ import annotations

import base64
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
PUBLIC = ROOT / "public"
TMP = ROOT / ".tmp"

MAX_NODES = int(os.getenv("MAX_NODES", "15"))
MAX_CANDIDATES = int(os.getenv("MAX_CANDIDATES", "150"))
WORKERS = int(os.getenv("WORKERS", "15"))
TIMEOUT = int(os.getenv("PROBE_TIMEOUT", "8"))
PROBE_URL = os.getenv("PROBE_URL", "https://www.gstatic.com/generate_204")
XRAY = os.getenv("XRAY_BIN", "./xray")
SOCKS_BASE = int(os.getenv("SOCKS_PORT_BASE", "21000"))


def fetch_text(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "INCY-AutoVPN/1.0"})
    with urllib.request.urlopen(req, timeout=15) as response:
        raw = response.read(4 * 1024 * 1024)
    text = raw.decode("utf-8", errors="ignore").strip()
    if "://" not in text and re.fullmatch(r"[A-Za-z0-9+/=\r\n]+", text or ""):
        try:
            decoded = base64.b64decode(text + "===").decode("utf-8", errors="ignore")
            if "://" in decoded:
                return decoded
        except Exception:
            pass
    return text


def parse_vless(link: str) -> dict:
    u = urlsplit(link)
    if u.scheme != "vless" or not u.hostname or not u.port or not u.username:
        raise ValueError("invalid VLESS URI")
    q = parse_qs(u.query)
    get = lambda key, default="": q.get(key, [default])[0]
    if get("security").lower() != "reality":
        raise ValueError("not Reality")
    network = get("type", "tcp").lower()
    if network not in ("tcp", "raw"):
        raise ValueError(f"unsupported transport: {network}")
    public_key = get("pbk") or get("publicKey")
    short_id = get("sid") or get("shortId", "")
    server_name = get("sni") or get("serverName")
    if not public_key or not server_name:
        raise ValueError("Reality link missing pbk or sni")
    name = unquote(u.fragment) or f"{u.hostname}:{u.port}"
    return {
        "address": u.hostname,
        "port": u.port,
        "uuid": u.username,
        "name": name,
        "flow": get("flow"),
        "server_name": server_name,
        "fingerprint": get("fp", "chrome") or "chrome",
        "public_key": public_key,
        "short_id": short_id,
        "spider_x": get("spx", "/") or "/",
    }


def load_candidates() -> list[dict]:
    urls = []
    for line in (ROOT / "sources.txt").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            urls.append(line)

    lines = []
    for url in urls:
        try:
            body = fetch_text(url)
            lines.extend(x.strip() for x in body.splitlines() if x.strip().startswith("vless://"))
            print(f"[source] fetched {url}")
        except Exception as exc:
            print(f"[source] failed {url}: {exc}")

    result, seen = [], set()
    for line in lines:
        try:
            node = parse_vless(line)
            key = (node["address"], node["port"], node["uuid"], node["public_key"], node["short_id"], node["server_name"])
            if key not in seen:
                seen.add(key)
                result.append(node)
                if len(result) >= MAX_CANDIDATES:
                    break
        except Exception:
            continue
    return result


def make_probe_config(node: dict, socks_port: int) -> dict:
    user = {"id": node["uuid"], "encryption": "none"}
    if node["flow"]:
        user["flow"] = node["flow"]
    return {
        "log": {"loglevel": "none"},
        "inbounds": [{
            "tag": "probe-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth", "udp": False}
        }],
        "outbounds": [{
            "tag": "probe-out", "protocol": "vless",
            "settings": {"vnext": [{
                "address": node["address"], "port": node["port"],
                "users": [user]
            }]},
            "streamSettings": {
                "network": "tcp", "security": "reality",
                "realitySettings": {
                    "serverName": node["server_name"],
                    "fingerprint": node["fingerprint"],
                    "publicKey": node["public_key"],
                    "shortId": node["short_id"],
                    "spiderX": node["spider_x"]
                }
            }
        }]
    }


def probe(node: dict, index: int) -> tuple[dict, bool, float | None, str]:
    port = SOCKS_BASE + index
    config_path = TMP / f"probe-{index}.json"
    config_path.write_text(json.dumps(make_probe_config(node, port)), encoding="utf-8")
    proc = subprocess.Popen(
        [XRAY, "run", "-c", str(config_path)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True
    )
    try:
        deadline = time.time() + 3
        while time.time() < deadline:
            if proc.poll() is not None:
                return node, False, None, "Xray exited during startup"
            tryГотово! Просто замени эти три файла в распакованном архиве — все баги исправлены, добавлена многопоточность, валидация через `xray -test` и бережный интервал пинга для батареи.

---

### 1. `scripts/build.py`
Добавлены: пул потоков (`PROBE_WORKERS=12`), лимит кандидатов (`MAX_CANDIDATES=150`), потокобезопасная выдача локальных портов, проверка итогового конфига через `./xray run -test -c` и интервал `3m` в `burstObservatory`[cite: 2].

```python
#!/usr/bin/env python3
"""Build a tested VLESS Reality Xray config for INCY."""

from __future__ import annotations

import base64
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
PUBLIC = ROOT / "public"
TMP = ROOT / ".tmp"
MAX_NODES = int(os.getenv("MAX_NODES", "15"))
MAX_CANDIDATES = int(os.getenv("MAX_CANDIDATES", "150"))
WORKERS = int(os.getenv("PROBE_WORKERS", "12"))
TIMEOUT = int(os.getenv("PROBE_TIMEOUT", "8"))
PROBE_URL = os.getenv("PROBE_URL", "[https://www.gstatic.com/generate_204](https://www.gstatic.com/generate_204)")
XRAY = os.getenv("XRAY_BIN", "./xray")
SOCKS_BASE = int(os.getenv("SOCKS_PORT_BASE", "21000"))

PORT_LOCK = threading.Lock()
USED_PORTS: set[int] = set()


def fetch_text(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "INCY-AutoVPN/2.0"})
    with urllib.request.urlopen(req, timeout=15) as response:
        raw = response.read(4 * 1024 * 1024)
    text = raw.decode("utf-8", errors="ignore").strip()
    if "://" not in text and re.fullmatch(r"[A-Za-z0-9+/=\r\n]+", text or ""):
        try:
            decoded = base64.b64decode(text + "===").decode("utf-8", errors="ignore")
            if "://" in decoded:
                return decoded
        except Exception:
            pass
    return text


def load_candidates() -> list[str]:
    urls = []
    for line in (ROOT / "sources.txt").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            urls.append(line)

    lines = []
    for url in urls:
        try:
            body = fetch_text(url)
            lines.extend(x.strip() for x in body.splitlines() if x.strip().startswith("vless://"))
            print(f"[source] fetched {url}")
        except Exception as exc:
            print(f"[source] failed {url}: {exc}")

    result, seen = [], set()
    for line in lines:
        try:
            node = parse_vless(line)
            key = (node["address"], node["port"], node["uuid"], node["public_key"], node["short_id"], node["server_name"])
            if key not in seen:
                seen.add(key)
                result.append(line)
            if len(result) >= MAX_CANDIDATES:
                break
        except Exception:
            continue
    return result


def parse_vless(link: str) -> dict:
    u = urlsplit(link)
    if u.scheme != "vless" or not u.hostname or not u.port or not u.username:
        raise ValueError("invalid VLESS URI")
    q = parse_qs(u.query)
    get = lambda key, default="": q.get(key, [default])[0]
    if get("security").lower() != "reality":
        raise ValueError("not Reality")
    network = get("type", "tcp").lower()
    if network not in ("tcp", "raw"):
        raise ValueError(f"unsupported transport: {network}")
    public_key = get("pbk") or get("publicKey")
    short_id = get("sid") or get("shortId", "")
    server_name = get("sni") or get("serverName")
    if not public_key or not server_name:
        raise ValueError("Reality link missing pbk or sni")
    name = unquote(u.fragment) or f"{u.hostname}:{u.port}"
    return {
        "address": u.hostname,
        "port": u.port,
        "uuid": u.username,
        "name": name,
        "flow": get("flow"),
        "server_name": server_name,
        "fingerprint": get("fp", "chrome") or "chrome",
        "public_key": public_key,
        "short_id": short_id,
        "spider_x": get("spx", "/") or "/",
    }


def alloc_port(preferred: int) -> int:
    with PORT_LOCK:
        for port in range(preferred, preferred + 2000):
            if port in USED_PORTS:
                continue
            with socket.socket() as s:
                try:
                    s.bind(("127.0.0.1", port))
                    USED_PORTS.add(port)
                    return port
                except OSError:
                    continue
    raise RuntimeError("no free local port")


def release_port(port: int) -> None:
    with PORT_LOCK:
        USED_PORTS.discard(port)


def make_probe_config(node: dict, socks_port: int) -> dict:
    user = {"id": node["uuid"], "encryption": "none"}
    if node["flow"]:
        user["flow"] = node["flow"]
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "probe-in", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth", "udp": False}
        }],
        "outbounds": [{
            "tag": "probe-out", "protocol": "vless",
            "settings": {"vnext": [{
                "address": node["address"], "port": node["port"],
                "users": [user]
            }]},
            "streamSettings": {
                "network": "tcp", "security": "reality",
                "realitySettings": {
                    "serverName": node["server_name"],
                    "fingerprint": node["fingerprint"],
                    "publicKey": node["public_key"],
                    "shortId": node["short_id"],
                    "spiderX": node["spider_x"]
                }
            }
        }]
    }


def probe(node: dict, index: int) -> tuple[bool, float | None, str]:
    port = alloc_port(SOCKS_BASE + index)
    TMP.mkdir(exist_ok=True)
    config_path = TMP / f"probe-{index}-{port}.json"
    config_path.write_text(json.dumps(make_probe_config(node, port)), encoding="utf-8")
    proc = subprocess.Popen(
        [XRAY, "run", "-c", str(config_path)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True
    )
    try:
        deadline = time.time() + 3
        while time.time() < deadline:
            if proc.poll() is not None:
                return False, None, "Xray exited during startup"
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            return False, None, "SOCKS listener did not start"

        timings = []
        for attempt in (1, 2):
            started = time.perf_counter()
            cmd = [
                "curl", "--silent", "--show-error", "--fail",
                "--max-time", str(TIMEOUT), "--output", "/dev/null",
                "--write-out", "%{http_code}",
                "--proxy", f"socks5h://127.0.0.1:{port}",
                PROBE_URL
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT + 2)
            elapsed = (time.perf_counter() - started) * 1000
            code = result.stdout.strip()
            if result.returncode != 0 or not code.startswith(("2", "3")):
                return False, None, f"HTTPS probe {attempt} failed (curl={result.returncode}, HTTP={code})"
            timings.append(elapsed)
            if attempt == 1:
                time.sleep(1.5)
        return True, sum(timings) / len(timings), "two HTTPS probes passed"
    except Exception as exc:
        return False, None, str(exc)
    finally:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except Exception:
            pass
        try:
            proc.wait(timeout=2)
        except Exception:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                pass
        config_path.unlink(missing_ok=True)
        release_port(port)


def make_inc_config(nodes: list[dict]) -> dict:
    outbounds = []
    tags = []
    for i, n in enumerate(nodes, 1):
        tag = f"proxy-{i}"
        tags.append(tag)
        user = {"id": n["uuid"], "encryption": "none"}
        if n["flow"]:
            user["flow"] = n["flow"]
        outbounds.append({
            "tag": tag, "protocol": "vless",
            "settings": {"vnext": [{
                "address": n["address"], "port": n["port"], "users": [user]
            }]},
            "streamSettings": {
                "network": "tcp", "security": "reality",
                "realitySettings": {
                    "serverName": n["server_name"],
                    "fingerprint": n["fingerprint"],
                    "publicKey": n["public_key"],
                    "shortId": n["short_id"],
                    "spiderX": n["spider_x"]
                }
            }
        })

    outbounds.append({"tag": "block", "protocol": "blackhole"})
    return {
        "remarks": f"INCY AutoVPN — {len(nodes)} tested Reality nodes",
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "socks-in", "listen": "127.0.0.1", "port": 10808,
             "protocol": "socks", "settings": {"auth": "noauth", "udp": True}},
            {"tag": "http-in", "listen": "127.0.0.1", "port": 10809,
             "protocol": "http", "settings": {}}
        ],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [{
                "type": "field", "network": "tcp,udp", "balancerTag": "auto"
            }],
            "balancers": [{
                "tag": "auto", "selector": tags,
                "strategy": {"type": "leastPing"},
                "fallbackTag": tags[0]
            }]
        },
        "burstObservatory": {
            "subjectSelector": tags,
            "pingConfig": {
                "destination": "[https://www.gstatic.com/generate_204](https://www.gstatic.com/generate_204)",
                "connectivity": "[https://www.gstatic.com/generate_204](https://www.gstatic.com/generate_204)",
                "interval": "3m",
                "sampling": 2,
                "timeout": "8s"
            }
        },
        "stats": {}
    }


def check_one(index: int, link: str) -> dict | None:
    try:
        node = parse_vless(link)
        ok, latency, message = probe(node, index)
        print(f"[probe] {node['name']}: {message}" + (f", avg={latency:.0f}ms" if latency else ""))
        if ok and latency is not None:
            node["latency_ms"] = round(latency, 1)
            return node
    except Exception as exc:
        print(f"[probe] candidate {index} failed: {exc}")
    return None


def main() -> int:
    PUBLIC.mkdir(exist_ok=True)
    candidates = load_candidates()
    print(f"[summary] unique supported candidates: {len(candidates)} (workers={WORKERS})")

    passed = []
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = [pool.submit(check_one, i, link) for i, link in enumerate(candidates)]
        for fut in as_completed(futures):
            res = fut.result()
            if res is not None:
                passed.append(res)

    passed.sort(key=lambda x: x["latency_ms"])
    selected = passed[:MAX_NODES]
    status = {
        "updated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "sources_configured": sum(1 for x in (ROOT / "sources.txt").read_text(encoding="utf-8").splitlines()
                                  if x.strip() and not x.strip().startswith("#")),
        "unique_supported_candidates": len(candidates),
        "passed_both_https_probes": len(passed),
        "published_nodes": len(selected),
        "best_latency_ms": selected[0]["latency_ms"] if selected else None,
        "max_nodes": MAX_NODES,
        "probe_url": PROBE_URL,
        "probe_count_per_node": 2,
        "result": "success" if selected else "no_healthy_nodes"
    }

    # Сохраняем старую рабочую подписку, но обновляем status.json
    if not selected:
        (PUBLIC / "status.json").write_text(json.dumps(status, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print("[warn] no nodes passed both tests; previous subscription preserved")
        return 0

    config = make_inc_config(selected)
    tmp_sub = PUBLIC / "subscription.json.tmp"
    tmp_sub.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # Реальная валидация через Xray перед публикацией
    check = subprocess.run([XRAY, "run", "-test", "-c", str(tmp_sub)], capture_output=True, text=True)
    if check.returncode != 0:
        tmp_sub.unlink(missing_ok=True)
        status["result"] = "xray_validation_failed"
        status["error"] = check.stderr.strip() or check.stdout.strip()
        (PUBLIC / "status.json").write_text(json.dumps(status, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"[error] xray -test failed: {status['error']}")
        return 1

    tmp_sub.replace(PUBLIC / "subscription.json")
    (PUBLIC / "status.json").write_text(json.dumps(status, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[done] published {len(selected)} nodes")
    return 0


if __name__ == "__main__":
    sys.exit(main())