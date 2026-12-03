"""本地评测：50 个合成 PE 样本，pefile 特征提取准确率与耗时。

在 api 容器内运行（需要 pefile 与 httpx）：
    docker compose run --rm --no-deps -v "${PWD}:/srv/app" api python scripts/evaluate.py
    docker compose run --rm --no-deps -v "${PWD}:/srv/app" api python scripts/evaluate.py \
        --pipeline http://localhost:8080 --email analyst@example.com --password "..."

样本由 tests/factory.py 生成，特征真值来自构造参数，不依赖被测解析器。
"""

import argparse
import json
import statistics
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.factory import build_pe  # noqa: E402

IMPORT_SETS = [
    {"KERNEL32.dll": ["VirtualAlloc", "VirtualProtect", "CreateRemoteThread", "LoadLibraryA", "GetProcAddress"]},
    {"KERNEL32.dll": ["IsDebuggerPresent", "WriteProcessMemory", "OpenProcess"], "ADVAPI32.dll": ["RegSetValueExA", "RegOpenKeyExA"]},
    {"WININET.dll": ["InternetOpenA", "InternetOpenUrlA", "HttpSendRequestA"], "KERNEL32.dll": ["Sleep", "CreateMutexA"]},
    {"KERNEL32.dll": ["GetTickCount", "GetSystemInfo", "QueryPerformanceCounter"], "USER32.dll": ["GetForegroundWindow"]},
    {"KERNEL32.dll": ["CreateFileA", "ReadFile", "WriteFile", "CloseHandle"], "ADVAPI32.dll": ["CryptAcquireContextA"]},
]
STRINGS = ["http://update-check.example.com/gate.php", "powershell -enc SQBFAFgA", "IsDebuggerPresent"]


def make_samples(directory: Path, count: int) -> list[dict]:
    samples = []
    for index in range(count):
        packed = index % 2 == 1
        imports = IMPORT_SETS[index % len(IMPORT_SETS)]
        stamp = 1_600_000_000 + index * 3600
        data = build_pe(imports, extra_strings=STRINGS, packed=packed, timestamp=stamp)
        path = directory / f"sample_{index:02d}_{'packed' if packed else 'clean'}.exe"
        path.write_bytes(data)

        section_names = ["UPX0", "UPX1", ".idata"] if packed else [".text", ".rdata", ".idata"]
        flags = {"UPX0": (True, True), "UPX1": (True, True), ".text": (True, False), ".rdata": (False, False), ".idata": (False, True)}
        samples.append({
            "path": path,
            "packed": packed,
            "stamp": stamp,
            "imports": {dll.lower(): names for dll, names in imports.items()},
            "import_count": sum(len(names) for names in imports.values()),
            "section_names": section_names,
            "section_flags": [flags[name] for name in section_names],
            "entry_section": "UPX1" if packed else ".text",
        })
    return samples


def check_sample(truth: dict, parsed: dict) -> list[dict]:
    """每条检查对应一个可独立验证的特征；返回明细，便于定位解析器回归。"""
    sections = parsed.get("sections") or []
    codes = {a["code"] for a in parsed.get("anomalies") or []}
    checks = [
        ("format", parsed.get("format") == "PE"),
        ("machine", parsed.get("machine") == "I386"),
        ("subsystem", parsed.get("subsystem") == "WINDOWS_CUI"),
        ("section_names", [s["name"] for s in sections] == truth["section_names"]),
        ("section_flags", [(s["executable"], s["writable"]) for s in sections] == truth["section_flags"]),
        ("import_dlls", sorted((parsed.get("imports") or {}).keys()) == sorted(truth["imports"].keys())),
        ("import_functions", (parsed.get("imports") or {}) == truth["imports"]),
        ("import_count", parsed.get("import_count") == truth["import_count"]),
        ("timestamp_raw", parsed.get("compile_timestamp_raw") == truth["stamp"]),
        ("timestamp_iso", parsed.get("compile_timestamp") == datetime.fromtimestamp(truth["stamp"], UTC).isoformat()),
        ("entry_section", parsed.get("entry_section") == truth["entry_section"]),
        ("imphash", isinstance(parsed.get("imphash"), str) and len(parsed["imphash"]) == 32),
        ("overlay_size", parsed.get("overlay_size") == 0),
        ("signed", parsed.get("signed") is False),
        ("tls_callbacks", parsed.get("tls_callbacks") == 0),
        ("packer_anomaly", ("packer_section" in codes) == truth["packed"]),
    ]
    return [{"feature": name, "ok": ok} for name, ok in checks]


def measure_parser(samples: list[dict]) -> list[dict]:
    from app.analysis import isolated

    results = []
    for sample in samples:
        started = time.perf_counter()
        parsed = isolated.parse_binary(str(sample["path"]))
        elapsed = time.perf_counter() - started
        checks = check_sample(sample, parsed)
        results.append({"sample": sample["path"].name, "packed": sample["packed"], "seconds": elapsed, "checks": checks,
                        "error": parsed.get("error")})
    return results


def summarize(results: list[dict]) -> dict:
    def accuracy(subset: list[dict]) -> dict:
        checks = [check for row in subset for check in row["checks"]]
        passed = sum(check["ok"] for check in checks)
        return {"samples": len(subset), "checks": len(checks), "passed": passed,
                "accuracy_pct": round(passed * 100 / len(checks), 2) if checks else 0.0}

    latencies = [row["seconds"] for row in results]
    return {
        "unpacked": accuracy([row for row in results if not row["packed"]]),
        "packed": accuracy([row for row in results if row["packed"]]),
        "overall": accuracy(results),
        "errors": [row["sample"] for row in results if row["error"]],
        "parse_seconds": {
            "mean": round(statistics.mean(latencies), 4),
            "p50": round(statistics.median(latencies), 4),
            "p95": round(sorted(latencies)[int(len(latencies) * 0.95) - 1], 4) if len(latencies) > 1 else round(latencies[0], 4),
        },
    }


def _load_cookie(path: str) -> tuple[str, str]:
    """读取 curl 的 Netscape cookie 文件，避免在命令行中传递登录口令。"""
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.startswith("#HttpOnly_"):
            line = line[len("#HttpOnly_"):]
        elif line.startswith("#") or not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) >= 7:
            return fields[5], fields[6]
    raise SystemExit(f"{path} 中没有可用的 cookie")


def measure_pipeline(samples: list[dict], base_url: str, email: str, password: str, limit: int,
                     cookie: tuple[str, str] | None = None) -> dict:
    """可选：通过 HTTP API 跑完整分析，统计端到端耗时与事实核验通过率。"""
    import httpx

    durations, verified, checked, rejected = [], 0, 0, 0
    with httpx.Client(base_url=base_url, timeout=180) as client:
        if cookie:
            client.cookies.set(cookie[0], cookie[1])
        else:
            response = client.post("/api/auth/login", json={"email": email, "password": password})
            response.raise_for_status()
        for sample in samples[:limit]:
            started = time.perf_counter()
            with sample["path"].open("rb") as handle:
                response = client.post("/api/analyses", files={"file": (sample["path"].name, handle, "application/octet-stream")})
            response.raise_for_status()
            analysis_id = response.json()["id"]
            for _ in range(120):
                detail = client.get(f"/api/analyses/{analysis_id}").json()
                if detail["status"] in ("completed", "failed"):
                    break
                time.sleep(1)
            durations.append(time.perf_counter() - started)
            verification = (detail.get("result") or {}).get("verification") or {}
            verified += verification.get("verified", 0)
            checked += verification.get("checked", 0)
            rejected += len(verification.get("rejected") or [])
    return {
        "samples": len(durations),
        "seconds": {"mean": round(statistics.mean(durations), 2), "p50": round(statistics.median(durations), 2)} if durations else {},
        "verification": {"checked": checked, "verified": verified, "rejected": rejected,
                         "support_rate_pct": round(verified * 100 / checked, 2) if checked else 0.0},
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--samples", type=int, default=50)
    parser.add_argument("--pipeline", default="", help="例如 http://localhost:8080，留空则跳过端到端评测")
    parser.add_argument("--pipeline-samples", type=int, default=10)
    parser.add_argument("--email", default="")
    parser.add_argument("--password", default="")
    parser.add_argument("--cookie-file", default="", help="curl 导出的 cookie 文件，提供后无需口令登录")
    parser.add_argument("--output", default=str(ROOT / "evaluation" / "report.json"))
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as tmp:
        samples = make_samples(Path(tmp), args.samples)
        results = measure_parser(samples)
        report = {"generated_at": datetime.now(UTC).isoformat(), "parser": "pefile",
                  "extraction": summarize(results)}
        if args.pipeline:
            cookie = _load_cookie(args.cookie_file) if args.cookie_file else None
            report["pipeline"] = measure_pipeline(samples, args.pipeline, args.email, args.password, args.pipeline_samples, cookie)
        else:
            report["pipeline"] = {"skipped": "未指定 --pipeline，端到端耗时未测量"}

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
