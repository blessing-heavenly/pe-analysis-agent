"""对照评测：纯 Prompt 基线与 Agent 结构化输出在同一批样本上的“特征幻觉率”。

判定规则（两边完全一致）：系统输出的每一个特征断言，都必须能在样本中核实。
- import：必须出现在 pefile 真实导入表
- url / domain：必须原样出现在样本字节里
- packed：必须与样本构造时的加壳标志一致
- entry_section：必须与真实入口节一致
幻觉率 = 无法核实的断言 / 全部断言。

基线使用 OpenAI 兼容接口（默认本机 Ollama），Agent 走 HTTP API。
运行（容器内，仓库已挂载）：
    python -m scripts.hallucination_eval --samples 10 --pipeline http://caddy \
        --cookie-file /tmp/eval/sentinel_cookies.txt --base-url http://host.docker.internal:11435/v1
"""

import argparse
import json
import re
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.evaluate import make_samples  # noqa: E402

URL_RE = re.compile(r"https?://[^\s'\"<>]+")
DOMAIN_RE = re.compile(r"\b[a-z0-9][a-z0-9.-]{2,}\.(?:com|net|org|cn|io|ru|info|xyz|top)\b", re.I)
PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{4,}")

PROMPT = """You are a malware analyst. From the raw strings and section names of a Windows PE file,
report only features you can actually see. Reply with JSON only, no prose:
{{"urls": [], "domains": [], "imports": [], "packed": false, "entry_section": ""}}

Sections: {sections}
Strings:
{strings}
"""


def parse_json(text: str) -> dict:
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z]*\n?|\n?```$", "", text)
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end == -1:
        return {}
    try:
        return json.loads(text[start:end + 1])
    except json.JSONDecodeError:
        return {}


def baseline_claims(base_url: str, model: str, sample: dict) -> list[dict]:
    import httpx

    raw = sample["path"].read_bytes()[:1_048_576]
    strings = list(dict.fromkeys(m.decode("latin-1") for m in PRINTABLE_RE.findall(raw)))[:40]
    prompt = PROMPT.format(sections=", ".join(sample["section_names"]), strings="\n".join(strings))
    response = httpx.post(
        f"{base_url.rstrip('/')}/chat/completions",
        json={"model": model, "temperature": 0, "max_tokens": 600, "options": {"num_ctx": 2048},
              "messages": [{"role": "user", "content": prompt}]},
        timeout=180,
    )
    response.raise_for_status()
    data = parse_json(response.json()["choices"][0]["message"]["content"])
    claims = []
    claims += [{"type": "url", "value": value} for value in data.get("urls") or []]
    claims += [{"type": "domain", "value": value} for value in data.get("domains") or []]
    claims += [{"type": "import", "value": value} for value in data.get("imports") or []]
    if "packed" in data:
        claims.append({"type": "packed", "value": "true" if data["packed"] else "false"})
    if data.get("entry_section"):
        claims.append({"type": "entry_section", "value": str(data["entry_section"])})
    return claims


def agent_claims(detail: dict) -> list[dict]:
    """Agent 报告里对外的特征断言：导入表、入口节、IOC、加壳判定。"""
    result = detail.get("result") or {}
    parsed = result.get("parsed") or {}
    claims = []
    for names in (parsed.get("imports") or {}).values():
        claims += [{"type": "import", "value": name} for name in names]
    if parsed.get("entry_section"):
        claims.append({"type": "entry_section", "value": parsed["entry_section"]})
    iocs = result.get("iocs") or {}
    claims += [{"type": "url", "value": value} for value in iocs.get("urls") or []]
    claims += [{"type": "domain", "value": value} for value in iocs.get("domains") or []]
    for anomaly in parsed.get("anomalies") or []:
        if anomaly.get("code") == "packer_section":
            claims.append({"type": "packed", "value": "true"})
            break
    return claims


def verify_claims(claims: list[dict], sample: dict, raw_text: str) -> dict:
    truth_imports = {name.lower() for names in sample["imports"].values() for name in names}
    supported = 0
    unsupported = []
    for claim in claims:
        kind, value = claim["type"], str(claim["value"]).strip()
        if kind == "import":
            ok = value.lower() in truth_imports
        elif kind in ("url", "domain"):
            ok = value.lower() in raw_text
        elif kind == "packed":
            ok = (value.lower() == "true") == sample["packed"]
        elif kind == "entry_section":
            ok = value.lower() == sample["entry_section"].lower()
        else:
            continue
        supported += ok
        if not ok:
            unsupported.append(claim)
    total = supported + len(unsupported)
    return {"claims": total, "supported": supported, "unsupported": unsupported,
            "hallucination_pct": round(len(unsupported) * 100 / total, 2) if total else 0.0}


def run_agent(samples: list[dict], base_url: str, cookie: tuple[str, str], limit: int) -> list[dict]:
    import httpx

    rows = []
    with httpx.Client(base_url=base_url, timeout=300) as client:
        client.cookies.set(cookie[0], cookie[1])
        for sample in samples[:limit]:
            with sample["path"].open("rb") as handle:
                response = client.post("/api/analyses", files={"file": (sample["path"].name, handle, "application/octet-stream")})
            response.raise_for_status()
            analysis_id = response.json()["id"]
            detail = {}
            for _ in range(180):
                detail = client.get(f"/api/analyses/{analysis_id}").json()
                if detail.get("status") in ("completed", "failed"):
                    break
                time.sleep(1)
            raw_text = sample["path"].read_bytes()[:1_048_576].decode("latin-1").lower()
            rows.append({"sample": sample["path"].name, **verify_claims(agent_claims(detail), sample, raw_text),
                         "verification": (detail.get("result") or {}).get("verification")})
    return rows


def real_samples(directory: str, count: int) -> list[dict]:
    """真实 PE 的真值来自独立解析器 LIEF，而不是构造参数。"""
    import lief

    from app.analysis.isolated_entry import parse_pe_lief

    paths = sorted(Path(directory).glob("*.dll"))[: count // 2] + sorted(Path(directory).glob("*.exe"))[: count // 2]
    samples = []
    for path in paths:
        binary = lief.parse(str(path))
        if binary is None:
            continue
        parsed = parse_pe_lief(binary, lief, path.stat().st_size)
        samples.append({
            "path": path,
            "packed": any(a["code"] == "packer_section" for a in parsed.get("anomalies") or []),
            "imports": {dll.lower(): names for dll, names in (parsed.get("imports") or {}).items()},
            "import_count": parsed.get("import_count", 0),
            "section_names": [s["name"] for s in parsed.get("sections") or []],
            "entry_section": parsed.get("entry_section") or "",
        })
    return samples


def summarize(rows: list[dict]) -> dict:
    claims = sum(row["claims"] for row in rows)
    supported = sum(row["supported"] for row in rows)
    return {"samples": len(rows), "claims": claims, "supported": supported,
            "hallucination_pct": round((claims - supported) * 100 / claims, 2) if claims else 0.0}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--samples", type=int, default=10)
    parser.add_argument("--base-url", default="http://host.docker.internal:11435/v1")
    parser.add_argument("--model", default="qwen2.5:1.5b")
    parser.add_argument("--pipeline", default="", help="Agent HTTP 地址，例如 http://caddy")
    parser.add_argument("--agent-samples", type=int, default=3)
    parser.add_argument("--cookie-file", default="")
    parser.add_argument("--real-dir", default="", help="真实 PE 目录（挂载后的容器内路径），留空则用合成样本")
    parser.add_argument("--output", default=str(ROOT / "evaluation" / "hallucination.json"))
    args = parser.parse_args()

    from scripts.evaluate import _load_cookie

    with tempfile.TemporaryDirectory() as tmp:
        samples = real_samples(args.real_dir, args.samples) if args.real_dir else make_samples(Path(tmp), args.samples)
        baseline_rows = []
        for sample in samples:
            raw_text = sample["path"].read_bytes()[:1_048_576].decode("latin-1").lower()
            claims = baseline_claims(args.base_url, args.model, sample)
            baseline_rows.append({"sample": sample["path"].name, **verify_claims(claims, sample, raw_text)})
        report = {"generated_at": datetime.now(UTC).isoformat(),
                  "baseline": {"model": args.model, **summarize(baseline_rows), "rows": baseline_rows}}
        if args.pipeline and args.cookie_file:
            report["agent"] = summarize(run_agent(samples, args.pipeline, _load_cookie(args.cookie_file), args.agent_samples))
        else:
            report["agent"] = {"skipped": "未提供 --pipeline/--cookie-file"}

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("baseline", "agent") if key in report}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
