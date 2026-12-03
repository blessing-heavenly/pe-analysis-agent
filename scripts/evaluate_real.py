"""真实 PE 样本评测：pefile 主解析器 vs 独立解析器 LIEF 的逐字段一致率与耗时。

样本来自本机 C:\\Windows\\System32 的真实二进制（非恶意），预先复制到只读目录并挂载。
运行：
    python -m scripts.evaluate_real --source /samples --samples 50
"""

import argparse
import json
import statistics
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.inspection import isolated  # noqa: E402
from app.inspection.isolated_entry import parse_pe_lief  # noqa: E402


def parse_with_lief(path: Path) -> dict:
    import lief

    binary = lief.parse(str(path))
    if binary is None:
        return {"error": "LIEF could not parse"}
    return parse_pe_lief(binary, lief, path.stat().st_size)


def compare(pe: dict, lief: dict) -> list[dict]:
    fields = []

    def add(name: str, left, right) -> None:
        fields.append({"field": name, "ok": left == right, "pefile": left, "lief": right})

    for name in ("format", "machine", "subsystem", "is_dll", "entrypoint_rva", "entry_section",
                 "compile_timestamp_raw", "signed", "imphash", "overlay_size", "tls_callbacks", "import_count"):
        add(name, pe.get(name), lief.get(name))

    add("section_names", [s["name"] for s in pe.get("sections") or []], [s["name"] for s in lief.get("sections") or []])
    add("section_flags", [(s["executable"], s["writable"]) for s in pe.get("sections") or []],
        [(s["executable"], s["writable"]) for s in lief.get("sections") or []])
    add("section_virtual_size", [s["virtual_size"] for s in pe.get("sections") or []],
        [s["virtual_size"] for s in lief.get("sections") or []])
    add("section_raw_size", [s["raw_size"] for s in pe.get("sections") or []],
        [s["raw_size"] for s in lief.get("sections") or []])

    pe_imports = pe.get("imports") or {}
    lief_imports = lief.get("imports") or {}
    add("import_dlls", sorted(pe_imports), sorted(lief_imports))
    # LIEF keeps ordinal imports as ordinal_N while pefile resolves the symbol name;
    # the same entry is a match when the DLL set, entry count and order agree.
    function_match = sorted(pe_imports) == sorted(lief_imports) and all(
        len(pe_imports[dll]) == len(lief_imports.get(dll, []))
        and all(left == right or left.startswith("ordinal_") or right.startswith("ordinal_")
                for left, right in zip(pe_imports[dll], lief_imports.get(dll, []), strict=False))
        for dll in pe_imports
    )
    fields.append({"field": "import_functions", "ok": function_match,
                   "pefile": sum(len(v) for v in pe_imports.values()), "lief": sum(len(v) for v in lief_imports.values())})
    return fields


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", default="/samples")
    parser.add_argument("--samples", type=int, default=50)
    parser.add_argument("--output", default=str(ROOT / "evaluation" / "real_report.json"))
    args = parser.parse_args()

    files = sorted(p for p in Path(args.source).iterdir() if p.suffix.lower() in (".dll", ".exe"))[: args.samples]
    rows, pe_times, lief_times = [], [], []
    for path in files:
        started = time.perf_counter()
        pe = isolated.parse_binary(str(path))
        pe_times.append(time.perf_counter() - started)
        started = time.perf_counter()
        try:
            lief = parse_with_lief(path)
        except Exception as exc:
            lief = {"error": f"{type(exc).__name__}: {exc}"}
        lief_times.append(time.perf_counter() - started)
        if pe.get("error") or lief.get("error"):
            rows.append({"file": path.name, "error": pe.get("error") or lief.get("error"), "checks": []})
            continue
        rows.append({"file": path.name, "error": None, "checks": compare(pe, lief)})

    checks = [check for row in rows for check in row["checks"]]
    fields = sorted({check["field"] for check in checks})
    per_field = {
        field: {
            "all": sum(check["ok"] for check in checks if check["field"] == field),
            "total": sum(1 for check in checks if check["field"] == field),
        }
        for field in fields
    }
    report = {
        "generated_at": datetime.now(UTC).isoformat(),
        "source": args.source,
        "samples": len(files),
        "errors": [row for row in rows if row["error"]],
        "agreement": {
            "fields": {field: round(value["all"] * 100 / value["total"], 2) if value["total"] else 0.0
                       for field, value in per_field.items()},
            "checked": len(checks),
            "matched": sum(check["ok"] for check in checks),
            "overall_pct": round(sum(check["ok"] for check in checks) * 100 / len(checks), 2) if checks else 0.0,
        },
        "seconds": {
            "pefile_mean": round(statistics.mean(pe_times), 4),
            "pefile_p95": round(sorted(pe_times)[int(len(pe_times) * 0.95) - 1], 4),
            "lief_mean": round(statistics.mean(lief_times), 4),
        },
        "rows": rows,
    }
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("samples", "errors", "agreement", "seconds")}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
