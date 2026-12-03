"""Runs pefile (PE) / LIEF (ELF, Mach-O) and YARA against an untrusted file, in a throwaway process.

Native parsers are the riskiest code that touches a sample. This module runs as
its own process with resource limits and an environment holding no secrets, so a
parser crash or hang costs one tool call and never the worker. It must not import
app.core.config.

Usage: python -m app.inspection.isolated_entry {pe|yara|unzip} <file> [rules_dir | out_dir max_bytes]
"""

import json
import math
import resource
import sys
from datetime import UTC, datetime
from pathlib import Path

MAX_SECTIONS = 96
MAX_IMPORTS = 4000
PACKER_SECTIONS = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".upx": "UPX", ".aspack": "ASPack", ".adata": "ASPack",
    ".petite": "Petite", ".mpress1": "MPRESS", ".mpress2": "MPRESS", ".themida": "Themida",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".enigma1": "Enigma", ".enigma2": "Enigma", ".nsp0": "NsPack",
}
STANDARD_SECTIONS = {
    ".text", ".data", ".rdata", ".bss", ".idata", ".edata", ".rsrc", ".reloc", ".tls", ".pdata", ".crt",
    ".xdata", ".gfids", ".00cfg", ".didat", ".sxdata", "code", "data", ".code", "bss", ".init", ".fini",
    ".plt", ".got", ".dynamic", ".symtab", ".strtab", ".shstrtab", ".comment", ".debug",
}


def apply_limits() -> None:
    memory_mb = int(sys.argv[-1]) if sys.argv[-1].isdigit() else 2048
    cpu_seconds = 300
    for limit, value in (
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_CPU, cpu_seconds),
        (resource.RLIMIT_AS, memory_mb * 1024 * 1024),
    ):
        try:
            resource.setrlimit(limit, (value, value))
        except (ValueError, OSError):
            pass  # macOS refuses RLIMIT_AS; Linux (the worker image) enforces it.


def section_info(section, file_size: int) -> dict:
    raw_size = getattr(section, "sizeof_raw_data", None)
    if raw_size is None:
        raw_size = section.size
    entropy = section.entropy
    return {
        "name": section.name[:32],
        "virtual_size": int(getattr(section, "virtual_size", section.size) or 0),
        "raw_size": int(raw_size or 0),
        "entropy": 0.0 if math.isnan(entropy) else round(entropy, 3),
    }


def parse_pe_lief(binary, lief, file_size: int) -> dict:
    header = binary.header
    optional = binary.optional_header
    chars = lief.PE.Section.CHARACTERISTICS

    sections = []
    for section in list(binary.sections)[:MAX_SECTIONS]:
        info = section_info(section, file_size)
        info["executable"] = section.has_characteristic(chars.MEM_EXECUTE)
        info["writable"] = section.has_characteristic(chars.MEM_WRITE)
        sections.append(info)

    imports: dict[str, list[str]] = {}
    total = 0
    for library in list(binary.imports) + list(binary.delay_imports):
        names = imports.setdefault(library.name.lower(), [])
        for entry in library.entries:
            if total >= MAX_IMPORTS:
                break
            names.append(entry.name or f"ordinal_{getattr(entry, 'ordinal', 0)}")
            total += 1

    exports = []
    if binary.has_exports:
        exports = [e.name for e in binary.get_export().entries if e.name][:500]

    entry_rva = optional.addressof_entrypoint
    entry_section = None
    for section in binary.sections:
        size = max(section.virtual_size, section.sizeof_raw_data)
        if section.virtual_address <= entry_rva < section.virtual_address + size:
            entry_section = section.name
            break

    stamp = header.time_date_stamps
    compiled = datetime.fromtimestamp(stamp, UTC).isoformat() if stamp else None
    tls_callbacks = len(binary.tls.callbacks) if binary.has_tls else 0
    is_dll = header.has_characteristic(lief.PE.Header.CHARACTERISTICS.DLL)

    result = {
        "format": "PE",
        "machine": header.machine.name,
        "subsystem": optional.subsystem.name,
        "is_dll": is_dll,
        "entrypoint_rva": entry_rva,
        "entry_section": entry_section,
        "image_base": optional.imagebase,
        "compile_timestamp": compiled,
        "compile_timestamp_raw": stamp,
        "signed": binary.has_signatures,
        "imphash": lief.PE.get_imphash(binary, lief.PE.IMPHASH_MODE.PEFILE) if binary.has_imports else None,
        "overlay_size": len(binary.overlay),
        "tls_callbacks": tls_callbacks,
        "has_resources": binary.has_resources,
        "sections": sections,
        "imports": imports,
        "import_count": total,
        "exports": exports,
    }
    result["anomalies"] = pe_anomalies(result)
    return result


# pefile exposes the IMAGE_* machine and subsystem numbers; keep the short names LIEF produced.
MACHINE_NAMES = {
    0x014C: "I386", 0x8664: "AMD64", 0x01C0: "ARM", 0x01C4: "ARMNT",
    0xAA64: "ARM64", 0x0200: "IA64", 0x5032: "RISCV32", 0x5064: "RISCV64",
}
SUBSYSTEM_NAMES = {
    0: "UNKNOWN", 1: "NATIVE", 2: "WINDOWS_GUI", 3: "WINDOWS_CUI", 5: "OS2_CUI",
    7: "POSIX_CUI", 9: "WINDOWS_CE_GUI", 10: "EFI_APPLICATION",
    11: "EFI_BOOT_SERVICE_DRIVER", 12: "EFI_RUNTIME_DRIVER", 13: "EFI_ROM",
    14: "XBOX", 16: "WINDOWS_BOOT_APPLICATION",
}
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000
IMAGE_FILE_DLL = 0x2000
DIRECTORY_ENTRY_SECURITY = 4
MAX_TLS_CALLBACKS = 64


def _decode(value: bytes | None) -> str:
    return value.decode("latin-1", "replace") if value else ""


def _section_name(section) -> str:
    return _decode(section.Name.rstrip(b"\x00"))[:32]


def _tls_callback_count(pe) -> int:
    """pefile has no callback list, so walk the pointer array the TLS directory points at."""
    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    if tls is None:
        return 0
    pointer = getattr(tls.struct, "AddressOfCallBacks", 0)
    if not pointer:
        return 0
    is_64 = pe.OPTIONAL_HEADER.Magic == 0x20B  # PE32+
    try:
        rva = pointer - pe.OPTIONAL_HEADER.ImageBase
        for count in range(MAX_TLS_CALLBACKS):
            value = pe.get_qword_at_rva(rva) if is_64 else pe.get_dword_at_rva(rva)
            if not value:
                return count
            rva += 8 if is_64 else 4
    except Exception:
        return 0
    return MAX_TLS_CALLBACKS


def parse_pe(pe, file_size: int) -> dict:
    """The primary PE parser (pefile); output keys match the LIEF fallback exactly."""
    header = pe.FILE_HEADER
    optional = pe.OPTIONAL_HEADER

    sections = []
    for section in pe.sections[:MAX_SECTIONS]:
        characteristics = section.Characteristics
        entropy = section.get_entropy()
        sections.append({
            "name": _section_name(section),
            "virtual_size": int(section.Misc_VirtualSize or 0),
            "raw_size": int(section.SizeOfRawData or 0),
            "entropy": 0.0 if math.isnan(entropy) else round(entropy, 3),
            "executable": bool(characteristics & IMAGE_SCN_MEM_EXECUTE),
            "writable": bool(characteristics & IMAGE_SCN_MEM_WRITE),
        })

    imports: dict[str, list[str]] = {}
    total = 0
    descriptors = list(getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])) + list(getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []))
    for library in descriptors:
        names = imports.setdefault(_decode(library.dll).lower(), [])
        for entry in library.imports:
            if total >= MAX_IMPORTS:
                break
            names.append(_decode(entry.name) or f"ordinal_{entry.ordinal or 0}")
            total += 1

    exports = []
    export_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if export_dir is not None:
        for symbol in export_dir.symbols:
            name = _decode(symbol.name)
            if name:
                exports.append(name)
            if len(exports) >= 500:
                break

    entry_rva = optional.AddressOfEntryPoint
    entry_section = None
    for section in pe.sections:
        start = section.VirtualAddress
        span = max(section.Misc_VirtualSize, section.SizeOfRawData)
        if start <= entry_rva < start + span:
            entry_section = _section_name(section)
            break

    stamp = header.TimeDateStamp
    compiled = datetime.fromtimestamp(stamp, UTC).isoformat() if stamp else None
    directories = optional.DATA_DIRECTORY
    signed = len(directories) > DIRECTORY_ENTRY_SECURITY and directories[DIRECTORY_ENTRY_SECURITY].Size > 0
    overlay_offset = pe.get_overlay_data_start_offset()

    result = {
        "format": "PE",
        "machine": MACHINE_NAMES.get(header.Machine, f"0x{header.Machine:04X}"),
        "subsystem": SUBSYSTEM_NAMES.get(optional.Subsystem, f"0x{optional.Subsystem:04X}"),
        "is_dll": bool(header.Characteristics & IMAGE_FILE_DLL),
        "entrypoint_rva": entry_rva,
        "entry_section": entry_section,
        "image_base": optional.ImageBase,
        "compile_timestamp": compiled,
        "compile_timestamp_raw": stamp,
        "signed": signed,
        "imphash": (pe.get_imphash() or None) if imports else None,
        "overlay_size": max(0, file_size - overlay_offset) if overlay_offset else 0,
        "tls_callbacks": _tls_callback_count(pe),
        "has_resources": hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"),
        "sections": sections,
        "imports": imports,
        "import_count": total,
        "exports": exports,
    }
    result["anomalies"] = pe_anomalies(result)
    return result


def pe_anomalies(pe: dict) -> list[dict]:
    anomalies: list[dict] = []

    def add(code: str, title: str, detail: str, severity: str = "medium") -> None:
        anomalies.append({"code": code, "title": title, "detail": detail, "severity": severity})

    packers = sorted({PACKER_SECTIONS[s["name"].lower()] for s in pe["sections"] if s["name"].lower() in PACKER_SECTIONS})
    if packers:
        add("packer_section", f"Packer section names ({', '.join(packers)})", "Section names match a known packer.", "high")

    for section in pe["sections"]:
        name = section["name"] or "(unnamed)"
        if section["entropy"] >= 7.2 and section["raw_size"] > 512:
            add(f"high_entropy:{name}", f"High entropy section {name}",
                f"Entropy {section['entropy']} suggests compressed or encrypted content.", "medium")
        if section["executable"] and section["writable"]:
            add(f"rwx:{name}", f"Writable and executable section {name}",
                "Code that can rewrite itself; common in unpacking stubs.", "medium")
        if section["raw_size"] == 0 and section["virtual_size"] > 4096 and section["executable"]:
            add(f"empty_raw:{name}", f"Empty executable section {name}",
                f"0 bytes on disk but {section['virtual_size']} bytes in memory: filled at runtime.", "high")
        if name.lower() not in STANDARD_SECTIONS and name.lower() not in PACKER_SECTIONS:
            add(f"nonstandard:{name}", f"Non-standard section name {name}", "Not a linker default.", "low")

    entry = (pe["entry_section"] or "").lower()
    if pe["entry_section"] is None:
        add("entry_outside", "Entry point outside all sections", "The entry point maps to no section.", "high")
    elif entry not in {".text", "code", ".code", "text"} and not pe["is_dll"]:
        add("entry_section", f"Entry point in {pe['entry_section']}", "Code normally starts in .text.", "low")

    if pe["import_count"] == 0 and not pe["is_dll"]:
        add("no_imports", "No import table", "APIs must be resolved at runtime, which hides capabilities.", "high")
    elif pe["import_count"] <= 5 and not pe["is_dll"]:
        add("few_imports", f"Minimal import table ({pe['import_count']})",
            "So few imports usually means a loader stub resolving the rest at runtime.", "medium")

    raw = pe["compile_timestamp_raw"]
    if raw and raw > datetime.now(UTC).timestamp():
        add("future_timestamp", "Compile timestamp in the future", "The PE timestamp has been forged.", "medium")
    elif raw and raw < 631152000:  # before 1990
        add("old_timestamp", "Implausibly old compile timestamp", "The PE timestamp has been forged or zeroed.", "low")

    if pe["tls_callbacks"]:
        add("tls_callbacks", f"{pe['tls_callbacks']} TLS callback(s)", "Code runs before the entry point.", "low")
    if pe["overlay_size"] > 1024 * 1024 and not pe["signed"]:
        add("overlay", f"Large overlay ({pe['overlay_size']} bytes)", "Data appended after the PE image.", "low")
    return anomalies


def parse_generic(binary, kind: str, file_size: int) -> dict:
    sections = [section_info(s, file_size) for s in list(binary.sections)[:MAX_SECTIONS]]
    imported = [f.name for f in binary.imported_functions if f.name][:MAX_IMPORTS]
    exported = [f.name for f in binary.exported_functions if f.name][:500]
    libraries = [str(lib if isinstance(lib, str) else getattr(lib, "name", lib)) for lib in binary.libraries][:200]
    anomalies = []
    for section in sections:
        if section["entropy"] >= 7.2 and section["raw_size"] > 512:
            anomalies.append({
                "code": f"high_entropy:{section['name']}",
                "title": f"High entropy section {section['name']}",
                "detail": f"Entropy {section['entropy']} suggests compressed or encrypted content.",
                "severity": "medium",
            })
    return {
        "format": kind,
        "sections": sections,
        "imports": {"(all)": imported},
        "import_count": len(imported),
        "libraries": libraries,
        "exports": exported,
        "anomalies": anomalies,
        "signed": False,
        "imphash": None,
    }


def command_pe(path: str) -> dict:
    import pefile

    size = Path(path).stat().st_size
    try:
        pe = pefile.PE(path, fast_load=False)
    except pefile.PEFormatError:
        pe = None
    except Exception:  # A malformed PE can fail deeper than PEFormatError.
        pe = None
    if pe is not None:
        try:
            return parse_pe(pe, size)
        finally:
            pe.close()

    # Not a readable PE: LIEF still covers ELF and Mach-O, and PE files pefile rejects.
    import lief

    lief.logging.disable()
    binary = lief.parse(path)
    if binary is None:
        return {"format": None, "error": "not a parsable PE, ELF or Mach-O file"}
    if isinstance(binary, lief.PE.Binary):
        return parse_pe_lief(binary, lief, size)
    if isinstance(binary, lief.ELF.Binary):
        return parse_generic(binary, "ELF", size)
    return parse_generic(binary, "MACHO", size)


def command_yara(path: str, rules_dir: str) -> dict:
    import yara

    sources = {p.stem: str(p) for p in sorted(Path(rules_dir).glob("*.yar"))}
    if not sources:
        return {"matches": [], "rule_files": 0}
    rules = yara.compile(filepaths=sources)
    matches = []
    for match in rules.match(path, timeout=60):
        strings = []
        for string in match.strings[:6]:
            instance = string.instances[0] if string.instances else None
            if instance is None:
                continue
            strings.append({
                "identifier": string.identifier,
                "offset": instance.offset,
                "text": bytes(instance.matched_data[:64]).decode("latin-1"),
            })
        meta = match.meta
        matches.append({
            "rule": match.rule,
            "tags": list(match.tags),
            "description": str(meta.get("description", "")),
            "family": str(meta.get("family", "")),
            "score": int(meta.get("score", 10)),
            "technique": str(meta.get("technique", "")),
            "strings": strings,
        })
    return {"matches": matches, "rule_files": len(sources)}


# Malware repositories publish samples in archives with these well-known passwords.
ARCHIVE_PASSWORDS = (b"infected", b"malware", b"virus", b"password")
MAX_ARCHIVE_MEMBERS = 64
CHUNK = 1024 * 1024


def _archive_password(archive, infos) -> tuple[bool, bytes | None]:
    """Return (opened, password) by test-reading one encrypted member."""
    probe = min((i for i in infos if i.flag_bits & 1), key=lambda i: i.compress_size, default=None)
    if probe is None:
        return True, None
    for password in ARCHIVE_PASSWORDS:
        archive.setpassword(password)
        try:
            with archive.open(probe) as handle:
                handle.read(1)
            return True, password
        except (RuntimeError, ValueError, OSError):
            continue
        except Exception:  # noqa: S112  (each library error here just means "wrong password")
            continue
    return False, None


def command_unzip(path: str, out_dir: str, max_bytes: str) -> dict:
    """Extract members to numbered files. Names from the archive never touch the filesystem."""
    import hashlib

    import pyzipper

    limit = int(max_bytes)
    resource.setrlimit(resource.RLIMIT_FSIZE, (limit + CHUNK, limit + CHUNK))
    with pyzipper.AESZipFile(path) as archive:
        infos = [i for i in archive.infolist() if not i.is_dir()]
        names = {i.filename for i in infos}
        if "[Content_Types].xml" in names:
            macros = any(n.lower().endswith("vbaproject.bin") for n in names)
            return {"status": "document", "macros": macros, "member_count": len(infos)}

        opened, password = _archive_password(archive, infos)
        if not opened:
            return {"status": "locked", "member_count": len(infos)}

        members, skipped, total = [], 0, 0
        for index, info in enumerate(infos[:MAX_ARCHIVE_MEMBERS]):
            target = Path(out_dir) / f"{index}.bin"
            digest = hashlib.sha256()
            size = 0
            head = b""
            try:
                with archive.open(info) as source, target.open("wb") as sink:
                    while chunk := source.read(CHUNK):
                        size += len(chunk)
                        total += len(chunk)
                        # Checked on real output, so a zip bomb stops here whatever its headers claim.
                        if size > limit or total > limit * 4:
                            raise OverflowError
                        if not head:
                            head = chunk[:8]
                        digest.update(chunk)
                        sink.write(chunk)
            except Exception:
                target.unlink(missing_ok=True)
                skipped += 1
                continue
            if size == 0:
                target.unlink(missing_ok=True)
                continue
            members.append({"file": target.name, "name": info.filename[-255:], "size": size, "sha256": digest.hexdigest(), "head": head.hex()})
    skipped += max(0, len(infos) - MAX_ARCHIVE_MEMBERS)
    return {"status": "extracted", "members": members, "skipped": skipped, "encrypted": password is not None,
            "password": password.decode() if password else None}


def main() -> None:
    apply_limits()
    command, path = sys.argv[1], sys.argv[2]
    try:
        if command == "pe":
            output = command_pe(path)
        elif command == "yara":
            output = command_yara(path, sys.argv[3])
        elif command == "unzip":
            output = command_unzip(path, sys.argv[3], sys.argv[4])
        else:
            raise ValueError(f"unknown command {command}")
    except Exception as exc:  # A hostile file may break any parser; report it as data.
        output = {"error": f"{type(exc).__name__}: {exc}"[:300]}
    json.dump(output, sys.stdout, default=str)


if __name__ == "__main__":
    main()
