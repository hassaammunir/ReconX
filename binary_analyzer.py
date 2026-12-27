"""ReconX binary analysis engine for authorised PE and ELF files.

Pure-Python static analysis (pefile / pyelftools / capstone) with optional YARA and Ghidra headless enrichment.
"""
from __future__ import annotations

import hashlib
import logging
import math
import re
import struct
from collections import Counter
from pathlib import Path

from app.core.configuration import RULES_DIR
from app.core.models import Finding

log = logging.getLogger("reconx.binary")

try:
    import pefile
except ImportError:  # pragma: no cover
    pefile = None
try:
    from elftools.elf.elffile import ELFFile
    from elftools.elf.dynamic import DynamicSection
    from elftools.elf.sections import SymbolTableSection
except ImportError:  # pragma: no cover
    ELFFile = None
try:
    import capstone
except ImportError:  # pragma: no cover
    capstone = None

MAX_STRINGS = 4000

SUSPICIOUS_APIS: dict[str, tuple[str, set[str]]] = {
    "Process injection": ("high", {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
                                   "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext", "NtUnmapViewOfSection",
                                   "RtlCreateUserThread", "NtWriteVirtualMemory"}),
    "Anti-debugging / evasion": ("medium", {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                                            "OutputDebugStringA", "GetTickCount", "ptrace", "NtSetInformationThread"}),
    "Keylogging / input capture": ("high", {"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState",
                                            "GetKeyState", "GetKeyboardState", "RegisterRawInputDevices"}),
    "Credential access": ("high", {"CredEnumerateA", "CredEnumerateW", "LsaRetrievePrivateData", "CryptUnprotectData",
                                   "MiniDumpWriteDump", "LogonUserA", "LogonUserW"}),
    "Persistence": ("medium", {"RegSetValueExA", "RegSetValueExW", "CreateServiceA", "CreateServiceW",
                               "ChangeServiceConfigA", "SHSetValue"}),
    "Command execution": ("medium", {"WinExec", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExW", "CreateProcessA",
                                     "CreateProcessW", "system", "execve", "execl", "execvp", "popen"}),
    "Network communication": ("low", {"InternetOpenA", "InternetOpenW", "InternetOpenUrlA", "InternetOpenUrlW",
                                      "WinHttpOpen", "URLDownloadToFileA", "URLDownloadToFileW", "WSAStartup", "socket",
                                      "connect", "send", "recv", "gethostbyname", "getaddrinfo", "HttpSendRequestA"}),
    "Dynamic code loading": ("low", {"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
                                     "GetProcAddress", "dlopen", "dlsym"}),
    "Cryptography": ("info", {"CryptEncrypt", "CryptDecrypt", "CryptAcquireContextA", "BCryptEncrypt", "BCryptDecrypt",
                              "EVP_EncryptInit_ex", "AES_encrypt"}),
    "Privilege manipulation": ("medium", {"AdjustTokenPrivileges", "OpenProcessToken", "ImpersonateLoggedOnUser",
                                          "DuplicateTokenEx", "setuid", "setgid"}),
}
UNSAFE_C_FUNCS = {"strcpy": "CWE-120", "strcat": "CWE-120", "sprintf": "CWE-134", "vsprintf": "CWE-134",
                  "gets": "CWE-242", "scanf": "CWE-120", "sscanf": "CWE-120", "strncpy": "CWE-170",
                  "lstrcpyA": "CWE-120", "lstrcpyW": "CWE-120", "lstrcatA": "CWE-120", "wcscpy": "CWE-120",
                  "memcpy": "CWE-119", "alloca": "CWE-770", "realpath": "CWE-120", "mktemp": "CWE-377",
                  "tmpnam": "CWE-377", "rand": "CWE-338", "printf": "CWE-134"}
STRING_CLASSES = [
    ("url", re.compile(r"https?://[\w.\-:]+(?:/[\w./%?=&\-]*)?", re.I)),
    ("ip", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("registry", re.compile(r"\b(HKEY_[A-Z_]+|HKLM|HKCU|SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run)", re.I)),
    ("path", re.compile(r"([A-Za-z]:\\[^\s\"]{3,}|/(?:etc|tmp|var|usr|bin|home|proc|dev)/[\w./\-]+)")),
    ("email", re.compile(r"[\w.+-]+@[\w-]+\.[\w.]{2,}")),
    ("command", re.compile(r"(cmd(\.exe)?\s+/c|powershell(\.exe)?\s+-(e|enc|nop|w)|/bin/(ba)?sh\s+-[ci]|nc\s+-e\s|/dev/tcp/|wget\s+http|curl\s+http|chmod\s+\+x|schtasks|vssadmin|bcdedit)", re.I)),
    ("crypto_wallet", re.compile(r"\b(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}\b")),
    ("secret", re.compile(r"(AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|password\s*=\s*\S+)", re.I)),
]
PACKER_SECTIONS = {"UPX0": "UPX", "UPX1": "UPX", ".aspack": "ASPack", ".adata": "ASPack", ".petite": "Petite",
                   ".nsp0": "NsPack", ".MPRESS1": "MPRESS", ".themida": "Themida", ".vmp0": "VMProtect",
                   ".vmp1": "VMProtect", ".enigma1": "Enigma"}


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum(c / n * math.log2(c / n) for c in counts.values()), 3)


def extract_strings(data: bytes, min_len: int = 5) -> list[dict]:
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        out.append({"offset": m.start(), "enc": "ascii", "value": m.group().decode("ascii")})
        if len(out) >= MAX_STRINGS:
            break
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data):
        out.append({"offset": m.start(), "enc": "utf16", "value": m.group().decode("utf-16le", errors="ignore")})
        if len(out) >= MAX_STRINGS * 2:
            break
    return out


def classify_strings(strings: list[dict]) -> dict[str, list[str]]:
    classes: dict[str, list[str]] = {}
    for s in strings:
        for name, rx in STRING_CLASSES:
            m = rx.search(s["value"])
            if m:
                bucket = classes.setdefault(name, [])
                if len(bucket) < 200 and m.group(0) not in bucket:
                    bucket.append(m.group(0) if name != "command" else s["value"][:200])
    if "ip" in classes:  # drop version-number-looking "IPs" like 1.0.0.0
        classes["ip"] = [ip for ip in classes["ip"] if all(int(p) <= 255 for p in ip.split(".")) and not ip.endswith(".0.0")]
    return classes


# ---------------------------------------------------------------- PE
def analyse_pe(path: Path, data: bytes) -> dict:
    pe = pefile.PE(data=data, fast_load=False)
    machine = pe.FILE_HEADER.Machine
    arch = {0x14c: "x86", 0x8664: "x86-64", 0x1c0: "ARM", 0xaa64: "ARM64"}.get(machine, hex(machine))
    is64 = pe.OPTIONAL_HEADER.Magic == 0x20b
    dll_chars = pe.OPTIONAL_HEADER.DllCharacteristics
    mitigations = {
        "ASLR (DYNAMIC_BASE)": bool(dll_chars & 0x0040),
        "High-entropy ASLR": bool(dll_chars & 0x0020) if is64 else None,
        "DEP (NX_COMPAT)": bool(dll_chars & 0x0100),
        "Control Flow Guard": bool(dll_chars & 0x4000),
        "SafeSEH / NO_SEH": True if is64 else bool(dll_chars & 0x0400) or _has_safeseh(pe),
        "Authenticode signature": pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].VirtualAddress != 0,
    }
    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode(errors="replace")
        raw = s.get_data()
        chars = s.Characteristics
        sections.append({"name": name, "vaddr": hex(s.VirtualAddress), "vsize": s.Misc_VirtualSize, "rawsize": s.SizeOfRawData,
                         "entropy": entropy(raw), "flags": ("R" if chars & 0x40000000 else "") +
                         ("W" if chars & 0x80000000 else "") + ("X" if chars & 0x20000000 else "")})
    imports = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode(errors="replace")
            for imp in entry.imports:
                name = imp.name.decode(errors="replace") if imp.name else f"ord_{imp.ordinal}"
                imports.append({"library": dll, "name": name, "address": hex(imp.address or 0)})
    exports = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for e in pe.DIRECTORY_ENTRY_EXPORT.symbols[:2000]:
            exports.append({"name": e.name.decode(errors="replace") if e.name else f"ord_{e.ordinal}",
                            "address": hex(pe.OPTIONAL_HEADER.ImageBase + e.address)})
    version_info = {}
    for fi in getattr(pe, "FileInfo", []) or []:
        for entry in fi:
            for st in getattr(entry, "StringTable", []):
                for k, v in st.entries.items():
                    version_info[k.decode(errors="replace")] = v.decode(errors="replace")
    pdb = ""
    for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
        entry = getattr(dbg, "entry", None)
        if entry is not None and hasattr(entry, "PdbFileName"):
            pdb = entry.PdbFileName.rstrip(b"\x00").decode(errors="replace")
    ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    ep_offset = pe.get_offset_from_rva(ep_rva) if ep_rva else 0
    text = next((s for s in pe.sections if s.Characteristics & 0x20000000), None)
    code = text.get_data() if text else b""
    code_va = pe.OPTIONAL_HEADER.ImageBase + (text.VirtualAddress if text else 0)
    import datetime
    ts = pe.FILE_HEADER.TimeDateStamp
    return {
        "format": "PE32+" if is64 else "PE32", "arch": arch, "bits": 64 if is64 else 32,
        "type": "DLL" if pe.FILE_HEADER.Characteristics & 0x2000 else "EXE",
        "subsystem": pefile.SUBSYSTEM_TYPE.get(pe.OPTIONAL_HEADER.Subsystem, str(pe.OPTIONAL_HEADER.Subsystem)),
        "compile_time": datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat() if ts else "",
        "image_base": hex(pe.OPTIONAL_HEADER.ImageBase), "entry_point": hex(pe.OPTIONAL_HEADER.ImageBase + ep_rva),
        "imphash": pe.get_imphash(), "pdb": pdb, "version_info": version_info, "mitigations": mitigations,
        "sections": sections, "imports": imports, "exports": exports,
        "_code": code, "_code_va": code_va, "_ep_offset": ep_offset, "_ep_va": pe.OPTIONAL_HEADER.ImageBase + ep_rva,
        "_cs": (capstone.CS_ARCH_X86, capstone.CS_MODE_64 if is64 else capstone.CS_MODE_32) if capstone and arch.startswith("x86") else None,
    }


def _has_safeseh(pe) -> bool:
    try:
        lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        return getattr(lc, "SEHandlerTable", 0) != 0
    except AttributeError:
        return False


# ---------------------------------------------------------------- ELF
def analyse_elf(path: Path, data: bytes) -> dict:
    import io
    elf = ELFFile(io.BytesIO(data))
    arch = elf.get_machine_arch()
    bits = elf.elfclass
    sections, imports, exports, symbols = [], [], [], []
    for s in elf.iter_sections():
        if not s.name:
            continue
        flags = s["sh_flags"]
        raw = s.data() if s["sh_type"] != "SHT_NOBITS" else b""
        sections.append({"name": s.name, "vaddr": hex(s["sh_addr"]), "vsize": s["sh_size"], "rawsize": len(raw),
                         "entropy": entropy(raw), "flags": ("A" if flags & 2 else "") + ("W" if flags & 1 else "") + ("X" if flags & 4 else "")})
        if isinstance(s, SymbolTableSection):
            for sym in s.iter_symbols():
                if not sym.name:
                    continue
                typ, bind = sym["st_info"]["type"], sym["st_info"]["bind"]
                if sym["st_shndx"] == "SHN_UNDEF" and s.name == ".dynsym":
                    imports.append({"library": "", "name": sym.name.split("@")[0], "address": ""})
                elif typ == "STT_FUNC" and bind in ("STB_GLOBAL", "STB_WEAK") and s.name == ".dynsym":
                    exports.append({"name": sym.name, "address": hex(sym["st_value"])})
                if typ == "STT_FUNC" and sym["st_value"]:
                    symbols.append({"name": sym.name, "address": hex(sym["st_value"]), "size": sym["st_size"]})
    needed = []
    relro = bind_now = False
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_GNU_RELRO":
            relro = True
        if isinstance(seg, DynamicSection) or seg["p_type"] == "PT_DYNAMIC":
            try:
                for tag in seg.iter_tags():
                    if tag.entry.d_tag == "DT_NEEDED":
                        needed.append(tag.needed)
                    if tag.entry.d_tag == "DT_BIND_NOW" or (tag.entry.d_tag == "DT_FLAGS_1" and tag.entry.d_val & 1):
                        bind_now = True
                    if tag.entry.d_tag == "DT_FLAGS" and tag.entry.d_val & 8:
                        bind_now = True
            except Exception:
                pass
    nx = True
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_GNU_STACK":
            nx = not bool(seg["p_flags"] & 1)
    names = {i["name"] for i in imports}
    mitigations = {
        "NX (non-exec stack)": nx,
        "PIE": elf["e_type"] == "ET_DYN",
        "RELRO": "Full" if relro and bind_now else ("Partial" if relro else False),
        "Stack canary": "__stack_chk_fail" in names,
        "FORTIFY_SOURCE": any(n.endswith("_chk") for n in names),
        "Stripped": not any(s.name == ".symtab" for s in elf.iter_sections()),
    }
    for imp in imports:
        imp["library"] = ", ".join(needed[:3]) if needed else ""
    text = elf.get_section_by_name(".text")
    cs = None
    if capstone:
        cs = {"x64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64), "x86": (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
              "ARM": (capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM),
              "AArch64": (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)}.get(arch)
    entry = elf["e_entry"]
    ep_offset = 0
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= entry < seg["p_vaddr"] + seg["p_filesz"]:
            ep_offset = entry - seg["p_vaddr"] + seg["p_offset"]
    return {
        "format": f"ELF{bits}", "arch": arch, "bits": bits, "type": elf["e_type"], "subsystem": elf["e_ident"]["EI_OSABI"],
        "compile_time": "", "image_base": "", "entry_point": hex(entry), "imphash": "", "pdb": "",
        "version_info": {"needed": ", ".join(needed)}, "mitigations": mitigations, "sections": sections,
        "imports": imports, "exports": exports[:2000], "symbols": symbols[:5000],
        "_code": text.data() if text else b"", "_code_va": text["sh_addr"] if text else 0,
        "_ep_offset": ep_offset, "_ep_va": entry, "_cs": cs,
    }


# ------------------------------------------------------- disassembly
PROLOGUES = [b"\x55\x48\x89\xe5", b"\x55\x89\xe5", b"\xf3\x0f\x1e\xfa\x55", b"\xf3\x0f\x1e\xfa\x41", b"\x48\x83\xec",
             b"\x40\x53\x48\x83\xec", b"\x48\x89\x5c\x24"]


def disassemble(data: bytes, info: dict, count: int = 120) -> list[dict]:
    cs_mode = info.get("_cs")
    if not capstone or not cs_mode:
        return []
    md = capstone.Cs(*cs_mode)
    ep_off = info.get("_ep_offset", 0)
    code = data[ep_off: ep_off + count * 15] if ep_off else info["_code"][: count * 15]
    base = info.get("_ep_va", 0) if ep_off else info.get("_code_va", 0)
    out = []
    for ins in md.disasm(code, base):
        out.append({"address": hex(ins.address), "bytes": ins.bytes.hex(), "mnemonic": ins.mnemonic, "op": ins.op_str})
        if len(out) >= count:
            break
    return out


def identify_functions(info: dict, limit: int = 3000) -> list[dict]:
    """Symbols when present; otherwise prologue scanning + direct call-target analysis on the code section."""
    if info.get("symbols"):
        return sorted(info["symbols"], key=lambda s: int(s["address"], 16))[:limit]
    code, base = info.get("_code", b""), info.get("_code_va", 0)
    if not code:
        return []
    starts: set[int] = set()
    for p in PROLOGUES:
        for m in re.finditer(re.escape(p), code[:8_000_000]):
            starts.add(m.start())
    # E8 rel32 calls that land inside the code section are strong function-start evidence
    for m in re.finditer(rb"\xe8", code[:4_000_000]):
        i = m.start()
        if i + 5 <= len(code):
            target = i + 5 + struct.unpack("<i", code[i + 1:i + 5])[0]
            if 0 <= target < len(code) and code[target:target + 1] in (b"\x55", b"\x48", b"\x40", b"\x53", b"\x56", b"\x57", b"\x41", b"\xf3"):
                starts.add(target)
    return [{"name": f"sub_{base + s:x}", "address": hex(base + s), "size": 0} for s in sorted(starts)[:limit]]


# --------------------------------------------------------------- YARA
def yara_scan(data: bytes, rules_dir: Path | None = None) -> list[dict]:
    try:
        import yara
    except ImportError:
        return [{"rule": "(yara-python not installed)", "tags": [], "meta": {}}]
    rules_dir = rules_dir or RULES_DIR / "yara"
    files = {p.stem: str(p) for p in rules_dir.glob("*.yar")}
    if not files:
        return []
    try:
        rules = yara.compile(filepaths=files)
    except yara.Error as e:
        return [{"rule": f"(rule compile error: {e})", "tags": [], "meta": {}}]
    return [{"rule": m.rule, "tags": list(m.tags), "meta": dict(m.meta),
             "strings": [str(s.identifier) for s in getattr(m, "strings", [])][:10]} for m in rules.match(data=data, timeout=60)]


# ---------------------------------------------------------------- main
def analyse_binary(path: str | Path, run_yara: bool = True) -> dict:
    path = Path(path)
    data = path.read_bytes()
    result = {"path": str(path), "name": path.name, "size": len(data), "md5": hashlib.md5(data).hexdigest(),
              "sha1": hashlib.sha1(data).hexdigest(), "sha256": hashlib.sha256(data).hexdigest(),
              "entropy": entropy(data), "errors": []}
    info: dict = {}
    try:
        if data[:2] == b"MZ" and pefile:
            info = analyse_pe(path, data)
        elif data[:4] == b"\x7fELF" and ELFFile:
            info = analyse_elf(path, data)
        else:
            info = {"format": "unknown", "arch": "unknown", "mitigations": {}, "sections": [], "imports": [], "exports": []}
            result["errors"].append("Not a PE or ELF file: only strings and entropy analysed")
    except Exception as e:
        result["errors"].append(f"parse error: {e}")
        info = {"format": "corrupt", "arch": "unknown", "mitigations": {}, "sections": [], "imports": [], "exports": []}
    result.update({k: v for k, v in info.items() if not k.startswith("_")})
    result["disassembly"] = disassemble(data, info) if info.get("_cs") else []
    result["functions"] = identify_functions(info) if info.get("_code") else info.get("symbols", [])
    strings = extract_strings(data)
    result["string_count"] = len(strings)
    result["strings"] = strings[:MAX_STRINGS]
    result["interesting_strings"] = classify_strings(strings)
    result["suspicious_apis"] = categorize_imports(result.get("imports", []))
    result["unsafe_functions"] = sorted({i["name"] for i in result.get("imports", []) if i["name"] in UNSAFE_C_FUNCS})
    result["packers"] = sorted({PACKER_SECTIONS[s["name"]] for s in result.get("sections", []) if s["name"] in PACKER_SECTIONS})
    if not result["packers"] and any(s["entropy"] > 7.2 and "X" in s["flags"] for s in result.get("sections", [])):
        result["packers"] = ["Unknown (high-entropy executable section)"]
    result["yara"] = yara_scan(data) if run_yara else []
    result["risk_score"], result["risk_factors"] = binary_risk(result)
    return result


def categorize_imports(imports: list[dict]) -> dict[str, list[str]]:
    names = {i["name"] for i in imports}
    out = {}
    for cat, (_, apis) in SUSPICIOUS_APIS.items():
        hit = sorted(names & apis)
        if hit:
            out[cat] = hit
    return out


def binary_risk(r: dict) -> tuple[float, list[str]]:
    """0-10 score from capabilities, hardening, packing and signatures (ReconX evidence-based scoring)."""
    score, factors = 0.0, []
    weights = {"high": 2.0, "medium": 1.0, "low": 0.4, "info": 0.1}
    for cat, apis in r.get("suspicious_apis", {}).items():
        w = weights[SUSPICIOUS_APIS[cat][0]]
        score += w
        factors.append(f"+{w:.1f} {cat}: {', '.join(apis[:4])}")
    for name, val in (r.get("mitigations") or {}).items():
        if val is False and name not in ("Stripped", "Authenticode signature"):
            score += 0.5
            factors.append(f"+0.5 missing mitigation: {name}")
    if r.get("packers"):
        score += 1.5
        factors.append(f"+1.5 packed/obfuscated: {', '.join(r['packers'])}")
    if r.get("unsafe_functions"):
        score += 0.3 * min(len(r["unsafe_functions"]), 5)
        factors.append(f"+{0.3 * min(len(r['unsafe_functions']), 5):.1f} unsafe C functions: {', '.join(r['unsafe_functions'][:6])}")
    hits = [y for y in r.get("yara", []) if not y["rule"].startswith("(")]
    if hits:
        score += 2.5 * len(hits)
        factors.append(f"+{2.5 * len(hits):.1f} YARA: {', '.join(h['rule'] for h in hits[:5])}")
    cmd = r.get("interesting_strings", {}).get("command")
    if cmd:
        score += 1.0
        factors.append("+1.0 embedded shell commands")
    return round(min(score, 10.0), 1), factors


def binary_findings(r: dict) -> list[Finding]:
    """Translate analysis into findings for the unified vulnerability database."""
    asset = f"binary:{r['name']} ({r['sha256'][:12]})"
    out = []
    for cat, apis in r.get("suspicious_apis", {}).items():
        sev = SUSPICIOUS_APIS[cat][0]
        if sev == "info":
            continue
        out.append(Finding(title=f"Binary capability: {cat}", severity=sev if sev != "high" else "medium", asset=asset,
                           source="binary.static", category="Binary analysis", confidence=0.6,
                           description=f"Imports associated with {cat.lower()}: {', '.join(apis)}.",
                           remediation="Confirm the capability is expected for this software.",
                           evidence=[("imports", ", ".join(apis))]))
    for name, val in (r.get("mitigations") or {}).items():
        if val is False and name not in ("Stripped", "Authenticode signature"):
            out.append(Finding(title=f"Binary hardening missing: {name}", severity="low", asset=asset,
                               source="binary.static", category="Binary hardening", confidence=0.95, cwe="CWE-693",
                               description=f"{r['name']} was built without {name}, making memory-corruption bugs easier to exploit.",
                               remediation="Rebuild with the mitigation enabled (e.g. /DYNAMICBASE /NXCOMPAT /guard:cf, -fPIE -pie -Wl,-z,relro,-z,now -fstack-protector-strong)."))
    if r.get("unsafe_functions"):
        out.append(Finding(title="Potentially unsafe C library functions imported", severity="low", asset=asset,
                           source="binary.static", category="Potential vulnerability pattern", confidence=0.4,
                           cwe=UNSAFE_C_FUNCS[r["unsafe_functions"][0]],
                           description=f"Imports: {', '.join(r['unsafe_functions'])}. These are common sources of buffer "
                                       "overflows and format-string bugs; review their call sites (Ghidra decompilation).",
                           remediation="Replace with bounded alternatives (strncpy_s, snprintf, fgets)."))
    for y in r.get("yara", []):
        if not y["rule"].startswith("("):
            out.append(Finding(title=f"YARA rule matched: {y['rule']}", severity=y["meta"].get("severity", "high"),
                               asset=asset, source="binary.yara", category="Malware / signature", confidence=0.85,
                               description=y["meta"].get("description", "Signature match."),
                               evidence=[("yara", str(y))]))
    if r.get("packers"):
        out.append(Finding(title="Packed or obfuscated binary", severity="medium", asset=asset, source="binary.static",
                           category="Binary analysis", confidence=0.7,
                           description=f"Packer indicators: {', '.join(r['packers'])}.",
                           remediation="Unpack before deeper analysis; packed binaries can hide malicious functionality."))
    for s in r.get("interesting_strings", {}).get("secret", [])[:5]:
        out.append(Finding(title="Hardcoded secret in binary", severity="high", asset=asset, source="binary.static",
                           category="A02 Cryptographic Failures", cwe="CWE-798", confidence=0.6,
                           description="A credential-like string is embedded in the binary.",
                           evidence=[("string", s[:12] + "…")]))
    return out


def compare_binaries(a: dict, b: dict) -> dict:
    """Binary comparison: what changed between two analyses (e.g. two versions of the same program)."""
    imp_a = {f"{i['library']}!{i['name']}" for i in a.get("imports", [])}
    imp_b = {f"{i['library']}!{i['name']}" for i in b.get("imports", [])}
    sec_a = {s["name"]: s for s in a.get("sections", [])}
    sec_b = {s["name"]: s for s in b.get("sections", [])}
    str_a = {s["value"] for s in a.get("strings", [])}
    str_b = {s["value"] for s in b.get("strings", [])}
    changed_sections = []
    for name in sorted(set(sec_a) | set(sec_b)):
        sa, sb = sec_a.get(name), sec_b.get(name)
        if not sa or not sb:
            changed_sections.append({"name": name, "change": "added" if sb else "removed"})
        elif sa["rawsize"] != sb["rawsize"] or abs(sa["entropy"] - sb["entropy"]) > 0.05:
            changed_sections.append({"name": name, "change": f"size {sa['rawsize']}→{sb['rawsize']}, "
                                                             f"entropy {sa['entropy']}→{sb['entropy']}"})
    mit = {k: (a.get("mitigations", {}).get(k), b.get("mitigations", {}).get(k))
           for k in set(a.get("mitigations", {})) | set(b.get("mitigations", {}))
           if a.get("mitigations", {}).get(k) != b.get("mitigations", {}).get(k)}
    union = len(str_a | str_b) or 1
    return {
        "identical": a["sha256"] == b["sha256"],
        "imports_added": sorted(imp_b - imp_a), "imports_removed": sorted(imp_a - imp_b),
        "sections_changed": changed_sections, "mitigations_changed": mit,
        "strings_added": sorted(str_b - str_a)[:300], "strings_removed": sorted(str_a - str_b)[:300],
        "string_similarity": round(len(str_a & str_b) / union, 3),
        "function_count": (len(a.get("functions", [])), len(b.get("functions", []))),
        "risk_score": (a.get("risk_score"), b.get("risk_score")),
        "suspicious_added": {k: v for k, v in b.get("suspicious_apis", {}).items() if k not in a.get("suspicious_apis", {})},
    }
