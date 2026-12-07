"""Static analysis of a program file — without ever executing it.

This is the "look before you run" layer: PE headers/imports, script
patterns and embedded URLs/IPs. It produces evidence for the report's
``static`` block; it never claims a program is safe or malicious, and it
never runs the analyzed file (reading bytes is the whole point).
"""

from __future__ import annotations

import hashlib
import math
import re
import struct
from collections import Counter
from pathlib import Path

_MAX_READ_BYTES = 32 * 1024 * 1024
_MAX_INDICATORS = 100
_MAX_URLS = 20

_URL_RE = re.compile(r"https?://[^\s\"'<>\)\]]+")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_STRING_RE = re.compile(rb"[ -~]{6,}")

_SCRIPT_KINDS = {
    ".bat": "batch",
    ".cmd": "batch",
    ".ps1": "powershell",
    ".sh": "shell",
    ".bash": "shell",
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".vbs": "vbscript",
    ".pl": "perl",
    ".rb": "ruby",
}

# (categoria, rótulo legível, regex) — padrões de comportamento, não veredito.
_SCRIPT_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "persistencia",
        "registo de arranque (Run key)",
        re.compile(r"currentversion\\run", re.IGNORECASE),
    ),
    (
        "persistencia",
        "tarefa agendada (schtasks)",
        re.compile(r"schtasks\s+/create", re.IGNORECASE),
    ),
    ("persistencia", "crontab", re.compile(r"\bcrontab\s+-", re.IGNORECASE)),
    (
        "persistencia",
        "serviço systemd ativado",
        re.compile(r"systemctl\s+enable", re.IGNORECASE),
    ),
    (
        "execucao_remota",
        "PowerShell codificado (-EncodedCommand)",
        re.compile(r"-(enc|encodedcommand)\b", re.IGNORECASE),
    ),
    (
        "execucao_remota",
        "FromBase64String",
        re.compile(r"frombase64string", re.IGNORECASE),
    ),
    (
        "execucao_remota",
        "Invoke-Expression / iex",
        re.compile(r"invoke-expression|\biex\s*\(", re.IGNORECASE),
    ),
    (
        "execucao_remota",
        "download via certutil",
        re.compile(r"certutil[^\\n]*-urlcache", re.IGNORECASE),
    ),
    (
        "execucao_remota",
        "download via bitsadmin",
        re.compile(r"bitsadmin\s+/transfer", re.IGNORECASE),
    ),
    (
        "execucao_remota",
        "DownloadString/DownloadFile",
        re.compile(r"download(string|file)", re.IGNORECASE),
    ),
    (
        "execucao_remota",
        "curl/wget ligado a shell",
        re.compile(r"\b(curl|wget)\b[^\\n]*\|\s*(sudo\s+)?(ba)?sh\b", re.IGNORECASE),
    ),
    ("execucao_remota", "rundll32", re.compile(r"\brundll32\b", re.IGNORECASE)),
    ("execucao_remota", "mshta", re.compile(r"\bmshta\b", re.IGNORECASE)),
    (
        "evasao",
        "janela escondida",
        re.compile(r"-windowstyle\s+hidden|-w\s+hidden", re.IGNORECASE),
    ),
    (
        "evasao",
        "desativar antivírus (Defender)",
        re.compile(
            r"disable.*monitoring|set-mppreference[^\\n]*disable", re.IGNORECASE
        ),
    ),
    (
        "evasao",
        "apagar cópias de segurança (VSS)",
        re.compile(r"vssadmin\s+delete\s+shadows", re.IGNORECASE),
    ),
    (
        "roubo_credenciais",
        "LSASS/mimikatz",
        re.compile(r"mimikatz|sekurlsa|lsass", re.IGNORECASE),
    ),
    (
        "roubo_credenciais",
        "bases de browsers (Login Data/Cookies)",
        re.compile(r"login data|cookies", re.IGNORECASE),
    ),
    (
        "roubo_credenciais",
        "área de transferência",
        re.compile(r"get-clipboard|clipboard", re.IGNORECASE),
    ),
    (
        "destrutivo",
        "apagamento recursivo",
        re.compile(
            r"del\s+/f\s+/s|rm\s+-rf\s+/|remove-item[^\\n]*-recurse[^\\n]*-force",
            re.IGNORECASE,
        ),
    ),
    (
        "destrutivo",
        "formatação/mkfs/dd",
        re.compile(r"\bformat\s+[a-z]:|mkfs|dd\s+if=", re.IGNORECASE),
    ),
    (
        "privilegio",
        "criar utilizador/admin",
        re.compile(r"net\s+(user|localgroup)[^\\n]*/add", re.IGNORECASE),
    ),
    (
        "privilegio",
        "elevação (RunAs/sudo su)",
        re.compile(r"-verb\s+runas|sudo\s+su\b", re.IGNORECASE),
    ),
]

_SUSPICIOUS_IMPORTS: list[tuple[str, str]] = [
    ("CreateRemoteThread", "injecao_processos"),
    ("NtCreateThreadEx", "injecao_processos"),
    ("RtlCreateUserThread", "injecao_processos"),
    ("VirtualAllocEx", "injecao_processos"),
    ("WriteProcessMemory", "injecao_processos"),
    ("QueueUserAPC", "injecao_processos"),
    ("RegSetValue", "persistencia"),
    ("RegCreateKey", "persistencia"),
    ("CreateService", "persistencia"),
    ("StartService", "persistencia"),
    ("URLDownloadToFile", "execucao_remota"),
    ("InternetOpen", "rede"),
    ("HttpSendRequest", "rede"),
    ("WSAConnect", "rede"),
    ("IsDebuggerPresent", "evasao"),
    ("CheckRemoteDebuggerPresent", "evasao"),
    ("CredEnumerate", "roubo_credenciais"),
    ("CryptUnprotectData", "roubo_credenciais"),
    ("SetWindowsHookEx", "captura_entrada"),
    ("GetAsyncKeyState", "captura_entrada"),
]

_INTERESTING_STRINGS = (
    "http://",
    "https://",
    "powershell",
    "appdata",
    "currentversion",
    "schtasks",
    "rundll32",
    ".exe",
    ".dll",
    "startup",
    "mimikatz",
)


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)


def _sha256_and_head(path: Path) -> tuple[str, bytes]:
    digest = hashlib.sha256()
    head = b""
    with path.open("rb") as fh:
        head = fh.read(64)
        digest.update(head)
        while chunk := fh.read(1 << 16):
            digest.update(chunk)
    return digest.hexdigest(), head


def _shebang_kind(head: bytes) -> str | None:
    if not head.startswith(b"#!"):
        return None
    first = head.splitlines()[0].decode("utf-8", "replace").lower()
    for token, kind in (
        ("python", "python"),
        ("powershell", "powershell"),
        ("pwsh", "powershell"),
        ("node", "javascript"),
        ("perl", "perl"),
        ("ruby", "ruby"),
        ("bash", "shell"),
        ("sh", "shell"),
    ):
        if token in first:
            return kind
    return "script"


def detect_kind(path: Path) -> str:
    """Classify a file by magic bytes first, extension second."""
    try:
        with path.open("rb") as fh:
            head = fh.read(64)
    except OSError:
        return "unknown"
    if head.startswith(b"MZ"):
        return "pe"
    if head.startswith(b"\x7fELF"):
        return "elf"
    kind = _shebang_kind(head)
    if kind:
        return kind
    return _SCRIPT_KINDS.get(path.suffix.lower(), "unknown")


def _parse_pe(data: bytes) -> dict:
    """Minimal PE parser: sections, imports, exports. Never trusts offsets."""
    result: dict = {"sections": [], "imported_dlls": [], "suspicious_imports": []}
    if len(data) < 0x40 or not data.startswith(b"MZ"):
        return result
    (pe_offset,) = struct.unpack_from("<I", data, 0x3C)
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        result["pe_malformed"] = True
        return result
    machine, n_sections, _stamp, _symtab, _nsyms, opt_size, characteristics = (
        struct.unpack_from("<HHIIIHH", data, pe_offset + 4)
    )
    result["machine"] = hex(machine)
    result["is_dll"] = bool(characteristics & 0x2000)
    opt = pe_offset + 24
    if opt + opt_size > len(data) or opt_size < 2:
        result["pe_malformed"] = True
        return result
    (magic,) = struct.unpack_from("<H", data, opt)
    is64 = magic == 0x20B
    # Data directories: PE32 has them at opt+96, PE32+ at opt+112.
    dd_base = opt + (112 if is64 else 96)
    dir_count = 16
    if dd_base + dir_count * 8 <= opt + opt_size:
        (dir_count,) = struct.unpack_from("<I", data, dd_base - 4)
    directories = []
    for index in range(min(dir_count, 16)):
        off = dd_base + index * 8
        if off + 8 > opt + opt_size or off + 8 > len(data):
            break
        rva, size = struct.unpack_from("<II", data, off)
        directories.append((rva, size))

    sections = []
    sect_base = opt + opt_size
    for i in range(n_sections):
        off = sect_base + i * 40
        if off + 40 > len(data):
            break
        name = data[off : off + 8].split(b"\x00")[0].decode("ascii", "replace")
        vsize, _vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        blob = data[raw_ptr : raw_ptr + raw_size] if raw_ptr < len(data) else b""
        sections.append(
            {
                "name": name,
                "virtual_size": vsize,
                "raw_size": raw_size,
                "entropy": _entropy(blob),
            }
        )
    result["sections"] = sections

    def rva_to_offset(rva: int) -> int | None:
        for i, sect in enumerate(sections):
            off = sect_base + i * 40
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
            span = max(vsize, raw_size)
            if vaddr <= rva < vaddr + span:
                return raw_ptr + (rva - vaddr)
        return None

    def cstring_at_rva(rva: int, limit: int = 256) -> str:
        off = rva_to_offset(rva)
        if off is None or off >= len(data):
            return ""
        end = data.find(b"\x00", off, min(len(data), off + limit))
        if end < 0:
            return ""
        return data[off:end].decode("ascii", "replace")

    # Exports: directory 0, fields NumberOfFunctions at +20.
    if directories and directories[0][0]:
        off = rva_to_offset(directories[0][0])
        if off is not None and off + 24 <= len(data):
            (count,) = struct.unpack_from("<I", data, off + 20)
            result["export_count"] = count

    # Imports: directory 1.
    result["import_count"] = 0
    if len(directories) > 1 and directories[1][0]:
        thunk_size = 8 if is64 else 4
        ordinal_flag = (1 << 63) if is64 else (1 << 31)
        desc = rva_to_offset(directories[1][0])
        seen_dlls = 0
        while desc is not None and desc + 20 <= len(data) and seen_dlls < 64:
            orig_thunk, _stamp2, _fwd, name_rva, first_thunk = struct.unpack_from(
                "<IIIII", data, desc
            )
            desc += 20
            if orig_thunk == 0 and name_rva == 0 and first_thunk == 0:
                break
            seen_dlls += 1
            dll = cstring_at_rva(name_rva)
            if dll:
                result["imported_dlls"].append(dll)
            thunk_rva = orig_thunk or first_thunk
            thunk_off = rva_to_offset(thunk_rva)
            functions: list[str] = []
            steps = 0
            while (
                thunk_off is not None
                and thunk_off + thunk_size <= len(data)
                and steps < 1024
            ):
                steps += 1
                fmt = "<Q" if is64 else "<I"
                (value,) = struct.unpack_from(fmt, data, thunk_off)
                thunk_off += thunk_size
                if value == 0:
                    break
                if value & ordinal_flag:
                    functions.append(f"ordinal#{value & 0xFFFF}")
                    continue
                name_off = rva_to_offset(value & 0x7FFFFFFF)
                if name_off is None or name_off + 2 >= len(data):
                    continue
                end = data.find(b"\x00", name_off + 2, min(len(data), name_off + 258))
                if end > 0:
                    functions.append(
                        data[name_off + 2 : end].decode("ascii", "replace")
                    )
            result["import_count"] += len(functions)
            for func in functions:
                for needle, category in _SUSPICIOUS_IMPORTS:
                    if needle.lower() in func.lower():
                        result["suspicious_imports"].append(
                            {"dll": dll, "function": func, "category": category}
                        )
                        break
    return result


def _scan_script_text(text: str) -> list[dict]:
    indicators: list[dict] = []
    seen: set[tuple[str, str, int]] = set()
    for lineno, line in enumerate(text.splitlines(), start=1):
        for category, label, pattern in _SCRIPT_PATTERNS:
            if pattern.search(line):
                key = (category, label, lineno)
                if key not in seen:
                    seen.add(key)
                    indicators.append(
                        {
                            "category": category,
                            "label": label,
                            "line": lineno,
                            "snippet": line.strip()[:160],
                        }
                    )
        if len(indicators) >= _MAX_INDICATORS:
            break
    return indicators


def _extract_urls_ips(text: str) -> tuple[list[str], list[str]]:
    urls: list[str] = []
    for match in _URL_RE.finditer(text):
        url = match.group(0)
        if url not in urls:
            urls.append(url[:160])
        if len(urls) >= _MAX_URLS:
            break
    ips: list[str] = []
    for match in _IP_RE.finditer(text):
        ip = match.group(0)
        if all(int(part) <= 255 for part in ip.split(".")) and ip not in ips:
            ips.append(ip)
        if len(ips) >= _MAX_URLS:
            break
    return urls, ips


def analyze_file(path: str | Path) -> dict:
    """Static evidence about one file. Raises OSError if unreadable."""
    target = Path(path)
    size = target.stat().st_size
    digest, _head = _sha256_and_head(target)
    kind = detect_kind(target)
    result: dict = {
        "kind": kind,
        "size_bytes": size,
        "sha256": digest,
        "indicators": [],
        "urls": [],
        "ips": [],
    }
    if kind == "unknown" and target.is_dir():
        result["kind"] = "bundle"
        return result

    read_limit = min(size, _MAX_READ_BYTES)
    with target.open("rb") as fh:
        data = fh.read(read_limit)
    if size > _MAX_READ_BYTES:
        result["truncated"] = True

    if kind == "pe":
        result.update(_parse_pe(data))
        hits: list[str] = []
        for raw in _STRING_RE.findall(data[: 2 * 1024 * 1024]):
            text = raw.decode("ascii", "replace")
            lowered = text.lower()
            if any(mark in lowered for mark in _INTERESTING_STRINGS):
                hits.append(text[:200])
            if len(hits) >= 50:
                break
        result["interesting_strings"] = hits
        joined = "\n".join(hits)
        result["urls"], result["ips"] = _extract_urls_ips(joined)
        for entry in result.get("suspicious_imports", []):
            result["indicators"].append(
                {
                    "category": entry["category"],
                    "label": f"importa {entry['function']} ({entry['dll']})",
                    "line": None,
                }
            )
    elif kind == "elf":
        result["entropy"] = _entropy(data)
        urls, ips = _extract_urls_ips(
            data[: 2 * 1024 * 1024].decode("utf-8", "replace")
        )
        result["urls"], result["ips"] = urls, ips
    elif kind in (*_SCRIPT_KINDS.values(), "script"):
        text = data.decode("utf-8", "replace")
        result["indicators"] = _scan_script_text(text)
        result["urls"], result["ips"] = _extract_urls_ips(text)
    else:
        # Unknown binary/text: still harvest URLs/IPs from printable strings.
        text = data[: 2 * 1024 * 1024].decode("utf-8", "replace")
        result["urls"], result["ips"] = _extract_urls_ips(text)
    result["indicators"] = result["indicators"][:_MAX_INDICATORS]
    return result


def explain_report(report) -> list[str]:
    """Plain-language sentences derived only from captured evidence."""
    lines: list[str] = []
    static = getattr(report, "static", None) or {}
    kind = static.get("kind")
    kind_labels = {
        "pe": "programa Windows (.exe/.dll)",
        "batch": "script batch do Windows (.bat/.cmd)",
        "powershell": "script PowerShell",
        "elf": "binário Linux (ELF)",
        "shell": "script shell",
        "python": "script Python",
        "javascript": "script JavaScript",
    }
    if kind:
        label = kind_labels.get(kind, f"ficheiro ({kind})")
        lines.append(f"Tipo de ficheiro: {label}.")
    for indicator in (static.get("indicators") or [])[:5]:
        where = f" (linha {indicator['line']})" if indicator.get("line") else ""
        lines.append(f"Análise estática: {indicator['label']}{where}.")
    if static.get("suspicious_imports"):
        lines.append(
            f"Importa {len(static['suspicious_imports'])} função(ões) sensível(is) "
            "(injeção de processos, persistência, rede ou evasão) — ver o bloco static."
        )

    files = report.files
    created = len(files.created)
    modified = len(files.modified)
    deleted = len(files.deleted)
    if created or modified or deleted:
        parts = []
        if created:
            parts.append(f"criou {created}")
        if modified:
            parts.append(f"modificou {modified}")
        if deleted:
            parts.append(f"apagou {deleted}")
        lines.append(
            "No sandbox, " + ", ".join(parts) + " ficheiro(s) — nada disto "
            "aconteceu no teu disco real."
        )
    else:
        lines.append("Não alterou ficheiros no sandbox.")

    attempts = report.network.attempts
    if attempts:
        destinations = ", ".join(
            f"{a.destination}:{a.port}" if a.port else a.destination
            for a in attempts[:5]
        )
        lines.append(f"Tentou ligar à rede: {destinations}.")
    elif report.network.mode.value == "none":
        lines.append("Sem tentativas de rede observadas (rede desligada).")

    if report.files_accessed:
        lines.append(
            f"Observado a abrir {len(report.files_accessed)} ficheiro(s) de dados."
        )
    if report.syscalls_blocked:
        lines.append(
            f"{len(report.syscalls_blocked)} tipo(s) de chamada perigosa falharam: "
            + ", ".join(report.syscalls_blocked[:5])
            + " (tentativas contidas pelo isolamento)."
        )
    if report.result.timed_out:
        lines.append("Não terminou dentro do tempo limite e foi parado.")
    elif report.result.killed_by_limit:
        lines.append(
            f"Foi parado por exceder um limite ({report.result.killed_by_limit})."
        )
    elif report.result.exit_code is not None:
        lines.append(f"Terminou com código {report.result.exit_code}.")
    for unavailable in report.monitors_unavailable[:3]:
        lines.append(f"Sem observação de: {unavailable}.")
    if report.output.truncated:
        lines.append("A saída foi cortada pelo limite de tamanho do perfil.")
    return lines


def enrich_report(report, target: str | Path) -> None:
    """Attach static analysis + plain-language explanation (best effort)."""
    if getattr(report, "static", None) is None:
        try:
            report.static = analyze_file(target)
        except Exception as exc:  # noqa: BLE001 -- static must never fail a run
            report.monitors_unavailable.append(f"análise estática: {exc}")
            report.static = None
    if not getattr(report, "explanation", None):
        report.explanation = explain_report(report)
