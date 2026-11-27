"""Small pure helpers: PE inspection, API-call categorisation and text-file parsing."""
from __future__ import annotations

import csv
import io
import re
from pathlib import Path
from typing import Any

from .model_service import clean_token

# ----------------------------------------------------------------------------
# Static PE inspection (the file is parsed, never executed)
# ----------------------------------------------------------------------------
_MACHINES = {0x14C: "x86 (32-bit)", 0x8664: "x64 (64-bit)", 0x1C0: "ARM", 0xAA64: "ARM64"}


def inspect_pe(path: Path) -> dict[str, Any]:
    """Return PE metadata and imported functions. Raises ValueError if not a valid PE."""
    try:
        import pefile
    except ImportError as exc:  # pragma: no cover
        raise ValueError("The 'pefile' package is not installed (pip install pefile).") from exc

    with open(path, "rb") as f:
        if f.read(2) != b"MZ":
            raise ValueError("Not a Windows executable: missing the 'MZ' header.")
    try:
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )
    except Exception as exc:
        raise ValueError(f"Not a valid PE file: {exc}") from exc

    imports: list[dict[str, str]] = []
    try:
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            dll = (entry.dll or b"unknown").decode("utf-8", errors="replace")
            for imp in entry.imports:
                name = (
                    imp.name.decode("utf-8", errors="replace")
                    if imp.name
                    else f"ordinal_{imp.ordinal}"
                )
                imports.append({"dll": dll, "api": name})
        info = {
            "type": "PE32+ executable" if pe.OPTIONAL_HEADER.Magic == 0x20B else "PE32 executable",
            "machine": _MACHINES.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine)),
            "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
            "compiled": int(pe.FILE_HEADER.TimeDateStamp),
            "sections": [
                {
                    "name": s.Name.rstrip(b"\0").decode("ascii", errors="replace"),
                    "virtual_size": int(s.Misc_VirtualSize),
                    "raw_size": int(s.SizeOfRawData),
                }
                for s in pe.sections
            ],
            "imports": imports,
            "import_count": len(imports),
            "dlls": sorted({i["dll"] for i in imports}),
        }
    finally:
        pe.close()
    return info


# ----------------------------------------------------------------------------
# Categorisation for the Results table
# ----------------------------------------------------------------------------
CATEGORIES = ["Process", "File system", "Registry", "Memory", "Network", "Other"]
_DETAIL = {
    "Process": "Process, thread or module operation",
    "File system": "File or directory operation",
    "Registry": "Registry key or value access",
    "Memory": "Memory allocation or mapping",
    "Network": "Network communication",
    "Other": "General system call",
}
_NET = ("socket", "connect", "send", "recv", "wsa", "internet", "http", "dns", "gethostby",
        "getaddrinfo", "bind", "listen", "accept", "urldownload", "wininet", "winhttp", "netshare")
_PROC = ("process", "thread", "shellexecute", "winexec", "terminate", "loadlibrary", "ldr",
         "getprocaddress", "getmodule", "createservice", "openservice", "exitprocess")
_MEM = ("virtual", "heap", "alloc", "mapviewofsection", "section", "memory", "protect",
        "globalfree", "localfree", "rtlmove")
_FILE = ("file", "directory", "findfirst", "findnext", "movefile", "copyfile", "deletefile",
         "createdirectory", "getdrivetype", "getvolume", "pathfind")


def categorize(api: str) -> str:
    n = api.lower()
    if any(k in n for k in _NET):
        return "Network"
    if n.startswith("reg") or (n.startswith(("nt", "zw")) and "key" in n) or "valuekey" in n:
        return "Registry"
    if any(k in n for k in _PROC):
        return "Process"
    if any(k in n for k in _MEM):
        return "Memory"
    if any(k in n for k in _FILE):
        return "File system"
    return "Other"


def describe(category: str) -> str:
    return _DETAIL[category]


def build_call_rows(calls: list[dict[str, str]], limit: int) -> list[dict[str, Any]]:
    rows = []
    for i, c in enumerate(calls[:limit], start=1):
        cat = categorize(c["api"])
        rows.append(
            {
                "order": i,
                "api": c["api"],
                "module": c.get("dll") or "",
                "category": cat,
                "detail": describe(cat),
            }
        )
    return rows


# ----------------------------------------------------------------------------
# Text-file parsing (API-call sequence input)
# ----------------------------------------------------------------------------
_NAME_OK = re.compile(r"^[A-Za-z_][A-Za-z0-9_@?.$]{0,127}$")
_API_COL = re.compile(r"^API_\d+$")
MAX_TOKENS = 100_000


def parse_api_file(raw: bytes) -> tuple[list[str], str]:
    """Return (ordered API names, format label). Raises ValueError for unusable input.

    Accepts either free text (one name per line, or separated by commas / spaces / pipes)
    or a CSV with API_001..API_100 columns like the training data (first data row is used).
    """
    if b"\x00" in raw[:4096]:
        raise ValueError("This looks like a binary file, not a text list of API calls.")
    text = raw.decode("utf-8-sig", errors="replace")

    first_line = text.lstrip().splitlines()[0] if text.strip() else ""
    if "API_001" in first_line:
        reader = csv.DictReader(io.StringIO(text))
        cols = sorted(
            [c for c in (reader.fieldnames or []) if _API_COL.match(c.strip())],
            key=lambda c: int(c.strip().split("_")[1]),
        )
        row = next(reader, None)
        if not cols or row is None:
            raise ValueError("CSV has an API_001 header but no data row.")
        tokens = [t for t in (clean_token(row.get(c)) for c in cols) if t]
        fmt = "Dataset CSV row (API_001 ... API_100)"
    else:
        parts = re.split(r"[,\s|;]+", text.strip())
        tokens = [t for t in (clean_token(p) for p in parts) if t]
        fmt = "Plain text list"

    if not tokens:
        raise ValueError("No API calls found in the file.")
    if len(tokens) > MAX_TOKENS:
        raise ValueError(f"Too many entries (limit {MAX_TOKENS:,}).")
    bad = [t for t in tokens[:2000] if not _NAME_OK.match(t)]
    if bad:
        raise ValueError(
            f"'{bad[0][:40]}' is not a valid API function name. "
            "Use one API call per line, e.g. NtCreateFile."
        )
    return tokens, fmt
