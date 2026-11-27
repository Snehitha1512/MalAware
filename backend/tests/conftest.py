import struct
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def make_pe() -> bytes:
    """A tiny, valid, harmless PE32 image (no code, no imports) for tests."""
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0x5F000000, 0, 0, 0xE0, 0x102)
    opt = bytearray(0xE0)
    struct.pack_into("<H", opt, 0, 0x10B)               # PE32
    struct.pack_into("<I", opt, 28, 0x400000)           # ImageBase
    struct.pack_into("<I", opt, 32, 0x1000)             # SectionAlignment
    struct.pack_into("<I", opt, 36, 0x200)              # FileAlignment
    struct.pack_into("<I", opt, 56, 0x2000)             # SizeOfImage
    struct.pack_into("<I", opt, 60, 0x200)              # SizeOfHeaders
    struct.pack_into("<H", opt, 68, 3)                  # Subsystem console
    struct.pack_into("<I", opt, 92, 16)                 # NumberOfRvaAndSizes
    sec = struct.pack("<8sIIIIIIHHI", b".text", 0x1000, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    blob = bytes(dos) + b"PE\0\0" + coff + bytes(opt) + sec
    return blob.ljust(0x400, b"\0")


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("STORAGE_DIR", str(tmp_path / "storage"))
    monkeypatch.setenv("PIPELINE_SECONDS", "0")
    from app.main import app
    with TestClient(app) as c:
        yield c


def wait_done(client, scan_id, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        d = client.get(f"/api/scans/{scan_id}").json()
        if d["status"] in ("Completed", "Failed"):
            return d
        time.sleep(0.05)
    raise AssertionError("scan did not finish")
