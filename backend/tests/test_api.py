import time

from conftest import make_pe, wait_done

SEQ = ["LdrLoadDll", "LdrGetProcedureAddress", "NtAllocateVirtualMemory", "NtClose",
       "RegOpenKeyExW", "RegQueryValueExW", "RegCloseKey", "NtCreateFile", "NtWriteFile",
       "GetSystemTimeAsFileTime", "LdrGetDllHandle", "NtOpenKey"] * 3


def test_health_and_model_info(client):
    assert client.get("/api/health").json()["status"] == "ok"
    info = client.get("/api/model/info").json()
    assert info["families"][0] == "adware" and len(info["families"]) == 11
    assert 0.85 < info["metrics"]["binary"]["accuracy"] < 0.97


def test_exe_static_flow_and_pdf(client):
    r = client.post("/api/scans", files={"file": ("calc.exe", make_pe())})
    assert r.status_code == 201
    scan = r.json()
    assert scan["id"].startswith("MA-") and len(scan["stages"]) == 6
    done = wait_done(client, scan["id"])
    assert done["status"] == "Completed" and done["verdict"] == "Benign"
    rep = client.get(f"/api/scans/{scan['id']}/report").json()
    assert rep["mode"] == "static" and rep["file_info"]["machine"].startswith("x86")
    assert rep["prediction"] is None
    pdf = client.get(f"/api/scans/{scan['id']}/report.pdf")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    assert "attachment" in pdf.headers["content-disposition"]


def test_exe_not_a_pe_fails_in_validation(client):
    r = client.post("/api/scans", files={"file": ("fake.exe", b"hello world, not a PE")})
    d = wait_done(client, r.json()["id"])
    assert d["status"] == "Failed" and "MZ" in d["error"] and d["stage_index"] == 1
    assert client.get(f"/api/scans/{d['id']}/report").status_code == 409


def test_rejects_wrong_extension_and_empty(client):
    assert client.post("/api/scans", files={"file": ("a.txt", b"x")}).status_code == 415
    assert client.post("/api/scans", files={"file": ("a.exe", b"")}).status_code == 400
    assert client.post("/api/scans/sequence", files={"file": ("a.exe", b"x")}).status_code == 415


def test_sequence_uses_model(client):
    r = client.post("/api/scans/sequence", files={"file": ("calls.txt", "\n".join(SEQ))})
    assert r.status_code == 201
    d = wait_done(client, r.json()["id"])
    assert d["status"] == "Completed"
    rep = client.get(f"/api/scans/{d['id']}/report").json()
    assert rep["mode"] == "sequence" and rep["api_call_total"] == len(SEQ)
    p = rep["prediction"]
    assert p["verdict"] == rep["verdict"] and 0 <= p["malware_probability"] <= 1
    assert abs(p["malware_probability"] + p["benign_probability"] - 1) < 1e-3
    assert client.get(f"/api/scans/{d['id']}/report.pdf").content.startswith(b"%PDF")


def test_short_sequence_is_inconclusive(client):
    r = client.post("/api/scans/sequence", files={"file": ("c.txt", "NtClose\nNtOpenKey\nLdrLoadDll")})
    d = wait_done(client, r.json()["id"])
    prediction = client.get(f"/api/scans/{d['id']}/report").json()["prediction"]
    assert prediction["input"]["api_calls_total"] == 3
    assert prediction["verdict"] == "Inconclusive"
    assert prediction["malware_probability"] is None
    assert "minimum 10" in prediction["reason"]


def test_unknown_api_names_are_inconclusive(client):
    calls = "\n".join(["NtClose"] * 6 + [f"UnknownApi{i}" for i in range(6)])
    r = client.post("/api/scans/sequence", files={"file": ("unknown.txt", calls)})
    d = wait_done(client, r.json()["id"])
    prediction = client.get(f"/api/scans/{d['id']}/report").json()["prediction"]
    assert prediction["input"]["unknown_ratio"] == 0.5
    assert prediction["verdict"] == "Inconclusive"
    assert prediction["malware_probability"] is None
    assert "not in the model's training vocabulary" in prediction["reason"]


def test_sequence_csv_row_and_bad_input(client):
    header = ",".join(f"API_{i:03d}" for i in range(1, 21))
    row = ",".join((SEQ * 2)[:20])
    r = client.post("/api/scans/sequence", files={"file": ("row.csv", f"{header}\n{row}\n")})
    assert r.status_code == 201
    rep_id = r.json()["id"]
    wait_done(client, rep_id)
    assert client.get(f"/api/scans/{rep_id}/report").json()["file_info"]["format"].startswith("Dataset CSV")
    assert client.post("/api/scans/sequence", files={"file": ("e.txt", "   ")}).status_code == 422
    assert client.post("/api/scans/sequence", files={"file": ("b.txt", b"ab\x00cd")}).status_code == 422
    assert client.post("/api/scans/sequence", files={"file": ("b.txt", "<script>alert(1)</script>")}).status_code == 422


def test_list_stats_and_404(client):
    client.post("/api/scans", files={"file": ("a.exe", make_pe())})
    r = client.post("/api/scans/sequence", files={"file": ("c.txt", "\n".join(SEQ))})
    wait_done(client, r.json()["id"])
    time.sleep(0.3)
    items = client.get("/api/scans").json()["items"]
    assert len(items) == 2 and items[0]["source"] == "api_text"
    st = client.get("/api/dashboard/stats").json()
    assert st["total"] == 2
    assert client.get("/api/scans/MA-0000-9999").status_code == 404
    assert client.get("/api/scans/../../etc/passwd").status_code == 404


def test_text_sequence_does_not_use_display_delays(client, monkeypatch):
    monkeypatch.setenv("PIPELINE_SECONDS", "3")
    from app.main import app
    from fastapi.testclient import TestClient
    with TestClient(app) as c:
        t0 = time.time()
        r = c.post("/api/scans/sequence", files={"file": ("c.txt", "\n".join(SEQ))})
        sid = r.json()["id"]
        while True:
            d = c.get(f"/api/scans/{sid}").json()
            if d["status"] == "Completed":
                break
            assert time.time() - t0 < 15
            time.sleep(0.1)
        assert time.time() - t0 < 2.8
        assert [s["label"] for s in d["stages"]] == [
            "File received", "Sequence validation", "Model classification",
            "Report generation", "Completed",
        ]
