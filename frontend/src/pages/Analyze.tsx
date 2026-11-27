import { FileBox, FileText, LockKeyhole, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { useNavigate } from "react-router";
import FileUpload, { type UploadMode } from "../components/FileUpload";
import { scanService } from "../services/scanService";

export default function Analyze() {
  const navigate = useNavigate();
  const [mode, setMode] = useState<UploadMode>("exe");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dynamicAvailable, setDynamicAvailable] = useState(false);

  useEffect(() => {
    scanService.health().then((health) => setDynamicAvailable(health.dynamic_analysis_available)).catch(() => {});
  }, []);

  const start = async (file: File) => {
    setBusy(true);
    setError(null);
    try {
      const scan = mode === "api" ? await scanService.createFromSequence(file)
        : mode === "dynamic" ? await scanService.createDynamic(file)
        : await scanService.create(file);
      navigate(`/analysis/${scan.id}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Upload failed.");
      setBusy(false);
    }
  };

  return (
    <div className="page narrow-page">
      <div className="page-heading">
        <div className="eyebrow">
          <span />
          New analysis
        </div>
        <h1>Inspect a suspicious file</h1>
        <p>
          Submit a Windows executable, a PDF document, or a text file listing API calls, and
          follow the analysis from validation to report.
        </p>
      </div>
      <section className="glass upload-card">
        <div className="mode-toggle" role="tablist" aria-label="Input type">
          <button
            role="tab"
            disabled={!dynamicAvailable}
            aria-selected={mode === "dynamic"}
            title={dynamicAvailable ? "Runs the selected sample in the configured VMware guest" : "Enable dynamic analysis in backend/.env and restart the backend"}
            className={mode === "dynamic" ? "active" : ""}
            onClick={() => { setMode("dynamic"); setError(null); }}
          >
            <FileBox size={15} />
            Dynamic (VM)
          </button>
          <button
            role="tab"
            aria-selected={mode === "pdf"}
            className={mode === "pdf" ? "active" : ""}
            onClick={() => { setMode("pdf"); setError(null); }}
          >
            <FileText size={15} />
            PDF document
          </button>
          <button
            role="tab"
            aria-selected={mode === "exe"}
            className={mode === "exe" ? "active" : ""}
            onClick={() => {
              setMode("exe");
              setError(null);
            }}
          >
            <FileBox size={15} />
            Executable (.exe)
          </button>
          <button
            role="tab"
            aria-selected={mode === "api"}
            className={mode === "api" ? "active" : ""}
            onClick={() => {
              setMode("api");
              setError(null);
            }}
          >
            <FileText size={15} />
            API-call text file
          </button>
        </div>
        {!dynamicAvailable && <p className="quiet-note">Dynamic VMware analysis is disabled. Set DYNAMIC_ANALYSIS_ENABLED=true in backend/.env, then restart the backend to enable it.</p>}
        <FileUpload key={mode} mode={mode} busy={busy} onStart={start} />
        {error && (
          <p className="validation-error" role="alert">
            {error}
          </p>
        )}
      </section>
      <div className="security-notice">
        <LockKeyhole size={21} />
        <div>
          <strong>Handle samples responsibly</strong>
          <p>
            Uploaded files are stored under a neutral name and are never run on the host. Don’t
            upload confidential files without authorisation.
          </p>
        </div>
      </div>
      <div className="process-notes">
        <div>
          <ShieldCheck />
          <strong>Safe handling</strong>
          <span>Validated before analysis</span>
        </div>
        <div>
          <span className="step-number">02</span>
          <strong>Behaviour captured</strong>
          <span>Ordered API/function calls</span>
        </div>
        <div>
          <span className="step-number">03</span>
          <strong>Report</strong>
          <span>Classification and PDF export</span>
        </div>
      </div>
    </div>
  );
}
