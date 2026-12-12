import { Check, CircleDashed, Clock3, FileCode2, FileText, X } from "lucide-react";
import { useEffect } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { ScanStatusBadge } from "../components/Status";
import { useScan } from "../hooks/useScan";

export default function AnalysisProgress() {
  const { scanId } = useParams();
  const navigate = useNavigate();
  const { scan, error } = useScan(scanId);

  // As soon as the report is ready, open it.
  useEffect(() => {
    if (scan?.status !== "Completed") return;
    const t = window.setTimeout(() => navigate(`/results/${scan.id}`, { replace: true }), 1200);
    return () => window.clearTimeout(t);
  }, [scan?.status, scan?.id, navigate]);

  const failed = scan?.status === "Failed";
  const done = scan?.status === "Completed";
  const current = scan?.stages.find((s) => s.state === "Running" || s.state === "Failed");
  const Icon = scan?.source === "api_text" ? FileText : FileCode2;

  return (
    <div className="page progress-page">
      <div className="page-heading row-heading">
        <div>
          <div className="eyebrow">
            <span />
            {failed ? "Analysis stopped" : done ? "Analysis complete" : "Analysis in progress"}
          </div>
          <h1>
            {failed
              ? "The analysis could not finish"
              : done
                ? "Report ready"
                : scan?.source === "pdf" ? "Inspecting PDF structure"
                  : scan?.source === "dynamic_exe" ? "Tracing the VMware guest run"
                  : scan?.source === "api_text" ? "Classifying the API-call sequence"
                    : "Following the behaviour trail"}
          </h1>
          <p>Stages update only when the backend confirms them.</p>
        </div>
        {scan && <ScanStatusBadge status={scan.status} />}
      </div>

      {error && (
        <p className="validation-error" role="alert">
          {error} <Link to="/analyze">Start a new analysis</Link>
        </p>
      )}
      {!scan && !error && <p className="quiet-note">Connecting to the analysis backend…</p>}

      {scan && (
        <>
          <section className="glass scan-summary">
            <div className="file-icon large">
              <Icon />
            </div>
            <div>
              <span>File</span>
              <strong>{scan.file}</strong>
            </div>
            <div>
              <span>Scan ID</span>
              <strong className="mono">{scan.id}</strong>
            </div>
            <div>
              <span>Submitted</span>
              <strong>
                {scan.date} · {scan.time}
              </strong>
            </div>
            <div>
              <span>Current stage</span>
              <strong className={failed ? "danger-text" : "accent"}>
                {done ? "Completed" : (current?.label ?? "Queued")}
              </strong>
            </div>
          </section>

          <section className="glass timeline-card">
            <div className="section-heading">
              <div>
                <span>Backend pipeline</span>
                <h2>Analysis stages</h2>
              </div>
              {!done && !failed && (
                <span className="live-label">
                  <i />
                  {scan.elapsedS !== null && scan.totalSeconds > 0
                    ? `Processing · ${Math.min(scan.elapsedS, scan.totalSeconds).toFixed(0)}s of ~${scan.totalSeconds.toFixed(0)}s`
                    : "Processing"}
                </span>
              )}
            </div>
            <div className="timeline">
              {scan.stages.map((stage) => (
                <div className={`timeline-row ${stage.state.toLowerCase()}`} key={stage.key}>
                  <div className="timeline-node">
                    {stage.state === "Completed" ? (
                      <Check />
                    ) : stage.state === "Running" ? (
                      <CircleDashed />
                    ) : stage.state === "Failed" ? (
                      <X />
                    ) : (
                      <Clock3 />
                    )}
                  </div>
                  <div>
                    <strong>{stage.label}</strong>
                    <span>
                      {stage.state === "Running"
                        ? stage.detail
                        : stage.state === "Failed"
                          ? (scan.error ?? "Stopped")
                          : stage.state}
                    </span>
                  </div>
                  <span className={`stage-label ${stage.state.toLowerCase()}`}>{stage.state}</span>
                </div>
              ))}
            </div>
          </section>

          {scan.callsExtracted > 0 && (
            <section className="glass api-feed" aria-live="polite">
              <div className="section-heading">
                <div>
                  <span>Observed behaviour</span>
                  <h2>Ordered API calls</h2>
                </div>
                <div className="api-count">
                  <strong className="mono">{scan.callsExtracted.toLocaleString()}</strong>
                  <span>calls captured</span>
                </div>
              </div>
              <ol className="feed-list">
                {scan.callsPreview.map((name, i) => {
                  const n = scan.callsExtracted - scan.callsPreview.length + i + 1;
                  return (
                    <li key={n}>
                      <span className="mono feed-index">{String(n).padStart(3, "0")}</span>
                      <span className="mono">{name}</span>
                    </li>
                  );
                })}
              </ol>
            </section>
          )}

          {failed && (
            <section className="glass failure-card" role="alert">
              <X />
              <div>
                <strong>{scan.error ?? "The analysis failed."}</strong>
                <p>Check the file and try again.</p>
              </div>
              <Link className="primary-link" to="/analyze">
                Try another file
              </Link>
            </section>
          )}
          {done && <p className="quiet-note">Report ready — opening it now…</p>}
          {!done && !failed && (
            <p className="quiet-note">
              You can leave this page. The backend keeps processing and the scan stays in your
              history.
            </p>
          )}
        </>
      )}
    </div>
  );
}
