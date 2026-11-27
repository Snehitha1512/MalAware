import {
  Check,
  Clipboard,
  Download,
  FileCheck2,
  Info,
  Loader2,
  Search,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { RollingNumber, TiltCard } from "../components/Motion";
import { ThreatBadge } from "../components/Status";
import { rememberVerdict, type Report } from "../data/types";
import { ApiError } from "../services/api";
import { formatSize, scanService } from "../services/scanService";

const TABS = ["All", "Process", "File system", "Registry", "Memory", "Network", "Other"];
const ROW_LIMIT = 500;

export default function Results() {
  const { scanId } = useParams();
  const navigate = useNavigate();
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [tab, setTab] = useState("All");
  const [copied, setCopied] = useState(false);
  const [pdfBusy, setPdfBusy] = useState(false);
  const [pdfError, setPdfError] = useState<string | null>(null);

  useEffect(() => {
    if (!scanId) return;
    let cancelled = false;
    scanService
      .getReport(scanId)
      .then((r) => {
        if (cancelled) return;
        rememberVerdict(r.id, r.verdict);
        setReport(r);
      })
      .catch((e) => {
        if (cancelled) return;
        // Not finished yet (or failed): the progress page explains why.
        if (e instanceof ApiError && e.status === 409) navigate(`/analysis/${scanId}`, { replace: true });
        else setError(e instanceof Error ? e.message : "Could not load the report.");
      });
    return () => {
      cancelled = true;
    };
  }, [scanId, navigate]);

  const filtered = useMemo(() => {
    const q = query.toLowerCase();
    return (report?.api_calls ?? []).filter(
      (c) =>
        (tab === "All" || c.category === tab) &&
        `${c.api} ${c.module} ${c.category} ${c.detail}`.toLowerCase().includes(q),
    );
  }, [report, query, tab]);

  const generatePdf = async () => {
    if (!scanId) return;
    setPdfBusy(true);
    setPdfError(null);
    try {
      await scanService.downloadPdf(scanId);
    } catch (e) {
      setPdfError(e instanceof Error ? e.message : "Could not generate the PDF.");
    } finally {
      setPdfBusy(false);
    }
  };

  if (error)
    return (
      <div className="page">
        <p className="validation-error" role="alert">
          {error} <Link to="/history">Back to history</Link>
        </p>
      </div>
    );
  if (!report) return <div className="page"><p className="quiet-note">Loading report…</p></div>;

  const fi = report.file_info;
  const pred = report.prediction;
  const fam = pred?.family;
  const verdictLower = report.verdict.toLowerCase();
  const created = new Date(report.created_at);
  const VerdictIcon = report.verdict === "Benign" ? ShieldCheck : ShieldAlert;

  return (
    <div className="page">
      <div className="page-heading row-heading">
        <div>
          <div className="eyebrow">
            <span />
            Analysis report
          </div>
          <h1>{report.mode === "pdf_static" ? "PDF static findings" : "Behavioural findings"}</h1>
          <p>This is a research-oriented classification report, not an antivirus verdict.</p>
        </div>
        <div className="heading-actions">
          <span className="complete-pill">
            <Check size={15} />
            Analysis completed
          </span>
          <button className="primary-btn" onClick={generatePdf} disabled={pdfBusy}>
            {pdfBusy ? <Loader2 size={16} className="spin-icon" /> : <Download size={16} />}
            {pdfBusy ? "Generating…" : "Generate PDF"}
          </button>
        </div>
      </div>
      {pdfError && (
        <p className="validation-error" role="alert">
          {pdfError}
        </p>
      )}

      <section className="results-top">
        <TiltCard className={`verdict-card ${verdictLower}`}>
          <div className="verdict-orbit" />
          <div className="verdict-icon">
            <VerdictIcon />
          </div>
          <span>Classification</span>
          <h2>{report.verdict}</h2>
          <ThreatBadge verdict={report.verdict} />
          <p>{report.summary}</p>
          {report.mode === "pdf_static" && pred?.confidence != null && (
            <p>Model confidence: {(pred.confidence * 100).toFixed(1)}%</p>
          )}
          {report.score !== null && (
            <div className="score">
              <div>
                <RollingNumber value={Math.round(report.score * 100)} suffix="%" />
                <span>Malware probability</span>
              </div>
              <div className="score-track">
                <i style={{ width: `${report.score * 100}%` }} />
              </div>
            </div>
          )}
        </TiltCard>
        <section className="glass file-details">
          <div className="section-heading">
            <div>
              <span>Submitted sample</span>
              <h2>File details</h2>
            </div>
          </div>
          <dl>
            <div>
              <dt>File name</dt>
              <dd>{report.file_name}</dd>
            </div>
            <div>
              <dt>Size / type</dt>
              <dd>
                {formatSize(report.size_bytes)} · {fi.type}
              </dd>
            </div>
            <div>
              <dt>Scan ID</dt>
              <dd className="mono">{report.id}</dd>
            </div>
            <div>
              <dt>Submitted</dt>
              <dd>
                {created.toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" })}{" "}
                · {created.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}
              </dd>
            </div>
            {fi.machine && (
              <div>
                <dt>Architecture</dt>
                <dd>{fi.machine}</dd>
              </div>
            )}
            {fi.format && (
              <div>
                <dt>Input format</dt>
                <dd>{fi.format}</dd>
              </div>
            )}
            <div className="hash-row">
              <dt>SHA-256</dt>
              <dd className="mono">
                {report.sha256}
                <button
                  aria-label="Copy SHA-256"
                  onClick={() => {
                    navigator.clipboard?.writeText(report.sha256);
                    setCopied(true);
                  }}
                >
                  {copied ? <Check /> : <Clipboard />}
                </button>
              </dd>
            </div>
          </dl>
        </section>
      </section>

      {report.pdf_analysis && (
        <section className="glass api-card">
          <div className="section-heading"><div><span>Document structure</span><h2>PDF static analysis</h2></div></div>
          <div className="pred-grid">
            <div><span>Pages / version</span><strong>{fi.pages} · {fi.pdf_version}</strong></div>
            {Object.entries(report.pdf_analysis.structure).map(([k, v]) => <div key={k}><span>{k.replaceAll("_", " ")}</span><strong>{Number(v).toLocaleString()}</strong></div>)}
            {Object.entries(report.pdf_analysis.entropy).map(([k, v]) => <div key={k}><span>{k.replaceAll("_", " ")} entropy</span><strong>{Number(v).toFixed(3)} bits</strong></div>)}
          </div>
          <h3>Suspicious indicators</h3>
          <div className="pred-grid">{Object.entries(report.pdf_analysis.indicators).map(([k, v]) => <div key={k}><span>{k.replaceAll("_", " ")}</span><strong>{v ? "Detected" : "Not detected"}</strong></div>)}</div>
          <h3>PDF metadata</h3>
          <div className="pred-grid">{Object.entries(report.pdf_analysis.metadata).map(([k, v]) => <div key={k}><span>{k}</span><strong>{v || "—"}</strong></div>)}</div>
          <p className="table-footnote">Indicators and entropy are structural signals; neither alone establishes malicious intent.</p>
        </section>
      )}
      {report.mode !== "pdf_static" && <section className="glass api-card">
        <div className="section-heading">
          <div>
            <span>Ordered observations</span>
            <h2>Behavioural analysis</h2>
          </div>
          <div className="api-count">
            <RollingNumber value={report.api_call_total} />
            <span>calls captured</span>
          </div>
        </div>
        <div className="table-tools">
          <div className="tabs">
            {TABS.map((t) => (
              <button className={tab === t ? "active" : ""} onClick={() => setTab(t)} key={t}>
                {t}
              </button>
            ))}
          </div>
          <label className="search-box">
            <Search />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search API calls"
            />
          </label>
        </div>
        <div className="table-wrap api-table">
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>API / function</th>
                <th>Module</th>
                <th>Category</th>
                <th>Observation</th>
              </tr>
            </thead>
            <tbody>
              {filtered.slice(0, ROW_LIMIT).map((c) => (
                <tr key={c.order}>
                  <td>{c.order}</td>
                  <td className="mono api-name">{c.api}</td>
                  <td className="mono">{c.module || "—"}</td>
                  <td>{c.category}</td>
                  <td>{c.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {!filtered.length && <div className="empty-inline">No calls match these filters.</div>}
        </div>
        <p className="table-footnote">
          {filtered.length > ROW_LIMIT
            ? `Showing the first ${ROW_LIMIT} of ${filtered.length.toLocaleString()} matching calls. The PDF lists more. `
            : ""}
          {report.mode === "static"
            ? "API functions read from the executable’s import table; the file was not run. "
            : report.mode === "dynamic"
              ? "API calls captured by Frida while the sample ran in the VMware guest. "
              : "API calls exactly as supplied in the uploaded file. "}
          No raw content is rendered as HTML.
        </p>
      </section>}

      {(report.mode === "sequence" || report.mode === "dynamic") && pred && (
        <section className="glass pipeline-card">
          {pred.malware_probability !== null ? (
            <div className="pred-grid">
              <div>
                <span>Benign probability</span>
                <strong>{((pred.benign_probability ?? 0) * 100).toFixed(1)}%</strong>
              </div>
              <div>
                <span>Malware probability</span>
                <strong>{(pred.malware_probability * 100).toFixed(1)}%</strong>
              </div>
              <div>
                <span>API calls analysed</span>
                <strong>
                  {pred.input.api_calls_used} of {pred.input.api_calls_total}
                </strong>
              </div>
              <div>
                <span>Unknown API names</span>
                <strong>
                  {pred.input.unknown_tokens} ({(pred.input.unknown_ratio * 100).toFixed(1)}%)
                </strong>
              </div>
              <div>
                <span>Decision band</span>
                <strong>
                  {(pred.thresholds.malware_threshold * 100).toFixed(0)}% +/- {(pred.thresholds.inconclusive_band * 100).toFixed(0)}%
                </strong>
              </div>
              {pred.input.unknown_examples.length > 0 && (
                <div className="pred-family">
                  <span>Unknown API examples</span>
                  <strong>{pred.input.unknown_examples.join(", ")}</strong>
                </div>
              )}
              {fam && (
                <div className="pred-family">
                  <span>Predicted malware family</span>
                  <strong>
                    {fam.label} · {(fam.confidence * 100).toFixed(0)}%
                  </strong>
                  <small>
                    Also considered:{" "}
                    {fam.top
                      .slice(1)
                      .map((t) => `${t.label} ${(t.probability * 100).toFixed(0)}%`)
                      .join(", ")}
                  </small>
                  {fam.note && <small className="caution">{fam.note}</small>}
                </div>
              )}
              {pred.reason && <p className="quiet-note">{pred.reason}</p>}
            </div>
          ) : (
            <p className="quiet-note">{pred.reason}</p>
          )}
          <p>
            Only the first {pred.input.max_api_calls} calls are used, matching the data the model
            was trained on.
          </p>
        </section>
      )}

      <section className="report-grid">
        <section className="glass sandbox-card">
          <div className="section-heading">
            <div>
              <span>Evidence package</span>
              <h2>Analysis report</h2>
            </div>
            <span className="complete-pill">
              <FileCheck2 size={14} />
              Ready
            </span>
          </div>
          <div className="report-status ok">
            <FileCheck2 />
            <div>
              <strong>{report.mode_label}</strong>
              <p>
                Completed {new Date(report.completed_at).toLocaleString()}. The full report,
                including the ordered API calls, is available as a PDF.
              </p>
            </div>
          </div>
          <button className="secondary-btn" onClick={generatePdf} disabled={pdfBusy}>
            {pdfBusy ? <Loader2 className="spin-icon" /> : <Download />}
            {pdfBusy ? "Generating…" : "Generate PDF"}
          </button>
        </section>
        <section className="interpretation">
          <Info />
          <div>
            <strong>Interpretation note</strong>
            <p>
              No single API call proves malware. Legitimate software uses the same Windows APIs.
              Read the classification together with the behavioural evidence.
            </p>
          </div>
        </section>
      </section>
    </div>
  );
}
