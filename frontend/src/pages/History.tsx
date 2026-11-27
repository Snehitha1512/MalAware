import { CalendarDays, Search, SlidersHorizontal } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import ScanTable from "../components/ScanTable";
import type { Scan } from "../data/types";
import { scanService } from "../services/scanService";

export default function History() {
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let stop = false;
    const load = () =>
      scanService
        .list()
        .then((l) => {
          if (stop) return;
          setScans(l);
          setError(null);
        })
        .catch((e) => !stop && setError(e instanceof Error ? e.message : "Could not load scans."));
    load();
    const t = window.setInterval(load, 5000);
    return () => {
      stop = true;
      window.clearInterval(t);
    };
  }, []);
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("All statuses");
  const [verdict, setVerdict] = useState("All classifications");
  const shown = useMemo(
    () =>
      (scans ?? []).filter(
        (s) =>
          `${s.id} ${s.file} ${s.hash}`.toLowerCase().includes(query.toLowerCase()) &&
          (status === "All statuses" || s.status === status) &&
          (verdict === "All classifications" || s.verdict === verdict),
      ),
    [scans, query, status, verdict],
  );
  return (
    <div className="page">
      <div className="page-heading row-heading">
        <div>
          <div className="eyebrow">
            <span />
            Archive
          </div>
          <h1>Scan history</h1>
          <p>Search and review submitted samples and their latest confirmed state.</p>
        </div>
      </div>
      {error && (
        <p className="validation-error" role="alert">
          {error}
        </p>
      )}
      <section className="glass history-card">
        <div className="history-tools">
          <label className="search-box wide">
            <Search />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search ID, file name or SHA-256"
            />
          </label>
          <label className="select-wrap">
            <SlidersHorizontal />
            <select value={status} onChange={(e) => setStatus(e.target.value)}>
              <option>All statuses</option>
              <option>Completed</option>
              <option>Running</option>
              <option>Failed</option>
            </select>
          </label>
          <label className="select-wrap">
            <select value={verdict} onChange={(e) => setVerdict(e.target.value)}>
              <option>All classifications</option>
              <option>Benign</option>
              <option>Malicious</option>
              <option>Inconclusive</option>
              <option>Pending</option>
            </select>
          </label>
          <button className="date-button">
            <CalendarDays />
            Any date
          </button>
        </div>
        {scans === null && !error ? (
          <div className="empty-inline">Loading scans…</div>
        ) : shown.length ? (
          <ScanTable scans={shown} detailed />
        ) : (
          <div className="empty-state">
            <div className="empty-illustration">
              <Search />
              <span />
              <span />
            </div>
            <h2>No matching scans</h2>
            <p>Try clearing a filter or search with a different file name.</p>
            <button
              className="secondary-btn"
              onClick={() => {
                setQuery("");
                setStatus("All statuses");
                setVerdict("All classifications");
              }}
            >
              Clear filters
            </button>
          </div>
        )}
        <div className="pagination">
          <span>
            Showing {shown.length} of {scans?.length ?? 0} scans
          </span>
          <div>
            <button disabled>Previous</button>
            <button className="active">1</button>
            <button disabled>Next</button>
          </div>
        </div>
      </section>
    </div>
  );
}
