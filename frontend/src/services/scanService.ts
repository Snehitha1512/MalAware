import { apiBlob, apiRequest } from "./api";
import type {
  DashboardStats,
  Report,
  Scan,
  ScanDetail,
  Verdict,
} from "../data/types";
import { rememberVerdict } from "../data/types";

/* eslint-disable @typescript-eslint/no-explicit-any */
export function formatSize(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

export function mapScan(raw: any): Scan {
  const d = new Date(raw.created_at);
  const scan: Scan = {
    id: raw.id,
    file: raw.file,
    hash: raw.hash,
    sizeBytes: raw.size_bytes,
    size: formatSize(raw.size_bytes),
    createdAt: raw.created_at,
    date: d.toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" }),
    time: d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }),
    status: raw.status,
    verdict: raw.verdict as Verdict,
    score: raw.score ?? undefined,
    source: raw.source,
    error: raw.error,
  };
  if (scan.status === "Completed") rememberVerdict(scan.id, scan.verdict);
  return scan;
}

function mapDetail(raw: any): ScanDetail {
  return {
    ...mapScan(raw),
    stageIndex: raw.stage_index,
    stages: raw.stages,
    callsExtracted: raw.calls_extracted,
    callsPreview: raw.calls_preview,
    elapsedS: raw.elapsed_s,
    totalSeconds: raw.total_seconds,
  };
}

const upload = (path: string, file: File) => {
  const body = new FormData();
  body.append("file", file);
  return apiRequest<any>(path, { method: "POST", body }).then(mapDetail);
};

export const scanService = {
  /** Upload a statically analysed document. */
  create: (file: File) => upload("/api/scans", file),
  /** Upload a Windows executable for explicit VMware guest execution and Frida tracing. */
  createDynamic: (file: File) => upload("/api/scans/dynamic", file),
  /** Upload a text file of ordered API calls. */
  createFromSequence: (file: File) => upload("/api/scans/sequence", file),
  get: (id: string) => apiRequest<any>(`/api/scans/${id}`).then(mapDetail),
  getReport: (id: string) => apiRequest<Report>(`/api/scans/${id}/report`),
  list: () =>
    apiRequest<{ items: any[] }>("/api/scans").then((r) => r.items.map(mapScan)),
  getDashboardStats: () => apiRequest<DashboardStats>("/api/dashboard/stats"),
  health: () => apiRequest<{ status: string; dynamic_analysis_available: boolean }>("/api/health"),

  /** Downloads the PDF report to the user's computer. */
  async downloadPdf(id: string) {
    const blob = await apiBlob(`/api/scans/${id}/report.pdf`);
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `MalAware-Report-${id}.pdf`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  },
};
