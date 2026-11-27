export type ScanStatus = "Completed" | "Running" | "Failed" | "Queued";
export type Verdict = "Benign" | "Malicious" | "Inconclusive" | "Pending";
export type ScanSource = "exe" | "dynamic_exe" | "api_text" | "pdf";
export type StageState = "Completed" | "Running" | "Waiting" | "Failed";

export type Scan = {
  id: string;
  file: string;
  hash: string;
  size: string;
  sizeBytes: number;
  date: string;
  time: string;
  createdAt: string;
  status: ScanStatus;
  verdict: Verdict;
  score?: number;
  source: ScanSource;
  error?: string | null;
};

export type Stage = {
  key: string;
  label: string;
  detail: string;
  state: StageState;
  seconds: number;
};

export type ScanDetail = Scan & {
  stageIndex: number;
  stages: Stage[];
  callsExtracted: number;
  callsPreview: string[];
  elapsedS: number | null;
  totalSeconds: number;
};

export type ApiCall = {
  order: number;
  api: string;
  module: string;
  category: string;
  detail: string;
};

export type Prediction = {
  verdict: Verdict;
  confidence?: number | null;
  malware_probability: number | null;
  benign_probability: number | null;
  reason: string | null;
  input: {
    api_calls_total: number;
    api_calls_used: number;
    max_api_calls: number;
    unknown_tokens: number;
    unknown_ratio: number;
    unknown_examples: string[];
  };
  thresholds: {
    malware_threshold: number;
    inconclusive_band: number;
  };
  family: null | {
    label: string;
    confidence: number;
    top: { label: string; probability: number }[];
    low_reliability: boolean;
    note: string | null;
  };
};

export type Report = {
  id: string;
  file_name: string;
  source: ScanSource;
  mode: "static" | "dynamic" | "sequence" | "pdf_static";
  mode_label: string;
  sha256: string;
  size_bytes: number;
  created_at: string;
  completed_at: string;
  verdict: Verdict;
  score: number | null;
  summary: string;
  api_call_total: number;
  api_calls: ApiCall[];
  prediction: Prediction | null;
  file_info: {
    type: string;
    pages?: number;
    pdf_version?: string;
    machine?: string;
    entry_point?: string;
    import_count?: number;
    dlls?: string[];
    format?: string;
    lines?: number;
  };
  pdf_analysis?: {
    metadata: Record<string, string | null>;
    indicators: Record<string, boolean>;
    structure: Record<string, number>;
    entropy: Record<string, number>;
  };
};

export type DashboardStats = {
  total: number;
  completed: number;
  benign: number;
  malicious: number;
  inconclusive: number;
  running: number;
  failed: number;
};

// Lets the animated background pick its colour for a scan the page has already loaded.
export const verdictCache = new Map<string, Verdict>();
const listeners = new Set<() => void>();
export const onVerdictChange = (cb: () => void) => {
  listeners.add(cb);
  return () => {
    listeners.delete(cb);
  };
};
export const rememberVerdict = (id: string, verdict: Verdict) => {
  if (verdictCache.get(id) !== verdict) {
    verdictCache.set(id, verdict);
    listeners.forEach((cb) => cb());
  }
};
