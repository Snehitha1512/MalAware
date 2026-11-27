import { FileBox, FileText, FileUp, Loader2, RefreshCw, Trash2 } from "lucide-react";
import { useRef, useState } from "react";
import { MagneticButton } from "./Motion";

export type UploadMode = "exe" | "dynamic" | "api" | "pdf";

const CONFIG = {
  exe: {
    extensions: [".exe"],
    cube: ".EXE",
    heading: "Drop it in.",
    sub: "We’ll handle it safely in the sandbox.",
    hint: "Windows executables only · .exe",
    error: "Only Windows .exe files are supported here.",
    Icon: FileBox,
  },
  dynamic: {
    extensions: [".exe"],
    cube: ".EXE",
    heading: "Run in the VMware guest.",
    sub: "The sample is transferred to the configured guest and executed there for Frida tracing.",
    hint: "Dynamic execution in the isolated guest Â· .exe",
    error: "Only Windows .exe files are supported for dynamic analysis.",
    Icon: FileBox,
  },
  api: {
    extensions: [".txt", ".csv", ".log"],
    cube: ".TXT",
    heading: "Drop your API-call list.",
    sub: "One API function per line, in the order the calls happened.",
    hint: "Text file · .txt .csv .log",
    error: "Please choose a .txt, .csv or .log file.",
    Icon: FileText,
  },
  pdf: {
    extensions: [".pdf"], cube: ".PDF", heading: "Drop a PDF.",
    sub: "We inspect its structure without opening active content.",
    hint: "PDF documents only · .pdf", error: "Only PDF files are supported here.", Icon: FileText,
  },
} as const;

export default function FileUpload({
  mode,
  busy,
  onStart,
}: {
  mode: UploadMode;
  busy?: boolean;
  onStart: (file: File) => void;
}) {
  const cfg = CONFIG[mode];
  const input = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [drag, setDrag] = useState(false);
  const invalid = !!file && !cfg.extensions.some((e) => file.name.toLowerCase().endsWith(e));
  const choose = (f?: File) => f && setFile(f);
  const Icon = cfg.Icon;
  return (
    <>
      <div
        className={`upload-zone ${drag ? "dragging" : ""}`}
        onDragOver={(e) => {
          e.preventDefault();
          setDrag(true);
        }}
        onDragLeave={() => setDrag(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDrag(false);
          choose(e.dataTransfer.files[0]);
        }}
      >
        <div className="portal-ring" />
        <div className="file-cube">
          <Icon size={36} />
          <span>{cfg.cube}</span>
        </div>
        <h2>{cfg.heading}</h2>
        <p>{cfg.sub}</p>
        <button className="secondary-btn" onClick={() => input.current?.click()}>
          <FileUp size={17} />
          Browse file
        </button>
        <input
          ref={input}
          type="file"
          accept={cfg.extensions.join(",")}
          hidden
          onChange={(e) => {
            choose(e.target.files?.[0]);
            e.target.value = "";
          }}
        />
        <span className="upload-hint">{cfg.hint}</span>
      </div>
      {file && (
        <div className={`selected-file ${invalid ? "invalid" : ""}`}>
          <div className="file-icon">
            <Icon size={22} />
          </div>
          <div>
            <strong>{file.name}</strong>
            <span>
              {file.size >= 1024 * 1024
                ? `${(file.size / 1024 / 1024).toFixed(2)} MB`
                : `${Math.max(1, Math.round(file.size / 1024))} KB`}{" "}
              · {invalid ? "Unsupported file type" : "Ready for validation"}
            </span>
          </div>
          <button onClick={() => input.current?.click()} aria-label="Replace">
            <RefreshCw size={18} />
          </button>
          <button onClick={() => setFile(null)} aria-label="Remove">
            <Trash2 size={18} />
          </button>
        </div>
      )}
      {invalid && <p className="validation-error">{cfg.error}</p>}
      <MagneticButton
        disabled={!file || invalid || busy}
        onClick={() => file && onStart(file)}
        className="start-btn"
      >
        {busy ? (
          <>
            <Loader2 size={16} className="spin-icon" /> Uploading…
          </>
        ) : (
          <>
            Start analysis <span aria-hidden="true">→</span>
          </>
        )}
      </MagneticButton>
    </>
  );
}
