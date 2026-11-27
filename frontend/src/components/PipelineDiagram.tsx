import {
  ArrowRight,
  Braces,
  BrainCircuit,
  ChartNoAxesColumnIncreasing,
  Database,
  ScanSearch,
} from "lucide-react";

const steps = [
  [ScanSearch, "Captured API", "Ordered sequence"],
  [Braces, "Preprocessing", "Tokens, first 100 calls"],
  [BrainCircuit, "Transformer", "Sequence encoder"],
  [Database, "Vector", "Pooled representation"],
  [ChartNoAxesColumnIncreasing, "Classifier", "Benign / malware"],
  [ScanSearch, "Family", "If malware"],
] as const;

export default function PipelineDiagram({ compact = false }: { compact?: boolean }) {
  return (
    <div className={`pipeline-diagram ${compact ? "compact" : ""}`}>
      {steps.map(([Icon, title, sub], i) => (
        <div className="pipeline-piece" key={title}>
          <div className="pipeline-node">
            <Icon size={21} />
            <strong>{title}</strong>
            <span>{sub}</span>
          </div>
          {i < steps.length - 1 && <ArrowRight className="pipeline-arrow" size={18} />}
        </div>
      ))}
    </div>
  );
}
