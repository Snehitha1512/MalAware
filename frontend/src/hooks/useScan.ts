import { useEffect, useState } from "react";
import type { ScanDetail } from "../data/types";
import { scanService } from "../services/scanService";
import { ApiError } from "../services/api";

/** Polls a scan every second until it is Completed or Failed. */
export function useScan(scanId: string | undefined, intervalMs = 3000) {
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!scanId) return;
    let stopped = false;
    let timer: number | undefined;
    let failures = 0;

    const tick = async () => {
      try {
        const next = await scanService.get(scanId);
        if (stopped) return;
        failures = 0;
        setError(null);
        setScan(next);
        if (next.status === "Completed" || next.status === "Failed") return;
      } catch (e) {
        if (stopped) return;
        failures += 1;
        const notFound = e instanceof ApiError && e.status === 404;
        if (notFound || failures >= 3) {
          setError(e instanceof Error ? e.message : "Could not load this scan.");
          if (notFound) return;
        }
      }
      timer = window.setTimeout(tick, intervalMs);
    };
    tick();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [scanId, intervalMs]);

  return { scan, error };
}
