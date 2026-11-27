import { ArrowUpRight } from "lucide-react";
import { Link } from "react-router";
import type { Scan } from "../data/types";
import { ScanStatusBadge, ThreatBadge } from "./Status";

export default function ScanTable({
  scans,
  detailed = false,
}: {
  scans: Scan[];
  detailed?: boolean;
}) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Scan ID</th>
            <th>File name</th>
            {detailed && <th>SHA-256</th>}
            <th>Date</th>
            <th>Status</th>
            <th>Classification</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {scans.map((scan) => (
            <tr key={scan.id}>
              <td className="mono accent">{scan.id}</td>
              <td className="file-cell">
                {scan.file}
                <span>{scan.size}</span>
              </td>
              {detailed && <td className="mono hash-cell">{scan.hash.slice(0, 12)}…</td>}
              <td>
                {scan.date}
                <span className="subcell">{scan.time}</span>
              </td>
              <td>
                <ScanStatusBadge status={scan.status} />
              </td>
              <td>
                <ThreatBadge verdict={scan.verdict} />
              </td>
              <td>
                <Link
                  className="row-link"
                  to={scan.status === "Completed" ? `/results/${scan.id}` : `/analysis/${scan.id}`}
                  aria-label={`View ${scan.id}`}
                >
                  <ArrowUpRight size={17} />
                </Link>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
