import { Activity, ArrowRight, CheckCircle2, Clock3, Radar, ShieldAlert } from "lucide-react";
import { Link } from "react-router";
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import { useEffect, useState } from "react";
import ScanTable from "../components/ScanTable";
import { RollingNumber, TiltCard } from "../components/Motion";
import type { DashboardStats, Scan } from "../data/types";
import { scanService } from "../services/scanService";

const EMPTY: DashboardStats = {
  total: 0,
  completed: 0,
  benign: 0,
  malicious: 0,
  inconclusive: 0,
  running: 0,
  failed: 0,
};

export default function Dashboard() {
  const [data, setData] = useState<DashboardStats>(EMPTY);
  const [scans, setScans] = useState<Scan[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let stop = false;
    const load = () =>
      Promise.all([scanService.getDashboardStats(), scanService.list()])
        .then(([st, list]) => {
          if (stop) return;
          setData(st);
          setScans(list);
          setError(null);
        })
        .catch((e) => !stop && setError(e instanceof Error ? e.message : "Could not load data."));
    load();
    const t = window.setInterval(load, 5000);
    return () => {
      stop = true;
      window.clearInterval(t);
    };
  }, []);

  const stats = [
    [Radar, "Total scans", data.total, "All submitted samples"],
    [CheckCircle2, "Benign", data.benign, "Completed classifications"],
    [ShieldAlert, "Malicious", data.malicious, "Completed classifications"],
    [Clock3, "Running", data.running, "Active or queued"],
  ] as const;
  const classified = data.benign + data.malicious + data.inconclusive;
  const chart = [
    { name: "Benign", value: data.benign, fill: "#34D399" },
    { name: "Malicious", value: data.malicious, fill: "#F43F5E" },
    { name: "Inconclusive", value: data.inconclusive, fill: "#F59E0B" },
  ];

  return (
    <div className="page">
      <section className="hero">
        <div className="hero-copy">
          <div className="eyebrow">
            <span />
            Behavioural malware analysis
          </div>
          <h1>
            See what a file <em>does</em>,<br />
            not just what it is.
          </h1>
          <p>
            MalAware examines executable behaviour through sandbox analysis and AI-powered API-call
            sequence classification.
          </p>
          <div className="hero-actions">
            <Link className="primary-link large" to="/analyze">
              Analyse a file <ArrowRight size={18} />
            </Link>
          </div>
        </div>
        <div className="hero-emblem">
          <div className="emblem-orbit orbit-one" />
          <div className="emblem-orbit orbit-two" />
          <div className="emblem-shield">
            <img src="/assets/malaware-emblem.png" alt="MalAware behavioural shield" />
          </div>
          <span className="float-label label-one">
            <i />
            API sequence captured
          </span>
          <span className="float-label label-two">
            <i />
            Threat analysis ready
          </span>
        </div>
      </section>
      {error && (
        <p className="validation-error" role="alert">
          {error}
        </p>
      )}
      <section className="stat-grid">
        {stats.map(([Icon, label, number, sub], i) => (
          <TiltCard className={`stat-card delay-${i}`} key={label}>
            <div className="stat-top">
              <Icon size={19} />
              <span>{i === 3 ? "Live" : "All time"}</span>
            </div>
            <RollingNumber value={number} />
            <strong>{label}</strong>
            <small>{sub}</small>
          </TiltCard>
        ))}
      </section>
      <section className="dashboard-grid">
        <TiltCard className="chart-card">
          <div className="section-heading">
            <div>
              <span>Classification mix</span>
              <h2>Completed scans</h2>
            </div>
          </div>
          <div className="chart-body">
            <div className="donut">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={classified ? chart.filter((x) => x.value > 0) : [{ name: "No scans yet", value: 1, fill: "#1F5F63" }]}
                    dataKey="value"
                    innerRadius={62}
                    outerRadius={82}
                    paddingAngle={4}
                    stroke="none"
                  >
                    {(classified ? chart.filter((x) => x.value > 0) : [{ name: "none", value: 1, fill: "#1F5F63" }]).map((x) => (
                      <Cell key={x.name} fill={x.fill} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      background: "#0D2B36",
                      border: "1px solid #1F5F63",
                      borderRadius: 12,
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
              <div className="donut-center">
                <RollingNumber value={classified} />
                <span>classified</span>
              </div>
            </div>
            <div className="chart-legend">
              {chart.map((x) => (
                <div key={x.name}>
                  <i style={{ background: x.fill }} />
                  <span>{x.name}</span>
                  <strong>{x.value}</strong>
                </div>
              ))}
              <p>Pending and failed scans are excluded.</p>
            </div>
          </div>
        </TiltCard>
        <TiltCard className="action-card">
          <div className="action-icon">
            <Activity />
          </div>
          <h2>Ready for a closer look?</h2>
          <p>Upload a Windows executable and follow each stage from validation to model result.</p>
          <Link to="/analyze">
            Start new analysis <ArrowRight size={18} />
          </Link>
        </TiltCard>
      </section>
      <section className="glass table-card">
        <div className="section-heading">
          <div>
            <span>Latest activity</span>
            <h2>Recent scans</h2>
          </div>
          <div>
            <Link className="text-link" to="/history">
              View all <ArrowRight size={15} />
            </Link>
          </div>
        </div>
        {scans.length ? (
          <ScanTable scans={scans.slice(0, 4)} />
        ) : (
          <div className="empty-inline">No scans yet. Start with “Analyse a file”.</div>
        )}
      </section>
    </div>
  );
}
