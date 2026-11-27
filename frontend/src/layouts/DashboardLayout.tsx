import {
  Activity,
  FileClock,
  LayoutDashboard,
  Menu,
  Plus,
  ScanLine,
  Wifi,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Link, NavLink, Outlet, useLocation } from "react-router";
import ConstellationBackground from "../components/ConstellationBackground";
import { scanService } from "../services/scanService";

const nav = [
  [LayoutDashboard, "Dashboard", "/dashboard"],
  [ScanLine, "New Analysis", "/analyze"],
  [FileClock, "Scan History", "/history"],
] as const;

export default function DashboardLayout() {
  const [open, setOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(() => {
    try {
      return localStorage.getItem("sidebar-collapsed") === "1";
    } catch {
      return false;
    }
  });
  const toggleSidebar = (hide: boolean) => {
    setCollapsed(hide);
    setOpen(!hide);
    try {
      localStorage.setItem("sidebar-collapsed", hide ? "1" : "0");
    } catch {}
  };
  const [online, setOnline] = useState(navigator.onLine);
  const [backendUp, setBackendUp] = useState<boolean | null>(null);
  const { pathname } = useLocation();
  useEffect(() => {
    let stop = false;
    const check = () =>
      scanService
        .health()
        .then(() => !stop && setBackendUp(true))
        .catch(() => !stop && setBackendUp(false));
    check();
    const t = window.setInterval(check, 10000);
    return () => {
      stop = true;
      window.clearInterval(t);
    };
  }, []);
  useEffect(() => {
    const update = () => setOnline(navigator.onLine);
    window.addEventListener("online", update);
    window.addEventListener("offline", update);
    return () => {
      window.removeEventListener("online", update);
      window.removeEventListener("offline", update);
    };
  }, []);
  const title =
    nav.find(([, , path]) => pathname.startsWith(path))?.[1] ??
    (pathname.startsWith("/results") ? "Analysis report" : "Analysis progress");
  return (
    <div className={`app-shell ${collapsed ? "collapsed" : ""}`}>
      <ConstellationBackground />
      <aside className={`sidebar ${open ? "open" : ""}`}>
        <div className="brand">
          <div className="brand-crop">
            <img src="/assets/malaware-logo.jpg" alt="MalAware shield" />
          </div>
          <div>
            <strong>MalAware</strong>
            <span>Behaviour intelligence</span>
          </div>
          <button
            className="close-nav"
            onClick={() => toggleSidebar(true)}
            aria-label="Hide sidebar"
          >
            <Menu />
          </button>
        </div>
        <nav>
          {nav.map(([Icon, label, to]) => (
            <NavLink key={to} to={to} onClick={() => setOpen(false)}>
              <Icon />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-version">
          <span>MalAware</span>
          <span>v1.0</span>
        </div>
      </aside>
      <div className="main-shell">
        <header className="topbar">
          <button className="menu-btn" onClick={() => toggleSidebar(false)} aria-label="Show sidebar">
            <Menu />
          </button>
          <div className="top-title">
            <span>Workspace</span>
            <strong>{title}</strong>
          </div>
          <div className="top-actions">
            <span className={`connection ${online && backendUp !== false ? "" : "offline"}`}>
              <span />
              <Wifi size={14} />
              {!online ? "Network offline" : backendUp === false ? "Backend offline" : backendUp ? "Backend connected" : "Connecting…"}
            </span>
            <Link className="primary-link" to="/analyze">
              <Plus size={17} />
              Analyse new file
            </Link>
          </div>
        </header>
        <main className="page-content" key={pathname}>
          <Outlet />
        </main>
        <nav className="bottom-nav">
          {nav.map(([Icon, label, to]) => (
            <NavLink key={to} to={to}>
              <Icon />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>
      </div>
      {open && (
        <button
          className="nav-scrim"
          onClick={() => setOpen(false)}
          aria-label="Close navigation"
        />
      )}
      <div className="online-toast">
        <Activity size={14} />
        MalAware backend
      </div>
    </div>
  );
}
