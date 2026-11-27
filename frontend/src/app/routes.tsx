import { createBrowserRouter, Navigate } from "react-router";
import DashboardLayout from "../layouts/DashboardLayout";
import Dashboard from "../pages/Dashboard";
import Analyze from "../pages/Analyze";
import AnalysisProgress from "../pages/AnalysisProgress";
import Results from "../pages/Results";
import History from "../pages/History";

export const router = createBrowserRouter([
  {
    path: "/",
    Component: DashboardLayout,
    children: [
      { index: true, element: <Navigate to="/dashboard" replace /> },
      { path: "dashboard", Component: Dashboard },
      { path: "analyze", Component: Analyze },
      { path: "analysis/:scanId", Component: AnalysisProgress },
      { path: "results/:scanId", Component: Results },
      { path: "history", Component: History },
      { path: "*", element: <Navigate to="/dashboard" replace /> },
    ],
  },
]);
