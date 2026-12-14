import { Suspense, lazy, useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertOctagon,
  BarChart3,
  Bell,
  ChevronRight,
  Globe,
  LogOut,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Play,
  Radar,
  RefreshCw,
  Shield,
  Users,
  X,
} from "lucide-react";
import {
  ApiError,
  getErrorMessage,
  getStoredToken,
  setStoredToken,
  setUnauthorizedHandler,
  uebaApi,
} from "./api/client";
import { AuthGate } from "./components/AuthGate";
import { shortHash } from "./components/Badges";
import { Button, ErrorBanner, LoadingBlock } from "./components/ui/Primitives";
import type { AuthSession, OverviewResponse, StatisticsResponse } from "./types/ueba";

const OverviewPanel = lazy(() =>
  import("./components/OverviewPanel").then((m) => ({ default: m.OverviewPanel }))
);
const BehavioralActivityPanel = lazy(() =>
  import("./components/BehavioralActivityPanel").then((m) => ({
    default: m.BehavioralActivityPanel,
  }))
);
const IpAnalyticsPanel = lazy(() =>
  import("./components/IpAnalyticsPanel").then((m) => ({ default: m.IpAnalyticsPanel }))
);
const EntityAnalyticsPanel = lazy(() =>
  import("./components/EntityAnalyticsPanel").then((m) => ({ default: m.EntityAnalyticsPanel }))
);
const AnomaliesPanel = lazy(() =>
  import("./components/AnomaliesPanel").then((m) => ({ default: m.AnomaliesPanel }))
);
const NetworkAndAuthPanel = lazy(() =>
  import("./components/NetworkAndAuthPanel").then((m) => ({ default: m.NetworkAndAuthPanel }))
);
const AlertsAndIncidentsPanel = lazy(() =>
  import("./components/AlertsAndIncidentsPanel").then((m) => ({ default: m.AlertsAndIncidentsPanel }))
);
const AnalysisTriggerModal = lazy(() =>
  import("./components/AnalysisTriggerModal").then((m) => ({ default: m.AnalysisTriggerModal }))
);

type TabId =
  | "overview"
  | "behavioral"
  | "entities"
  | "ips"
  | "anomalies"
  | "telemetry"
  | "incidents";

const TAB_META: Record<TabId, { label: string; subtitle: string }> = {
  overview: {
    label: "Overview",
    subtitle: "Security posture, high-risk entities, and recent anomaly detections",
  },
  behavioral: {
    label: "Behavioral Activity",
    subtitle:
      "New process execution, host access, off-shift activity, failed authentication, and reconnaissance",
  },
  ips: {
    label: "IP Intelligence",
    subtitle: "Network endpoint telemetry, external peer risk, and linked actors",
  },
  entities: {
    label: "Entity & Baselines",
    subtitle: "Entity discovery, behavioral feature trends, baselines, and relationships",
  },
  anomalies: {
    label: "Anomaly Signals",
    subtitle: "Rule, statistical, and ML behavioral findings with Elasticsearch evidence",
  },
  telemetry: {
    label: "Auth & Network",
    subtitle: "Logon types, network/firewall/DNS metrics, and Windows session activity",
  },
  incidents: {
    label: "Alerts & Incidents",
    subtitle: "Analyst triage queue, correlated multi-source incidents, and audit trail",
  },
};

export function App() {
  const [session, setSession] = useState<AuthSession | null>(null);
  const [checkingSession, setCheckingSession] = useState(true);
  const [sessionNotice, setSessionNotice] = useState<string | null>(null);
  const [startupError, setStartupError] = useState<string | null>(null);
  const [tab, setTab] = useState<TabId>("overview");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [statistics, setStatistics] = useState<StatisticsResponse | null>(null);
  const [selectedEntityHash, setSelectedEntityHash] = useState<string | null>(null);
  const [selectedIpHash, setSelectedIpHash] = useState<string | null>(null);
  const [analyzeOpen, setAnalyzeOpen] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [shellError, setShellError] = useState<string | null>(null);

  const clearAuthAndWorkspaceState = useCallback((notice: string | null = null) => {
    setStoredToken("");
    setSession(null);
    setOverview(null);
    setStatistics(null);
    setSelectedEntityHash(null);
    setSelectedIpHash(null);
    setAnalyzeOpen(false);
    setShellError(null);
    setStartupError(null);
    setMobileNavOpen(false);
    setTab("overview");
    setSessionNotice(notice);
  }, []);

  useEffect(() => {
    setUnauthorizedHandler((err) => {
      clearAuthAndWorkspaceState(
        err.detail && err.detail !== "Authentication required."
          ? `Session expired (${err.detail}). Please sign in again.`
          : "Your session expired or the API token was revoked. Please sign in again."
      );
    });
    return () => setUnauthorizedHandler(null);
  }, [clearAuthAndWorkspaceState]);

  const verifyStoredSession = useCallback(async () => {
    const existing = getStoredToken();
    if (!existing) {
      setCheckingSession(false);
      return;
    }
    setCheckingSession(true);
    setStartupError(null);
    try {
      const s = await uebaApi.authMe();
      setSession(s);
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        clearAuthAndWorkspaceState(
          "Stored session is no longer valid. Please sign in again."
        );
      } else {
        setStartupError(
          getErrorMessage(err, "Unable to reach UEBA backend to verify session.")
        );
      }
    } finally {
      setCheckingSession(false);
    }
  }, [clearAuthAndWorkspaceState]);

  useEffect(() => {
    verifyStoredSession();
  }, [verifyStoredSession]);

  const refreshAll = useCallback(async () => {
    if (!session) return;
    setRefreshing(true);
    setShellError(null);
    try {
      const [ov, st] = await Promise.all([uebaApi.overview(), uebaApi.statistics()]);
      setOverview(ov);
      setStatistics(st);
    } catch (err) {
      setShellError(getErrorMessage(err, "Failed to refresh dashboard data."));
    } finally {
      setRefreshing(false);
    }
  }, [session]);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  function openEntityDetail(hash: string) {
    setSelectedEntityHash(hash);
    setTab("entities");
    setMobileNavOpen(false);
  }

  function openIpDetail(hash: string) {
    setSelectedIpHash(hash);
    setTab("ips");
    setMobileNavOpen(false);
  }

  function handleLogout() {
    clearAuthAndWorkspaceState(null);
  }

  if (checkingSession) {
    return (
      <div className="min-h-screen bg-[#0D1117] flex items-center justify-center text-xs text-[#929EAD]">
        Verifying session...
      </div>
    );
  }

  if (startupError && !session) {
    return (
      <div className="min-h-screen bg-[#0D1117] flex items-center justify-center p-6">
        <div className="w-full max-w-md rounded-md bg-[#151B23] border border-[#28313D] p-5 space-y-4">
          <ErrorBanner message={startupError} />
          <div className="flex items-center justify-end gap-2">
            <Button type="button" variant="ghost" size="sm" onClick={handleLogout}>
              Sign Out
            </Button>
            <Button type="button" variant="primary" size="sm" onClick={verifyStoredSession}>
              Retry Session Check
            </Button>
          </div>
        </div>
      </div>
    );
  }

  if (!session) {
    return (
      <AuthGate
        sessionNotice={sessionNotice}
        onDismissNotice={() => setSessionNotice(null)}
        onAuthenticated={(s) => {
          setSessionNotice(null);
          setSession(s);
        }}
      />
    );
  }

  const navItems: Array<{
    id: TabId;
    label: string;
    icon: typeof Shield;
    analystOnly?: boolean;
    badge?: number;
  }> = [
    { id: "overview", label: "Overview", icon: Shield },
    { id: "behavioral", label: "Behavioral Activity", icon: Radar, analystOnly: true },
    { id: "ips", label: "IP Intelligence", icon: Globe, analystOnly: true },
    { id: "entities", label: "Entity & Baselines", icon: Users, analystOnly: true },
    {
      id: "anomalies",
      label: "Anomaly Signals",
      icon: Activity,
      analystOnly: true,
      badge: overview?.anomalies_detected,
    },
    { id: "telemetry", label: "Auth & Network", icon: BarChart3 },
    {
      id: "incidents",
      label: "Alerts & Incidents",
      icon: AlertOctagon,
      analystOnly: true,
      badge: overview?.open_alerts,
    },
  ];

  const isViewerOnly = session.role === "viewer";
  const visibleNav = navItems.filter((item) => !(isViewerOnly && item.analystOnly));
  const currentMeta = TAB_META[tab];
  const activeSelection =
    tab === "entities" && selectedEntityHash
      ? shortHash(selectedEntityHash)
      : tab === "ips" && selectedIpHash
      ? shortHash(selectedIpHash)
      : null;

  return (
    <div className="min-h-screen bg-[#0D1117] text-[#E2E8F0] flex">
      {/* Mobile Sidebar Backdrop */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/60 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 lg:static bg-[#10151C] border-r border-[#28313D] flex flex-col transition-all duration-150 shrink-0 ${
          sidebarCollapsed ? "lg:w-14" : "lg:w-56"
        } ${mobileNavOpen ? "w-56 translate-x-0" : "-translate-x-full lg:translate-x-0"}`}
      >
        {/* Sidebar Brand */}
        <div className="h-12 px-3 border-b border-[#28313D] flex items-center justify-between gap-2">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-7 h-7 rounded bg-[#1A222C] border border-[#28313D] flex items-center justify-center shrink-0">
              <Shield className="w-4 h-4 text-[#5B9E9A]" />
            </div>
            {!sidebarCollapsed && (
              <div className="min-w-0">
                <span className="font-semibold text-xs tracking-wide text-[#E2E8F0] block truncate">
                  UEBA-VELOX
                </span>
                <span className="text-[10px] text-[#687586] block truncate">
                  Behavioral SIEM
                </span>
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            className="lg:hidden p-1 rounded text-[#929EAD] hover:text-[#E2E8F0]"
            aria-label="Close navigation"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 p-2 space-y-0.5 overflow-y-auto" aria-label="Primary Navigation">
          {visibleNav.map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                title={sidebarCollapsed ? item.label : undefined}
                aria-label={item.label}
                aria-current={active ? "page" : undefined}
                onClick={() => {
                  setTab(item.id);
                  setMobileNavOpen(false);
                }}
                className={`group relative w-full flex items-center gap-2.5 px-2.5 py-2 rounded text-xs font-medium transition-colors focus:outline-none focus-visible:ring-1 focus-visible:ring-[#5B9E9A] ${
                  active
                    ? "bg-[#1A222C] text-[#E2E8F0]"
                    : "text-[#929EAD] hover:text-[#E2E8F0] hover:bg-[#151B23]"
                } ${sidebarCollapsed ? "lg:justify-center lg:px-0" : ""}`}
              >
                {active && (
                  <span
                    aria-hidden="true"
                    className="absolute left-0 top-1.5 bottom-1.5 w-0.5 rounded-r bg-[#5B9E9A]"
                  />
                )}
                <Icon
                  className={`w-4 h-4 shrink-0 ${
                    active ? "text-[#5B9E9A]" : "text-[#687586] group-hover:text-[#929EAD]"
                  }`}
                />
                {!sidebarCollapsed && (
                  <>
                    <span className="flex-1 text-left truncate">{item.label}</span>
                    {typeof item.badge === "number" && item.badge > 0 && (
                      <span className="px-1.5 py-0.5 rounded bg-[#0D1117] border border-[#28313D] text-[10px] tabular-nums text-[#929EAD]">
                        {item.badge}
                      </span>
                    )}
                  </>
                )}
              </button>
            );
          })}
        </nav>

        {/* Collapse Toggle */}
        <div className="hidden lg:flex p-2 border-t border-[#28313D] justify-end">
          <button
            type="button"
            onClick={() => setSidebarCollapsed((c) => !c)}
            title={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            className="w-full flex items-center justify-center gap-2 px-2 py-1.5 rounded text-[11px] text-[#687586] hover:text-[#E2E8F0] hover:bg-[#151B23] transition-colors"
          >
            {sidebarCollapsed ? (
              <PanelLeftOpen className="w-4 h-4" />
            ) : (
              <>
                <PanelLeftClose className="w-4 h-4" />
                <span>Collapse</span>
              </>
            )}
          </button>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar */}
        <header className="h-12 border-b border-[#28313D] bg-[#10151C] px-4 flex items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="lg:hidden p-1.5 rounded bg-[#151B23] border border-[#28313D] text-[#929EAD] hover:text-[#E2E8F0]"
              aria-label="Open navigation"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-1.5 text-xs min-w-0">
              <span className="hidden sm:inline text-[#687586]">UEBA-VELOX</span>
              <ChevronRight className="hidden sm:inline w-3.5 h-3.5 text-[#687586] shrink-0" />
              <h1 className="font-semibold text-[#E2E8F0] truncate">
                {currentMeta.label}
              </h1>
              {activeSelection && (
                <>
                  <ChevronRight className="w-3.5 h-3.5 text-[#687586] shrink-0" />
                  <span className="font-mono text-[11px] text-[#5B9E9A] truncate">
                    {activeSelection}
                  </span>
                </>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {!isViewerOnly && (overview?.open_alerts ?? 0) > 0 && (
              <button
                type="button"
                onClick={() => setTab("incidents")}
                title="View open behavioral alerts"
                className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#151B23] hover:bg-[#1A222C] border border-[#28313D] text-[11px] text-[#E2E8F0] transition-colors"
              >
                <Bell className="w-3.5 h-3.5 text-[#C89A4B]" />
                <span className="tabular-nums font-medium">
                  {overview?.open_alerts} open
                </span>
                {(overview?.critical_alerts ?? 0) > 0 && (
                  <span className="text-[#C95D5D] font-semibold tabular-nums">
                    ({overview?.critical_alerts} crit)
                  </span>
                )}
              </button>
            )}

            <div className="hidden sm:flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#151B23] border border-[#28313D] text-[11px]">
              <span className="text-[#929EAD] truncate max-w-[110px]" title={session.actor}>
                {session.actor}
              </span>
              <span className="px-1.5 py-0.2 rounded bg-[#1A222C] text-[#5B9E9A] font-semibold uppercase text-[10px]">
                {session.role}
              </span>
            </div>

            {session.role === "admin" && (
              <Button
                type="button"
                variant="primary"
                size="sm"
                onClick={() => setAnalyzeOpen(true)}
              >
                <Play className="w-3.5 h-3.5" />
                <span>Analyze</span>
              </Button>
            )}

            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={refreshAll}
              disabled={refreshing}
              title="Refresh dashboard overview and statistics"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? "animate-spin" : ""}`} />
              <span className="hidden sm:inline">Refresh</span>
            </Button>

            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={handleLogout}
              title="Sign out"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden md:inline">Sign Out</span>
            </Button>
          </div>
        </header>

        {/* Subheader Context Strip */}
        <div className="px-5 py-2.5 border-b border-[#28313D]/60 bg-[#0D1117] flex items-center justify-between gap-4">
          <p className="text-[11px] text-[#687586]">{currentMeta.subtitle}</p>
          <span className="text-[10px] font-mono text-[#687586] hidden sm:inline">
            TZ: UTC
          </span>
        </div>

        {/* Main Workspace */}
        <main className="flex-1 p-5 overflow-x-hidden">
          {shellError && (
            <div className="mb-4">
              <ErrorBanner message={shellError} onDismiss={() => setShellError(null)} />
            </div>
          )}

          <Suspense fallback={<LoadingBlock label="Loading module..." />}>
            {tab === "overview" && (
              <OverviewPanel
                overview={overview}
                statistics={statistics}
                onSelectEntity={openEntityDetail}
                onSelectIp={openIpDetail}
              />
            )}
            {tab === "behavioral" && (
              <BehavioralActivityPanel
                onSelectEntity={openEntityDetail}
                onSelectIp={openIpDetail}
              />
            )}
            {tab === "ips" && (
              <IpAnalyticsPanel
                selectedIpHash={selectedIpHash}
                onSelectIp={setSelectedIpHash}
                onInspectEntity={openEntityDetail}
              />
            )}
            {tab === "entities" && (
              <EntityAnalyticsPanel
                selectedEntityHash={selectedEntityHash}
                onSelectEntity={setSelectedEntityHash}
              />
            )}
            {tab === "anomalies" && <AnomaliesPanel onSelectEntity={openEntityDetail} />}
            {tab === "telemetry" && <NetworkAndAuthPanel stats={statistics} />}
            {tab === "incidents" && (
              <AlertsAndIncidentsPanel onSelectEntity={openEntityDetail} onMutated={refreshAll} />
            )}
          </Suspense>
        </main>
      </div>

      {session.role === "admin" && analyzeOpen && (
        <Suspense fallback={null}>
          <AnalysisTriggerModal
            open={analyzeOpen}
            onClose={() => setAnalyzeOpen(false)}
            onCompleted={refreshAll}
          />
        </Suspense>
      )}
    </div>
  );
}

export default App;
