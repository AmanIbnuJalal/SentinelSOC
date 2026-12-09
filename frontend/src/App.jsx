import { useCallback, useEffect, useState } from "react";
import "./App.css";
import {
  fetchDashboardSummary,
  fetchSyncStatus,
  fetchVulnerabilities,
  fetchVulnerabilityDetail,
  lookupCveOnline,
  fetchNews,
  fetchNewsDetail,
  refreshNews,
  createAssistantConversation,
  listAssistantConversations,
  fetchAssistantConversation,
  sendAssistantMessage,
  clearAssistantConversation,
  fetchAssets,
  createAsset,
  updateAsset,
  deleteAsset,
  fetchAsset,
  fetchAssetMatches,
  adminLogin,
  triggerSync,
  updatePrioritizationConfig,
} from "./api";
import {
  CvssVsEpssScatterChart,
  EpssHistogramChart,
  SeverityDonutChart,
  TrendLineChart,
} from "./components/Charts";
import VulnerabilityModal from "./components/VulnerabilityModal";
import { formatDisplayDate, formatRelativeTime } from "./utils";

const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/i;

function App() {
  const [activePage, setActivePage] = useState("Dashboard");

  // Dashboard summary state
  const [summary, setSummary] = useState(null);
  const [summaryLoading, setSummaryLoading] = useState(true);
  const [summaryError, setSummaryError] = useState(null);
  const [trendWindow, setTrendWindow] = useState("30d");
  const [dashboardFeedTab, setDashboardFeedTab] = useState("top_priority");

  // Explorer state
  const [explorerData, setExplorerData] = useState({
    items: [],
    total: 0,
    page: 1,
    page_size: 20,
    total_pages: 1,
  });
  const [explorerLoading, setExplorerLoading] = useState(false);
  const [explorerError, setExplorerError] = useState(null);

  const [searchInput, setSearchInput] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [severity, setSeverity] = useState("All");
  const [priority, setPriority] = useState("All");
  const [kevFilter, setKevFilter] = useState("all");
  const [epssRange, setEpssRange] = useState("all");
  const [sortBy, setSortBy] = useState("priority");
  const [sortOrder, setSortOrder] = useState("asc");
  const [page, setPage] = useState(1);

  // Modal state
  const [selectedDetail, setSelectedDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState(null);
  const [lookupBusy, setLookupBusy] = useState(false);

  // Sync state
  const [syncOverview, setSyncOverview] = useState(null);
  const [syncActionMessage, setSyncActionMessage] = useState(null);

  // Cybersecurity news state
  const [newsData, setNewsData] = useState({ items: [], total: 0, page: 1, total_pages: 1 });
  const [newsLoading, setNewsLoading] = useState(false);
  const [newsError, setNewsError] = useState(null);
  const [newsSearch, setNewsSearch] = useState("");
  const [newsCategory, setNewsCategory] = useState("All");
  const [newsSort, setNewsSort] = useState("newest");
  const [newsRefreshMessage, setNewsRefreshMessage] = useState(null);
  const [selectedNews, setSelectedNews] = useState(null);
  const [newsDetailLoading, setNewsDetailLoading] = useState(false);

  // AI assistant state
  const [assistantMode, setAssistantMode] = useState("ask");
  const [assistantConversationId, setAssistantConversationId] = useState(null);
  const [assistantConversations, setAssistantConversations] = useState([]);
  const [assistantMessages, setAssistantMessages] = useState([]);
  const [assistantInput, setAssistantInput] = useState("");
  const [assistantLoading, setAssistantLoading] = useState(false);
  const [assistantError, setAssistantError] = useState(null);

  // Prioritization config editor state
  const [configForm, setConfigForm] = useState(null);
  const [configSaving, setConfigSaving] = useState(false);
  const [configMessage, setConfigMessage] = useState(null);

  const [assets, setAssets] = useState([]);
  const [assetMatches, setAssetMatches] = useState(null);
  const [selectedAsset, setSelectedAsset] = useState(null);
  const [editingAssetId, setEditingAssetId] = useState(null);
  const [assetForm, setAssetForm] = useState({
    name: "",
    vendor: "",
    product: "",
    product_version: "",
    environment: "",
    internet_facing: false,
    criticality: "medium",
    notes: "",
  });
  const [assetMessage, setAssetMessage] = useState(null);
  const [adminSession, setAdminSession] = useState(Boolean(localStorage.getItem("sentinelsoc_admin_token")));
  const [adminForm, setAdminForm] = useState({ username: "", password: "" });
  const [adminMessage, setAdminMessage] = useState(null);

  const loadSummary = useCallback(async () => {
    try {
      const data = await fetchDashboardSummary();
      setSummary(data);
      setSyncOverview(data.sync_overview);
      setSummaryError(null);
      if (data.prioritization_config && !configForm) {
        setConfigForm({
          p1_epss_min: data.prioritization_config.p1_epss_min,
          p1_cvss_min: data.prioritization_config.p1_cvss_min,
          p1_cvss_epss_min: data.prioritization_config.p1_cvss_epss_min,
          p2_cvss_min: data.prioritization_config.p2_cvss_min,
          p2_epss_min: data.prioritization_config.p2_epss_min,
        });
      }
    } catch (err) {
      setSummaryError(err.message || "Failed to connect to backend API.");
    } finally {
      setSummaryLoading(false);
    }
  }, [configForm]);

  const loadExplorer = useCallback(async () => {
    try {
      let epss_min;
      let epss_max;
      if (epssRange === "gte70") epss_min = 0.7;
      else if (epssRange === "gte50") epss_min = 0.5;
      else if (epssRange === "gte10") epss_min = 0.1;
      else if (epssRange === "lt10") epss_max = 0.0999;

      const data = await fetchVulnerabilities({
        q: debouncedSearch,
        severity,
        priority,
        kev: kevFilter,
        epss_min,
        epss_max,
        sort_by: sortBy,
        sort_order: sortOrder,
        page,
        page_size: 20,
      });
      setExplorerData(data);
      setExplorerError(null);
    } catch (err) {
      setExplorerError(err.message || "Failed to load vulnerabilities.");
    } finally {
      setExplorerLoading(false);
    }
  }, [debouncedSearch, severity, priority, kevFilter, epssRange, sortBy, sortOrder, page]);

  const loadNews = useCallback(async () => {
    setNewsLoading(true);
    try {
      const data = await fetchNews({
        q: newsSearch,
        category: newsCategory,
        sort: newsSort,
        page: newsData.page,
        page_size: 20,
      });
      setNewsData(data);
      setNewsError(null);
    } catch (err) {
      setNewsError(err.message || "Failed to load cybersecurity news.");
    } finally {
      setNewsLoading(false);
    }
  }, [newsSearch, newsCategory, newsSort, newsData.page]);

  // Debounce search input
  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedSearch(searchInput.trim());
      setPage(1);
    }, 300);
    return () => clearTimeout(timer);
  }, [searchInput]);

  // Initial load
  useEffect(() => {
    const timer = setTimeout(() => {
      void loadSummary();
    }, 0);
    return () => clearTimeout(timer);
  }, [loadSummary]);

  // Load explorer when on Vulnerabilities tab or filters change
  useEffect(() => {
    if (activePage !== "Vulnerabilities") return undefined;
    const timer = setTimeout(() => {
      setExplorerLoading(true);
      void loadExplorer();
    }, 0);
    return () => clearTimeout(timer);
  }, [activePage, loadExplorer]);

  useEffect(() => {
    if (activePage !== "Cybersecurity News") return undefined;
    const timer = setTimeout(() => {
      void loadNews();
    }, 0);
    return () => clearTimeout(timer);
  }, [activePage, loadNews]);

  useEffect(() => {
    if (activePage !== "Assets") return undefined;
    void (async () => {
      try {
        setAssets((await fetchAssets()).items);
      } catch (err) {
        setAssetMessage(err.message || "Failed to load assets.");
      }
    })();
    return undefined;
  }, [activePage]);

  useEffect(() => {
    if (activePage !== "AI Cybersecurity Assistant") return undefined;
    void listAssistantConversations()
      .then((data) => setAssistantConversations(data.items))
      .catch((err) => setAssistantError(err.message || "Failed to load chat history."));
    return undefined;
  }, [activePage]);

  // Poll sync status while a background sync is running
  useEffect(() => {
    if (!syncOverview?.is_syncing) return;
    const interval = setInterval(async () => {
      try {
        const status = await fetchSyncStatus();
        setSyncOverview(status);
        if (!status.is_syncing) {
          await loadSummary();
          if (activePage === "Vulnerabilities") {
            await loadExplorer();
          }
        }
      } catch {
        // ignore transient polling error
      }
    }, 3000);
    return () => clearInterval(interval);
  }, [syncOverview?.is_syncing, loadSummary, loadExplorer, activePage]);

  const handleOpenCve = async (cveId) => {
    setDetailLoading(true);
    setDetailError(null);
    setSelectedDetail(null);
    try {
      const detail = await fetchVulnerabilityDetail(cveId);
      setSelectedDetail(detail);
    } catch (err) {
      setDetailError(err.message || `Failed to load ${cveId}`);
    } finally {
      setDetailLoading(false);
    }
  };

  const handleLookupOnline = async () => {
    const term = searchInput.trim().toUpperCase();
    if (!CVE_PATTERN.test(term)) return;
    setLookupBusy(true);
    setDetailLoading(true);
    setDetailError(null);
    setSelectedDetail(null);
    try {
      const detail = await lookupCveOnline(term);
      setSelectedDetail(detail);
      loadExplorer();
      loadSummary();
    } catch (err) {
      setDetailError(err.message || `Lookup failed for ${term}`);
    } finally {
      setLookupBusy(false);
      setDetailLoading(false);
    }
  };

  const handleTriggerSync = async (source = "all") => {
    if (!adminSession) {
      setSyncActionMessage("Administrator login is required to synchronize sources.");
      setActivePage("Admin");
      return;
    }
    setSyncActionMessage(null);
    try {
      const res = await triggerSync(source);
      setSyncActionMessage(res.message);
      const status = await fetchSyncStatus();
      setSyncOverview(status);
    } catch (err) {
      setSyncActionMessage(err.message || "Failed to trigger synchronization.");
    }
  };

  const handleRefreshNews = async () => {
    if (!adminSession) {
      setNewsError("Administrator login is required to refresh news sources.");
      setActivePage("Admin");
      return;
    }
    setNewsLoading(true);
    setNewsRefreshMessage(null);
    try {
      const result = await refreshNews();
      setNewsRefreshMessage(
        `News refresh complete: ${result.collected} new articles; ${result.failed.length} sources failed.`
      );
      await loadNews();
    } catch (err) {
      setNewsError(err.message || "Failed to refresh cybersecurity news.");
    } finally {
      setNewsLoading(false);
    }
  };

  const ensureAssistantConversation = async () => {
    if (assistantConversationId) return assistantConversationId;
    const conversation = await createAssistantConversation(assistantMode);
    setAssistantConversationId(conversation.id);
    return conversation.id;
  };

  const handleAssistantMode = async (mode) => {
    setAssistantMode(mode);
    setAssistantMessages([]);
    setAssistantError(null);
    setAssistantInput("");
    setAssistantLoading(true);
    try {
      const conversation = await createAssistantConversation(mode);
      setAssistantConversationId(conversation.id);
      setAssistantConversations((prev) => [
        { id: conversation.id, mode, message_count: 0 },
        ...prev,
      ]);
    } catch (err) {
      setAssistantError(err.message || "Failed to start assistant conversation.");
    } finally {
      setAssistantLoading(false);
    }
  };

  const handleNewAssistantConversation = async () => {
    setAssistantLoading(true);
    setAssistantError(null);
    setAssistantMessages([]);
    try {
      const conversation = await createAssistantConversation(assistantMode);
      setAssistantConversationId(conversation.id);
      setAssistantConversations((prev) => [
        { id: conversation.id, mode: assistantMode, message_count: 0 },
        ...prev.filter((item) => item.id !== conversation.id),
      ]);
    } catch (err) {
      setAssistantError(err.message || "Failed to start a new conversation.");
    } finally {
      setAssistantLoading(false);
    }
  };

  const handleOpenAssistantConversation = async (conversationId) => {
    if (!conversationId) return;
    setAssistantLoading(true);
    setAssistantError(null);
    try {
      const conversation = await fetchAssistantConversation(conversationId);
      setAssistantConversationId(conversation.id);
      setAssistantMode(conversation.mode);
      setAssistantMessages(conversation.messages);
    } catch (err) {
      setAssistantError(err.message || "Failed to load conversation history.");
    } finally {
      setAssistantLoading(false);
    }
  };

  const handleSendAssistant = async (text) => {
    const content = (text ?? assistantInput).trim();
    if (!content) return;
    setAssistantLoading(true);
    setAssistantError(null);
    setAssistantMessages((prev) => [
      ...prev,
      { role: "user", content, references: [], created_at: new Date().toISOString() },
    ]);
    setAssistantInput("");
    try {
      const conversationId = await ensureAssistantConversation();
      const reply = await sendAssistantMessage(conversationId, content);
      setAssistantMessages((prev) => [...prev, reply]);
      setAssistantConversations((await listAssistantConversations()).items);
    } catch (err) {
      setAssistantError(err.message || "Assistant request failed.");
    } finally {
      setAssistantLoading(false);
    }
  };

  const handleClearAssistant = async () => {
    if (!assistantConversationId) {
      setAssistantMessages([]);
      return;
    }
    setAssistantLoading(true);
    try {
      await clearAssistantConversation(assistantConversationId);
      setAssistantMessages([]);
      setAssistantError(null);
    } catch (err) {
      setAssistantError(err.message || "Failed to clear assistant conversation.");
    } finally {
      setAssistantLoading(false);
    }
  };

  const handleCreateAsset = async (event) => {
    event.preventDefault();
    setAssetMessage(null);
    try {
      if (editingAssetId) {
        await updateAsset(editingAssetId, assetForm);
        setAssetMessage("Asset updated.");
      } else {
        await createAsset(assetForm);
        setAssetMessage("Asset registered.");
      }
      setEditingAssetId(null);
      setAssetForm({
        name: "", vendor: "", product: "", product_version: "",
        environment: "", internet_facing: false, criticality: "medium", notes: "",
      });
      setAssets((await fetchAssets()).items);
    } catch (err) {
      setAssetMessage(err.message || "Failed to register asset.");
    }
  };

  const handleEditAsset = (asset) => {
    setEditingAssetId(asset.id);
    setAssetForm({
      name: asset.name || "",
      vendor: asset.vendor || "",
      product: asset.product || "",
      product_version: asset.product_version || "",
      environment: asset.environment || "",
      internet_facing: Boolean(asset.internet_facing),
      criticality: asset.criticality || "medium",
      notes: asset.notes || "",
    });
    setAssetMessage(`Editing ${asset.name}.`);
  };

  const handleDeleteAsset = async (asset) => {
    if (!window.confirm(`Delete asset "${asset.name}"?`)) return;
    try {
      await deleteAsset(asset.id);
      setAssets((prev) => prev.filter((item) => item.id !== asset.id));
      setSelectedAsset(null);
      setAssetMatches(null);
      if (editingAssetId === asset.id) setEditingAssetId(null);
      setAssetMessage("Asset deleted.");
    } catch (err) {
      setAssetMessage(err.message || "Failed to delete asset.");
    }
  };

  const handleAdminLogin = async (event) => {
    event.preventDefault();
    setAdminMessage(null);
    try {
      const result = await adminLogin(adminForm.username, adminForm.password);
      localStorage.setItem("sentinelsoc_admin_token", result.access_token);
      setAdminSession(true);
      setAdminForm({ username: "", password: "" });
      setAdminMessage("Administrator session started.");
    } catch (err) {
      setAdminMessage(err.message || "Administrator login failed.");
    }
  };

  const handleSaveConfig = async (e) => {
    e.preventDefault();
    if (!configForm) return;
    setConfigSaving(true);
    setConfigMessage(null);
    try {
      const payload = {
        p1_epss_min: Number(configForm.p1_epss_min),
        p1_cvss_min: Number(configForm.p1_cvss_min),
        p1_cvss_epss_min: Number(configForm.p1_cvss_epss_min),
        p2_cvss_min: Number(configForm.p2_cvss_min),
        p2_epss_min: Number(configForm.p2_epss_min),
      };
      const res = await updatePrioritizationConfig(payload);
      setConfigMessage(
        `Updated thresholds and recalculated priorities for ${res.recalculated_count.toLocaleString()} CVEs.`
      );
      await loadSummary();
      if (activePage === "Vulnerabilities") {
        await loadExplorer();
      }
    } catch (err) {
      setConfigMessage(`Error: ${err.message}`);
    } finally {
      setConfigSaving(false);
    }
  };

  const pageTitle =
    activePage === "Dashboard" ? "Vulnerability Intelligence" : activePage;

  const isSyncing = Boolean(syncOverview?.is_syncing);
  const hasFeedErrors = Boolean(syncOverview?.has_errors);
  const lastUpdatedText = formatRelativeTime(syncOverview?.last_updated_at);

  const dashboardTableData = summary
    ? dashboardFeedTab === "latest"
      ? summary.latest_discovered
      : dashboardFeedTab === "modified"
      ? summary.recently_modified
      : summary.top_priority
    : [];

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">S</div>
          <div>
            <strong>SentinelSOC</strong>
            <span>Vulnerability Intelligence</span>
          </div>
        </div>

        <div className="nav-label">MONITORING</div>

        {["Dashboard", "Vulnerabilities", "Cybersecurity News", "AI Cybersecurity Assistant", "Assets", "Analytics", "Sources", "Admin"].map((item) => (
          <button
            key={item}
            className={`nav-item ${activePage === item ? "active" : ""}`}
            onClick={() => setActivePage(item)}
          >
            <span className="nav-icon">
              {item === "Dashboard"
                ? "⌂"
                : item === "Vulnerabilities"
                ? "◈"
                : item === "Analytics"
                ? "▥"
                : item === "Cybersecurity News"
                ? "◫"
                : item === "AI Cybersecurity Assistant"
                ? "✦"
                : item === "Assets"
                ? "▣"
                : item === "Admin"
                ? "⚿"
                : "◎"}
            </span>
            {item}
          </button>
        ))}

        <div className="sidebar-bottom">
          <div className={`system-status ${hasFeedErrors ? "degraded" : ""}`}>
            <span className={`status-dot ${isSyncing ? "syncing" : hasFeedErrors ? "error" : ""}`}></span>
            {isSyncing
              ? "Synchronizing feeds..."
              : hasFeedErrors
              ? "Feed error detected"
              : summary?.total_cves > 0
              ? "Intelligence engine active"
              : "Awaiting initial sync"}
          </div>

          <div className="analyst">
            <div className="avatar">SOC</div>
            <div>
              <strong>SentinelSOC</strong>
              <span>NVD • EPSS • KEV</span>
            </div>
          </div>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div>
            <div className="breadcrumb">Security Operations /</div>
            <h1>{pageTitle}</h1>
          </div>

          <div className="top-actions">
            <div
              className="update"
              title={syncOverview?.last_updated_at ? `Last sync: ${syncOverview.last_updated_at}` : "Not synced yet"}
            >
              <span className={`live-dot ${isSyncing ? "syncing" : hasFeedErrors ? "error" : ""}`}></span>
              {isSyncing ? "Syncing live feeds..." : `Last sync: ${lastUpdatedText}`}
            </div>
            <button
              className="refresh"
              onClick={() => handleTriggerSync("all")}
              disabled={isSyncing}
            >
              {isSyncing ? "↻ Syncing..." : "↻ Refresh Feeds"}
            </button>
          </div>
        </header>

        {(summaryError || hasFeedErrors || syncActionMessage) && (
          <div className={`status-banner ${summaryError || hasFeedErrors ? "warn" : "info"}`}>
            <span>
              {summaryError
                ? `Backend connection error: ${summaryError}`
                : hasFeedErrors
                ? "One or more external intelligence feeds reported an error. Previously collected database records remain preserved. Check Sources for details."
                : syncActionMessage}
            </span>
            {syncActionMessage && !summaryError && !hasFeedErrors && (
              <button className="banner-close" onClick={() => setSyncActionMessage(null)}>
                ×
              </button>
            )}
          </div>
        )}

        {activePage === "Dashboard" && (
          <>
            <section className="hero">
              <div>
                <h2>Vulnerability Overview</h2>
                <p>
                  Correlating real-time CVE intelligence from NVD / NIST, FIRST EPSS exploitation
                  probability, and the CISA KEV catalog.
                </p>
              </div>
              <div className="hero-badge">
                <span></span>
                {summary
                  ? `${summary.total_cves.toLocaleString()} Correlated CVEs`
                  : "Connecting to Database..."}
              </div>
            </section>

            {summaryLoading && !summary ? (
              <div className="panel loading-panel">Loading real-time vulnerability statistics...</div>
            ) : summary ? (
              <>
                <section className="stats-grid five-col">
                  <StatCard
                    title="Total CVEs Collected"
                    value={summary.total_cves.toLocaleString()}
                    change={`${summary.unassessed_count.toLocaleString()} unassessed`}
                    icon="◈"
                  />
                  <StatCard
                    title="Critical Priority (P0)"
                    value={summary.p0_critical_count.toLocaleString()}
                    change={`${summary.critical_cvss_count.toLocaleString()} Critical CVSS`}
                    icon="!"
                    danger
                  />
                  <StatCard
                    title="High Priority (P1)"
                    value={summary.p1_high_count.toLocaleString()}
                    change="EPSS ≥ 70% or CVSS ≥ 9 & EPSS ≥ 50%"
                    icon="▲"
                    danger
                  />
                  <StatCard
                    title="CISA KEV Listed"
                    value={summary.kev_count.toLocaleString()}
                    change={`${summary.kev_ransomware_count.toLocaleString()} ransomware-linked`}
                    icon="◆"
                    warning
                  />
                  <StatCard
                    title="High EPSS (≥ 50%)"
                    value={summary.high_epss_count.toLocaleString()}
                    change={`${summary.very_high_epss_count.toLocaleString()} with EPSS ≥ 70%`}
                    icon="↗"
                    purple
                  />
                </section>

                <section className="analytics-grid">
                  <div className="panel trend-panel">
                    <div className="panel-header">
                      <div>
                        <h3>Vulnerability Discovery Trend</h3>
                        <span>
                          Published CVEs (solid) vs P0/P1 High-Priority (dashed) • Last{" "}
                          {trendWindow === "30d" ? "30" : "90"} days
                        </span>
                      </div>
                      <select
                        className="small-select"
                        value={trendWindow}
                        onChange={(e) => setTrendWindow(e.target.value)}
                      >
                        <option value="30d">30 Days</option>
                        <option value="90d">90 Days</option>
                      </select>
                    </div>

                    <TrendLineChart
                      series={trendWindow === "30d" ? summary.trend_30d : summary.trend_90d}
                    />
                  </div>

                  <div className="panel severity-panel">
                    <div className="panel-header">
                      <div>
                        <h3>CVSS Severity Distribution</h3>
                        <span>Calculated from stored NVD scores</span>
                      </div>
                    </div>

                    <SeverityDonutChart
                      distribution={summary.severity_distribution}
                      total={summary.total_cves}
                    />
                  </div>
                </section>

                <section className="analytics-grid">
                  <div className="panel scatter-panel">
                    <div className="panel-header">
                      <div>
                        <h3>CVSS Severity vs EPSS Exploitation Probability</h3>
                        <span>
                          Why CVSS alone is insufficient: high CVSS ≠ high exploitation probability;
                          KEV (gold) overrides low scores
                        </span>
                      </div>
                    </div>
                    <CvssVsEpssScatterChart
                      points={summary.cvss_vs_epss_points}
                      onSelectCve={handleOpenCve}
                    />
                  </div>

                  <div className="panel priority-panel">
                    <div className="panel-header">
                      <div>
                        <h3>Priority & KEV Breakdown</h3>
                        <span>Multi-source triage classification</span>
                      </div>
                    </div>

                    <div className="priority-list">
                      <PriorityRow
                        priority="P0"
                        label="Critical (CISA KEV)"
                        value={summary.priority_distribution.P0}
                        onClick={() => {
                          setPriority("P0");
                          setActivePage("Vulnerabilities");
                        }}
                      />
                      <PriorityRow
                        priority="P1"
                        label="High Priority"
                        value={summary.priority_distribution.P1}
                        onClick={() => {
                          setPriority("P1");
                          setActivePage("Vulnerabilities");
                        }}
                      />
                      <PriorityRow
                        priority="P2"
                        label="Medium Priority"
                        value={summary.priority_distribution.P2}
                        onClick={() => {
                          setPriority("P2");
                          setActivePage("Vulnerabilities");
                        }}
                      />
                      <PriorityRow
                        priority="P3"
                        label="Low Priority"
                        value={summary.priority_distribution.P3}
                        onClick={() => {
                          setPriority("P3");
                          setActivePage("Vulnerabilities");
                        }}
                      />
                      <PriorityRow
                        priority="UNASSESSED"
                        label="Unassessed"
                        value={summary.priority_distribution.UNASSESSED}
                        onClick={() => {
                          setPriority("UNASSESSED");
                          setActivePage("Vulnerabilities");
                        }}
                      />
                    </div>
                  </div>
                </section>

                <section className="panel table-panel">
                  <div className="panel-header table-heading">
                    <div className="feed-tabs">
                      <button
                        className={`tab-btn ${dashboardFeedTab === "top_priority" ? "active" : ""}`}
                        onClick={() => setDashboardFeedTab("top_priority")}
                      >
                        Top Priority CVEs
                      </button>
                      <button
                        className={`tab-btn ${dashboardFeedTab === "latest" ? "active" : ""}`}
                        onClick={() => setDashboardFeedTab("latest")}
                      >
                        Latest Discovered
                      </button>
                      <button
                        className={`tab-btn ${dashboardFeedTab === "modified" ? "active" : ""}`}
                        onClick={() => setDashboardFeedTab("modified")}
                      >
                        Recently Modified
                      </button>
                    </div>
                    <button
                      className="view-all"
                      onClick={() => setActivePage("Vulnerabilities")}
                    >
                      Explore all →
                    </button>
                  </div>

                  <VulnerabilityTable
                    data={dashboardTableData}
                    onSelect={(v) => handleOpenCve(v.cve_id)}
                  />
                </section>
              </>
            ) : null}
          </>
        )}

        {activePage === "Vulnerabilities" && (
          <section className="panel vulnerability-page">
            <div className="page-intro">
              <div>
                <h2>Vulnerability Explorer</h2>
                <p>
                  Search, filter, and sort correlated CVEs across NVD, FIRST EPSS, and CISA KEV.
                </p>
              </div>
              <div className="intro-actions">
                {CVE_PATTERN.test(searchInput.trim()) && (
                  <button
                    className="refresh"
                    onClick={handleLookupOnline}
                    disabled={lookupBusy}
                    title="Fetch directly from NVD 2.0 & FIRST EPSS"
                  >
                    {lookupBusy ? "Fetching..." : `⊕ Lookup ${searchInput.trim().toUpperCase()} in NVD`}
                  </button>
                )}
                <button
                  className="refresh"
                  onClick={() => handleTriggerSync("all")}
                  disabled={isSyncing}
                >
                  {isSyncing ? "↻ Syncing..." : "↻ Sync Feeds"}
                </button>
              </div>
            </div>

            <div className="filters wrap-filters">
              <div className="search-box">
                <span>⌕</span>
                <input
                  placeholder="Search CVE ID (e.g. CVE-2024-3094), vendor, or product..."
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                />
              </div>

              <select
                value={severity}
                onChange={(e) => {
                  setSeverity(e.target.value);
                  setPage(1);
                }}
                aria-label="Filter by CVSS Severity"
              >
                <option value="All">Severity: All</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
                <option value="Not Available">Not Available</option>
              </select>

              <select
                value={priority}
                onChange={(e) => {
                  setPriority(e.target.value);
                  setPage(1);
                }}
                aria-label="Filter by Priority"
              >
                <option value="All">Priority: All</option>
                <option value="P0">P0 (Critical - KEV)</option>
                <option value="P1">P1 (High)</option>
                <option value="P2">P2 (Medium)</option>
                <option value="P3">P3 (Low)</option>
                <option value="UNASSESSED">UNASSESSED</option>
              </select>

              <select
                value={kevFilter}
                onChange={(e) => {
                  setKevFilter(e.target.value);
                  setPage(1);
                }}
                aria-label="Filter by KEV status"
              >
                <option value="all">KEV: All</option>
                <option value="true">KEV Only</option>
                <option value="ransomware">KEV Ransomware</option>
                <option value="false">Non-KEV</option>
              </select>

              <select
                value={epssRange}
                onChange={(e) => {
                  setEpssRange(e.target.value);
                  setPage(1);
                }}
                aria-label="Filter by EPSS range"
              >
                <option value="all">EPSS: Any</option>
                <option value="gte70">EPSS ≥ 70%</option>
                <option value="gte50">EPSS ≥ 50%</option>
                <option value="gte10">EPSS ≥ 10%</option>
                <option value="lt10">EPSS &lt; 10%</option>
              </select>

              <select
                value={sortBy}
                onChange={(e) => {
                  const val = e.target.value;
                  setSortBy(val);
                  setSortOrder(val === "priority" ? "asc" : "desc");
                  setPage(1);
                }}
                aria-label="Sort by"
              >
                <option value="priority">Sort: Priority</option>
                <option value="cvss">Sort: CVSS</option>
                <option value="epss">Sort: EPSS</option>
                <option value="published_date">Sort: Published Date</option>
                <option value="last_modified_date">Sort: Modified Date</option>
              </select>

              <button
                className="filter-button"
                onClick={() => {
                  setSortOrder((prev) => (prev === "asc" ? "desc" : "asc"));
                  setPage(1);
                }}
                title="Toggle sort direction"
              >
                {sortOrder === "asc" ? "↑ Asc" : "↓ Desc"}
              </button>
            </div>

            <div className="results-info">
              {explorerLoading ? (
                <span>Loading vulnerabilities...</span>
              ) : (
                <>
                  Showing <strong>{explorerData.items.length}</strong> of{" "}
                  <strong>{explorerData.total.toLocaleString()}</strong> matching CVEs
                  <span>•</span> Page {explorerData.page} of {explorerData.total_pages}
                </>
              )}
            </div>

            {explorerError && <div className="error-inline">{explorerError}</div>}

            <VulnerabilityTable
              data={explorerData.items}
              onSelect={(v) => handleOpenCve(v.cve_id)}
              full
              pagination={{
                page: explorerData.page,
                totalPages: explorerData.total_pages,
                total: explorerData.total,
                onPageChange: (nextPage) => setPage(nextPage),
              }}
            />
          </section>
        )}

        {activePage === "Cybersecurity News" && (
          <section className="news-page">
            <div className="page-intro">
              <div>
                <h2>Cybersecurity News</h2>
                <p>Brief updates from verified RSS and Atom feeds, with direct links to publishers.</p>
              </div>
              <button
                className="primary-button"
                onClick={handleRefreshNews}
                disabled={newsLoading || !adminSession}
                title={!adminSession ? "Administrator login required" : undefined}
              >
                {newsLoading ? "↻ Refreshing..." : "↻ Refresh News"}
              </button>
            </div>

            {newsRefreshMessage && <div className="info-inline">{newsRefreshMessage}</div>}
            {newsError && <div className="error-inline">{newsError}</div>}

            <div className="news-toolbar">
              <input
                type="search"
                value={newsSearch}
                onChange={(e) => {
                  setNewsSearch(e.target.value);
                  setNewsData((prev) => ({ ...prev, page: 1 }));
                }}
                placeholder="Search headlines or publishers..."
                aria-label="Search cybersecurity news"
              />
              <select
                value={newsCategory}
                onChange={(e) => {
                  setNewsCategory(e.target.value);
                  setNewsData((prev) => ({ ...prev, page: 1 }));
                }}
                aria-label="Filter news category"
              >
                {[
                  "All",
                  "General Cybersecurity",
                  "Vulnerability Disclosures",
                  "Security Advisories",
                  "Malware and Ransomware",
                  "Exploit Developments",
                  "Data Breaches",
                  "Threat Intelligence",
                  "Security Research",
                  "Industry News",
                ].map((category) => (
                  <option key={category} value={category}>{category}</option>
                ))}
              </select>
              <select
                value={newsSort}
                onChange={(e) => {
                  setNewsSort(e.target.value);
                  setNewsData((prev) => ({ ...prev, page: 1 }));
                }}
                aria-label="Sort cybersecurity news"
              >
                <option value="newest">Newest first</option>
                <option value="oldest">Oldest first</option>
              </select>
            </div>

            {newsLoading ? (
              <div className="panel loading-panel">Loading cybersecurity news...</div>
            ) : newsData.items.length === 0 ? (
              <div className="panel loading-panel">
                No news articles are currently stored. Use Refresh News to collect verified feeds.
              </div>
            ) : (
              <>
                <div className="news-grid">
                  {newsData.items.map((article) => (
                    <article
                      className="news-card"
                      key={article.id}
                      onClick={async () => {
                        setNewsDetailLoading(true);
                        setSelectedNews(null);
                        try {
                          setSelectedNews(await fetchNewsDetail(article.id));
                        } catch (err) {
                          setNewsError(err.message || "Failed to load article details.");
                        } finally {
                          setNewsDetailLoading(false);
                        }
                      }}
                    >
                      {article.image_url && (
                        <img className="news-card-image" src={article.image_url} alt="" />
                      )}
                      <div className="news-card-meta">
                        <span className="news-category">{article.category}</span>
                        <span>{article.publisher}</span>
                      </div>
                      <h3>{article.title}</h3>
                      <p>{article.summary || article.description}</p>
                      <div className="news-card-footer">
                        <span>
                          {article.published_at
                            ? formatDisplayDate(article.published_at)
                            : "Publication date unavailable"}
                        </span>
                        <a href={article.url} target="_blank" rel="noreferrer">
                          Read original →
                        </a>
                      </div>
                    </article>
                  ))}
                </div>
                <div className="pagination">
                  <button
                    disabled={newsData.page <= 1}
                    onClick={() => setNewsData((prev) => ({ ...prev, page: prev.page - 1 }))}
                  >
                    Previous
                  </button>
                  <span>Page {newsData.page} of {newsData.total_pages}</span>
                  <button
                    disabled={newsData.page >= newsData.total_pages}
                    onClick={() => setNewsData((prev) => ({ ...prev, page: prev.page + 1 }))}
                  >
                    Next
                  </button>
                </div>
              </>
            )}
          </section>
        )}

        {activePage === "AI Cybersecurity Assistant" && (
          <section className="assistant-page">
            <div className="page-intro">
              <div>
                <h2>AI Cybersecurity Assistant</h2>
                <p>Choose a specialized mode for platform help, vulnerability intelligence or scam analysis.</p>
              </div>
              <div className="assistant-history-actions">
                <button
                  className="secondary-button"
                  onClick={handleNewAssistantConversation}
                  disabled={assistantLoading}
                >
                  New conversation
                </button>
                <button
                  className="secondary-button"
                  onClick={handleClearAssistant}
                  disabled={assistantLoading}
                >
                  Clear conversation
                </button>
              </div>
            </div>

            <div className="assistant-history-picker">
              <label htmlFor="assistant-history">Conversation history</label>
              <select
                id="assistant-history"
                value={assistantConversationId || ""}
                onChange={(event) => void handleOpenAssistantConversation(Number(event.target.value))}
              >
                <option value="">Select a saved conversation</option>
                {assistantConversations.map((conversation) => (
                  <option key={conversation.id} value={conversation.id}>
                    {conversation.mode} • conversation {conversation.id} • {conversation.message_count ?? 0} messages
                  </option>
                ))}
              </select>
            </div>

            <div className="assistant-mode-tabs">
              {[
                ["ask", "Ask Cybersecurity"],
                ["vulnerability", "Vulnerability Intelligence"],
                ["scam", "Suspicious Message Analyzer"],
              ].map(([mode, label]) => (
                <button
                  key={mode}
                  className={assistantMode === mode ? "active" : ""}
                  onClick={() => handleAssistantMode(mode)}
                >
                  {label}
                </button>
              ))}
            </div>

            {assistantError && <div className="error-inline">{assistantError}</div>}

            <div className="chat-panel">
              <div className="chat-history">
                {assistantMessages.length === 0 && (
                  <div className="chat-empty">
                    <strong>
                      {assistantMode === "ask"
                        ? "Ask about SentinelSOC or cybersecurity concepts"
                        : assistantMode === "vulnerability"
                        ? "Investigate a real vulnerability by CVE ID"
                        : "Paste a suspicious message or interaction"}
                    </strong>
                    <div className="suggested-questions">
                      {(assistantMode === "ask"
                        ? ["How do I use the dashboard?", "What does EPSS measure?", "How does CISA KEV affect prioritization?"]
                        : assistantMode === "vulnerability"
                        ? ["Why is CVE-2024-3400 critical?", "Explain EPSS 0.85", "What remediation is available for this CVE?"]
                        : ["Analyze this OTP renewal message", "Is this job offer suspicious?", "Review this fake delivery SMS"]
                      ).map((question) => (
                        <button key={question} onClick={() => handleSendAssistant(question)}>
                          {question}
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                {assistantMessages.map((message, index) => (
                  <div className={`chat-message ${message.role}`} key={`${message.id || index}-${index}`}>
                    <div className="chat-message-header">
                      <strong>{message.role === "user" ? "You" : "SentinelSOC Assistant"}</strong>
                      {message.created_at && (
                        <span>{new Date(message.created_at).toLocaleString()}</span>
                      )}
                    </div>
                    <div className="chat-message-content">{message.content}</div>
                    {message.role === "assistant" && (
                      <div className="chat-actions">
                        <span className={`generation-badge ${message.generation_mode || "legacy"}`}>
                          {message.generation_mode === "llm"
                            ? message.references?.length
                              ? "AI-generated • retrieved evidence below"
                              : "AI-generated explanation"
                            : message.generation_mode === "database"
                            ? "Verified database data • not AI-generated"
                            : message.generation_mode === "offline_rule"
                            ? "Offline safety fallback • not AI-generated"
                            : "Previous response • generation source unavailable"}
                        </span>
                        <button
                          onClick={() => navigator.clipboard?.writeText(message.content)}
                          title="Copy response"
                        >
                          Copy
                        </button>
                        {message.references?.length > 0 && (
                          <div className="chat-references">
                            {message.references.slice(0, 8).map((reference, index) => (
                              reference.url ? (
                                <a
                                  key={reference.url}
                                  href={reference.url}
                                  target="_blank"
                                  rel="noreferrer"
                                >
                                  {reference.title || reference.url}
                                </a>
                              ) : (
                                <span key={`${reference.title}-${index}`}>
                                  {reference.title}
                                </span>
                              )
                            ))}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                ))}
                {assistantLoading && <div className="chat-loading">Assistant is thinking...</div>}
              </div>

              <form
                className="chat-input"
                onSubmit={(event) => {
                  event.preventDefault();
                  void handleSendAssistant();
                }}
              >
                <textarea
                  value={assistantInput}
                  onChange={(event) => setAssistantInput(event.target.value)}
                  placeholder={
                    assistantMode === "scam"
                      ? "Paste the suspicious message here..."
                      : "Ask a cybersecurity question..."
                  }
                  maxLength={4000}
                  aria-label="Assistant message"
                />
                <button type="submit" disabled={assistantLoading || !assistantInput.trim()}>
                  Send
                </button>
              </form>
            </div>
          </section>
        )}

        {(selectedNews || newsDetailLoading) && (
          <div className="modal-overlay" onMouseDown={() => setSelectedNews(null)}>
            <article
              className="news-detail-modal"
              onMouseDown={(event) => event.stopPropagation()}
            >
              {newsDetailLoading ? (
                <div className="modal-loading">Loading article details...</div>
              ) : selectedNews ? (
                <>
                  <div className="news-detail-header">
                    <div>
                      <div className="news-detail-source">{selectedNews.publisher} • {selectedNews.category}</div>
                      <h2>{selectedNews.title}</h2>
                    </div>
                    <button className="close" onClick={() => setSelectedNews(null)}>×</button>
                  </div>
                  {selectedNews.image_url && (
                    <img className="news-detail-image" src={selectedNews.image_url} alt="" />
                  )}
                  <div className="news-detail-meta">
                    <span>{selectedNews.published_at ? formatDisplayDate(selectedNews.published_at) : "Publication date unavailable"}</span>
                    <a href={selectedNews.url} target="_blank" rel="noreferrer">Open original article →</a>
                  </div>
                  <div className="detail-section">
                    <h3>{selectedNews.explanation.label}</h3>
                    <p>{selectedNews.explanation.main_finding}</p>
                    <div className="triage-disclaimer">Publisher metadata summary — not a substitute for the original article.</div>
                  </div>
                  <div className="detail-section">
                    <h3>Why it matters</h3>
                    <p>{selectedNews.explanation.why_it_matters}</p>
                  </div>
                  <div className="detail-section">
                    <h3>Recommended defensive actions</h3>
                    <ul>
                      {selectedNews.explanation.defensive_actions.map((action) => (
                        <li key={action}>{action}</li>
                      ))}
                    </ul>
                  </div>
                  {selectedNews.explanation.related_cves.length > 0 && (
                    <div className="detail-section">
                      <h3>Related CVE identifiers mentioned by the publisher</h3>
                      <div className="references">
                        {selectedNews.explanation.related_cves.map((cve) => (
                          <span key={cve}>{cve}</span>
                        ))}
                      </div>
                    </div>
                  )}
                </>
              ) : null}
            </article>
          </div>
        )}

        {activePage === "Assets" && (
          <section className="assets-page">
            <div className="page-intro">
              <div>
                <h2>Asset Inventory</h2>
                <p>Register systems for uncertain vendor/product matching and exposure context.</p>
              </div>
            </div>
            <div className="asset-layout">
              <form className="asset-form panel" onSubmit={handleCreateAsset}>
                <h3>{editingAssetId ? "Edit asset" : "Register asset"}</h3>
                {[
                  ["name", "Asset name", "text"],
                  ["vendor", "Vendor", "text"],
                  ["product", "Product", "text"],
                  ["product_version", "Product version", "text"],
                  ["environment", "Environment or purpose", "text"],
                ].map(([key, label, type]) => (
                  <label key={key}>
                    <span>{label}</span>
                    <input
                      type={type}
                      value={assetForm[key]}
                      onChange={(event) => setAssetForm((prev) => ({ ...prev, [key]: event.target.value }))}
                    />
                  </label>
                ))}
                <label>
                  <span>Internet-facing</span>
                  <input
                    type="checkbox"
                    checked={assetForm.internet_facing}
                    onChange={(event) => setAssetForm((prev) => ({ ...prev, internet_facing: event.target.checked }))}
                  />
                </label>
                <label>
                  <span>Criticality</span>
                  <select
                    value={assetForm.criticality}
                    onChange={(event) => setAssetForm((prev) => ({ ...prev, criticality: event.target.value }))}
                  >
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="critical">Critical</option>
                  </select>
                </label>
                <label>
                  <span>Notes</span>
                  <textarea
                    value={assetForm.notes}
                    onChange={(event) => setAssetForm((prev) => ({ ...prev, notes: event.target.value }))}
                    maxLength={2000}
                  />
                </label>
                {assetMessage && <div className="config-feedback">{assetMessage}</div>}
                <button className="primary-button" type="submit">
                  {editingAssetId ? "Save changes" : "Register asset"}
                </button>
                {editingAssetId && (
                  <button
                    className="secondary-button"
                    type="button"
                    onClick={() => {
                      setEditingAssetId(null);
                      setAssetForm({
                        name: "", vendor: "", product: "", product_version: "",
                        environment: "", internet_facing: false, criticality: "medium", notes: "",
                      });
                      setAssetMessage(null);
                    }}
                  >
                    Cancel edit
                  </button>
                )}
              </form>

              <div className="asset-list panel">
                <h3>Registered assets</h3>
                {assets.length === 0 ? (
                  <div className="empty">No assets registered.</div>
                ) : assets.map((asset) => (
                  <div className="asset-row-wrap" key={asset.id}>
                    <button
                      className="asset-row"
                      onClick={async () => {
                        try {
                          const detail = await fetchAsset(asset.id);
                          setSelectedAsset(detail);
                          setAssetMatches(await fetchAssetMatches(asset.id));
                        } catch (err) {
                          setAssetMessage(err.message || "Failed to load asset details.");
                        }
                      }}
                    >
                      <strong>{asset.name}</strong>
                      <span>{[asset.vendor, asset.product, asset.product_version].filter(Boolean).join(" • ") || "Vendor/product unspecified"}</span>
                      <small>{asset.internet_facing ? "Internet-facing" : "Internal"} • {asset.criticality}</small>
                    </button>
                    <div className="asset-row-actions">
                      <button onClick={() => handleEditAsset(asset)}>Edit</button>
                      <button onClick={() => handleDeleteAsset(asset)}>Delete</button>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {selectedAsset && (
              <div className="panel asset-matches">
                <h3>Asset details — {selectedAsset.name}</h3>
                <p>
                  Vendor: {selectedAsset.vendor || "Not set"} • Product: {selectedAsset.product || "Not set"} •
                  Version: {selectedAsset.product_version || "Not verified"} • Environment: {selectedAsset.environment || "Not set"} •
                  Notes: {selectedAsset.notes || "None"}
                </p>
              </div>
            )}

            {assetMatches && (
              <div className="panel asset-matches">
                <h3>Potential CVE matches — {assetMatches.asset.name}</h3>
                {assetMatches.matches.length === 0 ? (
                  <div className="empty">No uncertain or confirmed name matches found.</div>
                ) : assetMatches.matches.map((match) => (
                  <div className="asset-match" key={match.cve_id}>
                    <strong>{match.cve_id}</strong>
                    <span>{match.title || "Title unavailable"}</span>
                    <small>{match.priority_level} • CVSS {match.cvss_score ?? "N/A"} • EPSS {match.epss_score ?? "N/A"} • KEV {match.is_kev ? "Yes" : "No"}</small>
                    <p>{match.match_status}. Evidence: {match.matched_vendor} / {match.matched_product}. {match.version_status}. Asset context: {match.asset_context}.</p>
                    <p>Separate contextual recommendation: {match.contextual_urgency}. Official CVSS, EPSS and SentinelSOC priority remain unchanged.</p>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}

        {activePage === "Admin" && (
          <section className="admin-page">
            <div className="page-intro">
              <div>
                <h2>Administrator</h2>
                <p>Single-administrator access for synchronization and management operations.</p>
              </div>
            </div>
            {adminSession ? (
              <div className="panel admin-panel">
                <h3>Administrator session active</h3>
                <p>Protected synchronization and asset-management actions are authorized.</p>
                {adminMessage && <div className="config-feedback">{adminMessage}</div>}
                <button
                  className="secondary-button"
                  onClick={() => {
                    localStorage.removeItem("sentinelsoc_admin_token");
                    setAdminSession(false);
                    setAdminMessage("Administrator session ended.");
                  }}
                >
                  Logout
                </button>
              </div>
            ) : (
              <form className="panel admin-panel" onSubmit={handleAdminLogin}>
                <h3>Admin login</h3>
                <label>
                  <span>Username</span>
                  <input
                    value={adminForm.username}
                    onChange={(event) => setAdminForm((prev) => ({ ...prev, username: event.target.value }))}
                    autoComplete="username"
                  />
                </label>
                <label>
                  <span>Password</span>
                  <input
                    type="password"
                    value={adminForm.password}
                    onChange={(event) => setAdminForm((prev) => ({ ...prev, password: event.target.value }))}
                    autoComplete="current-password"
                  />
                </label>
                {adminMessage && <div className="config-feedback">{adminMessage}</div>}
                <button className="primary-button" type="submit">Login</button>
              </form>
            )}
          </section>
        )}

        {activePage === "Analytics" && (
          <section className="analytics-page">
            <div className="page-intro">
              <div>
                <h2>Security Analytics & Prioritization Rules</h2>
                <p>
                  Quantitative exploitation signals across stored CVEs and configurable triage
                  thresholds.
                </p>
              </div>
            </div>

            {summary && (
              <>
                <div className="stats-grid">
                  <StatCard
                    title="Avg. CVSS Score"
                    value={summary.avg_cvss !== null ? summary.avg_cvss.toFixed(2) : "Not Available"}
                    change="Across CVSS-assessed CVEs"
                    icon="◈"
                  />
                  <StatCard
                    title="Avg. EPSS Probability"
                    value={summary.avg_epss !== null ? `${summary.avg_epss.toFixed(2)}%` : "Not Available"}
                    change="30-day exploitation probability"
                    icon="↗"
                    purple
                  />
                  <StatCard
                    title="KEV Added (30d)"
                    value={summary.kev_recent_30d_count.toLocaleString()}
                    change={`Total KEV: ${summary.kev_count.toLocaleString()}`}
                    icon="◆"
                    warning
                  />
                  <StatCard
                    title="Ransomware KEV"
                    value={summary.kev_ransomware_count.toLocaleString()}
                    change="Known ransomware campaigns"
                    icon="!"
                    danger
                  />
                </div>

                <div className="analytics-cards">
                  <div className="panel large-chart">
                    <div className="panel-header">
                      <div>
                        <h3>EPSS Score Distribution</h3>
                        <span>
                          Probability of exploitation activity in the next 30 days (FIRST EPSS)
                        </span>
                      </div>
                    </div>
                    <EpssHistogramChart buckets={summary.epss_histogram} />
                  </div>

                  <div className="panel priority-panel">
                    <div className="panel-header">
                      <div>
                        <h3>Priority Breakdown</h3>
                        <span>Correlated KEV + EPSS + CVSS</span>
                      </div>
                    </div>

                    <div className="priority-list">
                      <PriorityRow
                        priority="P0"
                        label="Critical (CISA KEV)"
                        value={summary.priority_distribution.P0}
                      />
                      <PriorityRow
                        priority="P1"
                        label="High Priority"
                        value={summary.priority_distribution.P1}
                      />
                      <PriorityRow
                        priority="P2"
                        label="Medium Priority"
                        value={summary.priority_distribution.P2}
                      />
                      <PriorityRow
                        priority="P3"
                        label="Low Priority"
                        value={summary.priority_distribution.P3}
                      />
                      <PriorityRow
                        priority="UNASSESSED"
                        label="Unassessed"
                        value={summary.priority_distribution.UNASSESSED}
                      />
                    </div>
                  </div>
                </div>

                <div className="analytics-cards" style={{ marginTop: "13px" }}>
                  <div className="panel scatter-panel">
                    <div className="panel-header">
                      <div>
                        <h3>CVSS vs EPSS Correlation</h3>
                        <span>Click any vulnerability dot to inspect details</span>
                      </div>
                    </div>
                    <CvssVsEpssScatterChart
                      points={summary.cvss_vs_epss_points}
                      onSelectCve={handleOpenCve}
                    />
                  </div>

                  <div className="panel config-panel">
                    <div className="panel-header">
                      <div>
                        <h3>Configurable Triage Thresholds</h3>
                        <span>
                          Project-specific initial triage rules (KEV always takes P0 precedence)
                        </span>
                      </div>
                    </div>

                    {configForm && (
                      <form className="config-form" onSubmit={handleSaveConfig}>
                        <label>
                          <span>P1 High EPSS Min (0.0 - 1.0)</span>
                          <input
                            type="number"
                            step="0.01"
                            min="0"
                            max="1"
                            value={configForm.p1_epss_min}
                            onChange={(e) =>
                              setConfigForm({ ...configForm, p1_epss_min: e.target.value })
                            }
                          />
                        </label>
                        <label>
                          <span>P1 Combo CVSS Min (0.0 - 10.0)</span>
                          <input
                            type="number"
                            step="0.1"
                            min="0"
                            max="10"
                            value={configForm.p1_cvss_min}
                            onChange={(e) =>
                              setConfigForm({ ...configForm, p1_cvss_min: e.target.value })
                            }
                          />
                        </label>
                        <label>
                          <span>P1 Combo EPSS Min (0.0 - 1.0)</span>
                          <input
                            type="number"
                            step="0.01"
                            min="0"
                            max="1"
                            value={configForm.p1_cvss_epss_min}
                            onChange={(e) =>
                              setConfigForm({ ...configForm, p1_cvss_epss_min: e.target.value })
                            }
                          />
                        </label>
                        <label>
                          <span>P2 CVSS Min (0.0 - 10.0)</span>
                          <input
                            type="number"
                            step="0.1"
                            min="0"
                            max="10"
                            value={configForm.p2_cvss_min}
                            onChange={(e) =>
                              setConfigForm({ ...configForm, p2_cvss_min: e.target.value })
                            }
                          />
                        </label>
                        <label>
                          <span>P2 EPSS Min (0.0 - 1.0)</span>
                          <input
                            type="number"
                            step="0.01"
                            min="0"
                            max="1"
                            value={configForm.p2_epss_min}
                            onChange={(e) =>
                              setConfigForm({ ...configForm, p2_epss_min: e.target.value })
                            }
                          />
                        </label>

                        <button type="submit" className="refresh" disabled={configSaving}>
                          {configSaving ? "Recalculating..." : "Apply & Recalculate Priorities"}
                        </button>

                        {configMessage && <div className="config-feedback">{configMessage}</div>}
                      </form>
                    )}
                  </div>
                </div>
              </>
            )}
          </section>
        )}

        {activePage === "Sources" && (
          <section className="panel sources-page">
            <div className="page-intro">
              <div>
                <h2>Authoritative Intelligence Sources</h2>
                <p>
                  Monitor feed health, synchronization schedules, and trigger manual updates.
                </p>
              </div>
              <button
                className="refresh"
                onClick={() => handleTriggerSync("all")}
                disabled={isSyncing}
              >
                {isSyncing ? "↻ Syncing..." : "↻ Sync All Sources"}
              </button>
            </div>

            <div className="source-grid">
              {(syncOverview?.sources || []).map((source) => (
                <div className="source-card" key={source.source_name}>
                  <div className="source-icon">◎</div>
                  <div className="source-main">
                    <h3>
                      <a href={source.source_url} target="_blank" rel="noreferrer">
                        {source.display_name} ↗
                      </a>
                    </h3>
                    <span>
                      Last success:{" "}
                      {source.last_success_at
                        ? `${formatRelativeTime(source.last_success_at)} (${new Date(
                            source.last_success_at
                          ).toLocaleString()})`
                        : "Not synced yet"}
                    </span>
                    <div className="source-meta">
                      Last attempt:{" "}
                      {source.last_attempt_at
                        ? formatRelativeTime(source.last_attempt_at)
                        : "Never"}{" "}
                      • Health: {source.feed_health?.toUpperCase() || "UNKNOWN"}
                    </div>
                    <div className="source-meta">
                      Schedule: {source.schedule_description} • Processed:{" "}
                      {source.records_processed.toLocaleString()}
                      {source.total_records_source !== null &&
                      source.total_records_source !== undefined
                        ? ` / Total: ${source.total_records_source.toLocaleString()}`
                        : ""}
                    </div>
                    {source.error_message && (
                      <div className="source-error">Error: {source.error_message}</div>
                    )}
                  </div>
                  <div className="source-actions">
                    <div className={`operational ${source.status}`}>
                      <span></span>
                      {source.status.toUpperCase()}
                    </div>
                    <button
                      className="mini-sync-btn"
                      disabled={isSyncing}
                      onClick={() => handleTriggerSync(source.source_name.toLowerCase())}
                    >
                      Sync
                    </button>
                  </div>
                </div>
              ))}
            </div>

            <div className="panel source-info">
              <h3>Correlation & Synchronization Pipeline</h3>
              <div className="pipeline">
                <Pipeline
                  name="1. CISA KEV"
                  text="Official Known Exploited Vulnerabilities catalog; establishes P0 precedence."
                  status={
                    syncOverview?.sources?.find((s) => s.source_name === "CISA_KEV")?.status ||
                    "idle"
                  }
                />
                <Pipeline
                  name="2. NVD / NIST 2.0"
                  text="CVE descriptions, CVSS v3.1 & v4.0 metrics, CPE vendor/products, CWEs & references."
                  status={
                    syncOverview?.sources?.find((s) => s.source_name === "NVD")?.status || "idle"
                  }
                />
                <Pipeline
                  name="3. FIRST EPSS"
                  text="Daily 30-day exploitation probability scores & percentiles mapped by CVE ID."
                  status={
                    syncOverview?.sources?.find((s) => s.source_name === "FIRST_EPSS")?.status ||
                    "idle"
                  }
                />
                <Pipeline
                  name="4. Correlator & Triage"
                  text="Deduplicated SQLite upsert and transparent P0–P3 / UNASSESSED classification."
                  status={hasFeedErrors ? "degraded" : "operational"}
                />
              </div>
            </div>
          </section>
        )}
      </main>

      <VulnerabilityModal
        detail={selectedDetail}
        loading={detailLoading}
        error={detailError}
        onClose={() => {
          setSelectedDetail(null);
          setDetailError(null);
        }}
      />
    </div>
  );
}

function StatCard({ title, value, change, icon, danger, warning, purple }) {
  return (
    <div className="stat-card">
      <div
        className={`stat-icon ${danger ? "danger" : ""} ${warning ? "warning" : ""} ${
          purple ? "purple" : ""
        }`}
      >
        {icon}
      </div>
      <div className="stat-content">
        <span>{title}</span>
        <strong>{value}</strong>
        <small>{change}</small>
      </div>
    </div>
  );
}

function PriorityRow({ priority, label, value, onClick }) {
  return (
    <div
      className={`priority-row ${onClick ? "clickable" : ""}`}
      onClick={onClick}
      role={onClick ? "button" : undefined}
    >
      <span className={`priority ${priority.toLowerCase()}`}>{priority}</span>
      <div>
        <strong>{label}</strong>
        <small>Vulnerabilities</small>
      </div>
      <b>{Number(value || 0).toLocaleString()}</b>
    </div>
  );
}

function Pipeline({ name, text, status }) {
  return (
    <div className="pipeline-item">
      <span className={`status-dot ${status}`}></span>
      <div>
        <strong>{name}</strong>
        <small>{text}</small>
      </div>
      <span className={`connected ${status}`}>{status}</span>
    </div>
  );
}

function VulnerabilityTable({ data, onSelect, full = false, pagination = null }) {
  const renderPagination = () => {
    if (!pagination) return null;
    const { page, totalPages, total, onPageChange } = pagination;
    const pages = [];
    const start = Math.max(1, page - 2);
    const end = Math.min(totalPages, page + 2);
    for (let p = start; p <= end; p++) pages.push(p);

    return (
      <div className="table-footer">
        <span>
          Page {page} of {totalPages} ({total.toLocaleString()} total)
        </span>
        <div>
          <button disabled={page <= 1} onClick={() => onPageChange(page - 1)}>
            ‹
          </button>
          {start > 1 && (
            <button onClick={() => onPageChange(1)}>1</button>
          )}
          {pages.map((p) => (
            <button
              key={p}
              className={p === page ? "current-page" : ""}
              onClick={() => onPageChange(p)}
            >
              {p}
            </button>
          ))}
          {end < totalPages && (
            <button onClick={() => onPageChange(totalPages)}>{totalPages}</button>
          )}
          <button disabled={page >= totalPages} onClick={() => onPageChange(page + 1)}>
            ›
          </button>
        </div>
      </div>
    );
  };

  return (
    <div className="table-container">
      <table>
        <thead>
          <tr>
            <th>CVE ID</th>
            <th>Vulnerability &amp; Vendor / Product</th>
            <th>CVSS</th>
            <th>EPSS %</th>
            <th>KEV</th>
            <th>Severity</th>
            <th>Priority</th>
            <th>Published</th>
          </tr>
        </thead>

        <tbody>
          {data.map((v) => {
            const vendorProduct = [v.vendors_summary, v.products_summary]
              .filter(Boolean)
              .join(" • ");
            const sevClass = (v.cvss_severity || "unassessed")
              .toLowerCase()
              .replace(/\s+/g, "-");
            return (
              <tr key={v.cve_id} onClick={() => onSelect(v)}>
                <td>
                  <strong className="cve">{v.cve_id}</strong>
                </td>
                <td className="desc-cell">
                  <div className="vuln-name">
                    <strong title={v.title || v.cve_id}>
                      {v.title || v.cve_id}
                    </strong>
                    <span title={vendorProduct || v.description || ""}>
                      {vendorProduct || (v.description ? v.description.slice(0, 90) : "Not Available")}
                    </span>
                  </div>
                </td>
                <td>
                  {v.cvss_score !== null && v.cvss_score !== undefined ? (
                    <span className={`score ${v.cvss_score >= 9 ? "critical-score" : ""}`}>
                      {v.cvss_score.toFixed(1)}{" "}
                      <small className="ver-tag">v{v.cvss_version}</small>
                    </span>
                  ) : (
                    <span className="na-text">Not Available</span>
                  )}
                </td>
                <td>
                  {v.epss_percentage !== null && v.epss_percentage !== undefined ? (
                    <span className="epss-score" title={`30-day exploitation probability`}>
                      {v.epss_percentage.toFixed(2)}%
                    </span>
                  ) : (
                    <span className="na-text">Not Available</span>
                  )}
                </td>
                <td>
                  {v.is_kev ? (
                    <span className="kev-pill">
                      ◆ KEV
                      {v.kev_ransomware_use?.toLowerCase() === "known" ? " • RW" : ""}
                    </span>
                  ) : (
                    <span className="no">NO</span>
                  )}
                </td>
                <td>
                  <span className={`severity ${sevClass}`}>
                    {v.cvss_severity || "Not Available"}
                  </span>
                </td>
                <td>
                  <span className={`priority ${v.priority_level.toLowerCase()}`}>
                    {v.priority_level}
                  </span>
                </td>
                <td>{formatDisplayDate(v.published_date)}</td>
              </tr>
            );
          })}

          {data.length === 0 && (
            <tr>
              <td colSpan="8" className="empty">
                No vulnerabilities match your current filters.
              </td>
            </tr>
          )}
        </tbody>
      </table>

      {full && renderPagination()}
    </div>
  );
}

export default App;
