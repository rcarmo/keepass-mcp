import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import {
  api,
  copyToClipboard,
  UnauthorizedError,
  type AuditReport,
  type EntryDetail,
  type EntrySummary,
  type GroupNode,
  type KeyInspection,
  type VaultOverview,
} from "./api";
import { EntryEditor } from "./components/EntryEditor";
import {
  FluentAllIcon,
  FluentAuditIcon,
  FluentFolderIcon,
  FluentKeyIcon,
  FluentOtpIcon,
  FluentTokenIcon,
  FluentTrashIcon,
  FluentVaultIcon,
  KindFluentIcon,
} from "./components/Icons";
import { LoginView } from "./components/LoginView";
import { OtpLiveCard } from "./components/OtpLiveCard";
import { highlightMatches, TypeaheadSearch } from "./components/TypeaheadSearch";

type NavSelection =
  | { type: "all" }
  | { type: "otp" }
  | { type: "tokens" }
  | { type: "keys" }
  | { type: "recycle" }
  | { type: "audit" }
  | { type: "group"; path: string };

function flattenGroupPaths(nodes: GroupNode[]): string[] {
  const out: string[] = [];
  const walk = (list: GroupNode[]) => {
    for (const g of list) {
      if (!g.is_recycle_bin && g.path) {
        out.push(g.path);
      }
      if (g.children?.length) walk(g.children);
    }
  };
  walk(nodes);
  return out;
}

export function App() {
  const [checkingSession, setCheckingSession] = useState(true);
  const [authenticated, setAuthenticated] = useState(false);
  const [overview, setOverview] = useState<VaultOverview | null>(null);
  const [groups, setGroups] = useState<GroupNode[]>([]);

  const [nav, setNav] = useState<NavSelection>({ type: "all" });
  const [selectedTag, setSelectedTag] = useState<string>("");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [kindFilter, setKindFilter] = useState<string>("");

  const [entries, setEntries] = useState<EntrySummary[]>([]);
  const [catalog, setCatalog] = useState<EntrySummary[]>([]);
  const [selectedUuid, setSelectedUuid] = useState<string>("");
  const [detail, setDetail] = useState<EntryDetail | null>(null);
  const [keyInspection, setKeyInspection] = useState<KeyInspection | null>(null);

  const [revealedPw, setRevealedPw] = useState<string | null>(null);
  const [revealedCustom, setRevealedCustom] = useState<Record<string, string>>({});

  const [mode, setMode] = useState<"view" | "edit" | "create">("view");
  const [auditReport, setAuditReport] = useState<AuditReport | null>(null);

  const [toast, setToast] = useState<string>("");
  const toastTimer = useRef<number | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(""), 2400);
  }, []);

  const handleUnauthorized = useCallback(() => {
    setAuthenticated(false);
    setOverview(null);
    setDetail(null);
    setEntries([]);
    setCatalog([]);
    if (window.location.pathname !== "/login") {
      window.history.replaceState(null, "", "/login");
    }
  }, []);

  const refreshSidebar = useCallback(async () => {
    const [ov, grp, allEntries] = await Promise.all([
      api.overview(),
      api.groups(true),
      api.search({}),
    ]);
    setOverview(ov);
    setGroups(grp.groups || []);
    setCatalog(allEntries.entries || []);
  }, []);

  useEffect(() => {
    (async () => {
      try {
        const sess = await api.session();
        if (sess.authenticated && sess.overview) {
          setAuthenticated(true);
          setOverview(sess.overview);
          const [grp, allEntries] = await Promise.all([api.groups(true), api.search({})]);
          setGroups(grp.groups || []);
          setCatalog(allEntries.entries || []);
          if (window.location.pathname === "/login") {
            window.history.replaceState(null, "", "/");
          }
        } else {
          handleUnauthorized();
        }
      } catch {
        handleUnauthorized();
      } finally {
        setCheckingSession(false);
      }
    })();
  }, [handleUnauthorized]);

  const loadEntries = useCallback(async () => {
    if (!authenticated) return;
    if (nav.type === "audit") {
      try {
        const rep = await api.audit();
        setAuditReport(rep);
      } catch (e: any) {
        if (e instanceof UnauthorizedError) handleUnauthorized();
      }
      return;
    }

    try {
      const params: Parameters<typeof api.search>[0] = {
        query: searchQuery.replace(/#/g, "").trim() || undefined,
        tag: selectedTag || undefined,
        kind: kindFilter || undefined,
      };
      if (nav.type === "otp") {
        params.has_otp = true;
      } else if (nav.type === "tokens") {
        params.kind = kindFilter || "service_token";
      } else if (nav.type === "keys") {
        params.path_prefix = "keys";
      } else if (nav.type === "recycle") {
        params.include_recycle_bin = true;
      } else if (nav.type === "group") {
        params.path_prefix = nav.path;
        if (nav.path.toLowerCase() === "recycle bin") {
          params.include_recycle_bin = true;
        }
      }

      const res = await api.search(params);
      let list = res.entries || [];
      if (nav.type === "recycle") {
        list = list.filter((it) => it.in_recycle_bin);
      }
      setEntries(list);
      if (list.length > 0 && (!selectedUuid || !list.some((e) => e.uuid === selectedUuid))) {
        if (mode === "view") {
          setSelectedUuid(list[0]!.uuid);
        }
      } else if (list.length === 0 && mode === "view") {
        setSelectedUuid("");
        setDetail(null);
      }
    } catch (e: any) {
      if (e instanceof UnauthorizedError) handleUnauthorized();
    }
  }, [authenticated, nav, searchQuery, selectedTag, kindFilter, selectedUuid, mode, handleUnauthorized]);

  useEffect(() => {
    void loadEntries();
  }, [loadEntries]);

  const loadSelectedEntry = useCallback(
    async (uuid: string) => {
      if (!uuid) {
        setDetail(null);
        setKeyInspection(null);
        return;
      }
      setRevealedPw(null);
      setRevealedCustom({});
      try {
        const res = await api.getEntry(uuid, false);
        setDetail(res.entry);
        setKeyInspection(res.key_inspection || null);
      } catch (e: any) {
        if (e instanceof UnauthorizedError) {
          handleUnauthorized();
        } else {
          setDetail(null);
        }
      }
    },
    [handleUnauthorized]
  );

  useEffect(() => {
    if (authenticated && selectedUuid && mode === "view") {
      void loadSelectedEntry(selectedUuid);
    }
  }, [authenticated, selectedUuid, mode, loadSelectedEntry]);

  const allGroupPaths = useMemo(() => flattenGroupPaths(groups), [groups]);

  if (checkingSession) {
    return <div class="empty-state">Checking vault session…</div>;
  }

  if (!authenticated) {
    return (
      <LoginView
        onSuccess={async (ov) => {
          setOverview(ov);
          setAuthenticated(true);
          window.history.replaceState(null, "", "/");
          const [grp, allEntries] = await Promise.all([api.groups(true), api.search({})]);
          setGroups(grp.groups || []);
          setCatalog(allEntries.entries || []);
        }}
      />
    );
  }

  const handleLogout = async () => {
    try {
      await api.logout();
    } finally {
      handleUnauthorized();
    }
  };

  const copySecretField = async (field: string, label: string, historyIdx?: number) => {
    if (!detail) return;
    try {
      const res = await api.getSecret(detail.uuid, field, historyIdx);
      await copyToClipboard(res.value);
      showToast(`Copied ${label}`);
    } catch (e: any) {
      showToast(e?.message || "Failed to copy");
    }
  };

  const toggleRevealPassword = async () => {
    if (!detail) return;
    if (revealedPw !== null) {
      setRevealedPw(null);
      return;
    }
    try {
      const res = await api.getSecret(detail.uuid, "Password");
      setRevealedPw(res.value);
    } catch (e: any) {
      showToast(e?.message || "Failed to reveal password");
    }
  };

  const toggleRevealCustom = async (key: string) => {
    if (!detail) return;
    if (revealedCustom[key] !== undefined) {
      setRevealedCustom((prev) => {
        const copy = { ...prev };
        delete copy[key];
        return copy;
      });
      return;
    }
    try {
      const res = await api.getSecret(detail.uuid, key);
      setRevealedCustom((prev) => ({ ...prev, [key]: res.value }));
    } catch (e: any) {
      showToast(e?.message || "Failed to reveal field");
    }
  };

  const handleRotate = async () => {
    if (!detail || overview?.read_only) return;
    if (!window.confirm(`Generate a new 24-character CSPRNG secret for "${detail.path}"? (Previous secret is preserved in History.)`)) {
      return;
    }
    try {
      await api.rotateSecret(detail.uuid);
      showToast("Rotated secret (previous version saved in History)");
      await loadSelectedEntry(detail.uuid);
      await refreshSidebar();
    } catch (e: any) {
      showToast(e?.message || "Rotation failed");
    }
  };

  const handleDelete = async (permanent: boolean) => {
    if (!detail || overview?.read_only) return;
    const promptMsg = permanent
      ? `PERMANENTLY delete "${detail.path}"? This cannot be undone.`
      : `Move "${detail.path}" to the Recycle Bin?`;
    if (!window.confirm(promptMsg)) return;

    try {
      await api.deleteEntry(detail.uuid, permanent);
      showToast(permanent ? "Permanently deleted entry" : "Moved to Recycle Bin");
      setSelectedUuid("");
      setDetail(null);
      await refreshSidebar();
      await loadEntries();
    } catch (e: any) {
      showToast(e?.message || "Delete failed");
    }
  };

  const handleNewFolder = async () => {
    if (overview?.read_only) return;
    const defaultPrefix = nav.type === "group" ? `${nav.path}/` : "logins/";
    const input = window.prompt("Enter folder path to create:", defaultPrefix);
    if (!input || !input.trim()) return;
    try {
      await api.createGroup(input.trim());
      await refreshSidebar();
      setNav({ type: "group", path: input.trim().replace(/^\/+|\/+$/g, "") });
      showToast("Created folder");
    } catch (e: any) {
      showToast(e?.message || "Failed to create folder");
    }
  };

  const handleDownloadAttachment = async (name: string) => {
    if (!detail) return;
    try {
      const att = await api.getAttachment(detail.uuid, name);
      const binStr = atob(att.base64);
      const bytes = new Uint8Array(binStr.length);
      for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
      const blob = new Blob([bytes], { type: att.mime_hint || "application/octet-stream" });
      const blobUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = blobUrl;
      a.download = att.name;
      a.click();
      URL.revokeObjectURL(blobUrl);
    } catch (e: any) {
      showToast(e?.message || "Download failed");
    }
  };

  const handleUploadAttachment = async (file: File) => {
    if (!detail) return;
    try {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      let binary = "";
      for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
      const b64 = btoa(binary);
      await api.putAttachment(detail.uuid, file.name, b64);
      showToast(`Attached ${file.name}`);
      await loadSelectedEntry(detail.uuid);
    } catch (e: any) {
      showToast(e?.message || "Attachment upload failed");
    }
  };

  const renderGroupTree = (nodes: GroupNode[], depth = 0) =>
    nodes.map((node) => {
      if (node.is_recycle_bin) return null;
      const isSelected = nav.type === "group" && nav.path === node.path;
      return (
        <div key={node.uuid}>
          <button
            type="button"
            class={`nav-item ${isSelected ? "active" : ""}`}
            style={{ paddingLeft: `${10 + depth * 14}px` }}
            onClick={() => {
              setNav({ type: "group", path: node.path });
              setMode("view");
            }}
          >
            <span class="nav-label">
              <FluentFolderIcon size={14} /> {node.name}
            </span>
            <span class="nav-count">{node.total_entries}</span>
          </button>
          {node.children && node.children.length > 0 && renderGroupTree(node.children, depth + 1)}
        </div>
      );
    });

  const tagEntries = Object.entries(overview?.tag_counts || {}).sort((a, b) => b[1] - a[1]);

  return (
    <div class="workspace">
      {/* Left Navigation Sidebar */}
      <aside class="pane-nav">
        <div class="pane-nav-header">
          <div class="vault-brand">
            <div class="vault-brand-icon">
              <FluentVaultIcon size={16} />
            </div>
            <div style={{ minWidth: 0 }}>
              <div class="vault-brand-title">{overview?.database_name || "KeePass Vault"}</div>
              <div style={{ fontSize: "11px", color: "var(--colorNeutralForeground3)" }}>
                KDBX {overview?.kdbx_version} · {overview?.cipher}
                {overview?.read_only ? " · Read-Only" : ""}
              </div>
            </div>
          </div>
          <button type="button" class="f-btn f-btn-sm f-btn-subtle" onClick={handleLogout} title="Lock Vault">
            Lock
          </button>
        </div>

        <div class="pane-nav-scroll">
          <div class="nav-section-label">Views</div>
          <button
            type="button"
            class={`nav-item ${nav.type === "all" ? "active" : ""}`}
            onClick={() => {
              setNav({ type: "all" });
              setMode("view");
            }}
          >
            <span class="nav-label"><FluentAllIcon /> All Entries</span>
            <span class="nav-count">{overview?.total_entries ?? 0}</span>
          </button>
          <button
            type="button"
            class={`nav-item ${nav.type === "otp" ? "active" : ""}`}
            onClick={() => {
              setNav({ type: "otp" });
              setMode("view");
            }}
          >
            <span class="nav-label"><FluentOtpIcon /> 2FA / OTP Tokens</span>
            <span class="nav-count">{overview?.otp_configured_count ?? 0}</span>
          </button>
          <button
            type="button"
            class={`nav-item ${nav.type === "tokens" ? "active" : ""}`}
            onClick={() => {
              setNav({ type: "tokens" });
              setMode("view");
            }}
          >
            <span class="nav-label"><FluentTokenIcon /> Service Tokens</span>
          </button>
          <button
            type="button"
            class={`nav-item ${nav.type === "keys" ? "active" : ""}`}
            onClick={() => {
              setNav({ type: "keys" });
              setMode("view");
            }}
          >
            <span class="nav-label"><FluentKeyIcon /> SSH &amp; Keys</span>
          </button>
          <button
            type="button"
            class={`nav-item ${nav.type === "audit" ? "active" : ""}`}
            onClick={() => {
              setNav({ type: "audit" });
              setMode("view");
            }}
          >
            <span class="nav-label"><FluentAuditIcon /> Vault Audit</span>
            {(overview?.expired_count ?? 0) > 0 && (
              <span class="f-badge f-badge-danger">{overview?.expired_count}</span>
            )}
          </button>
          <button
            type="button"
            class={`nav-item ${nav.type === "recycle" ? "active" : ""}`}
            onClick={() => {
              setNav({ type: "recycle" });
              setMode("view");
            }}
          >
            <span class="nav-label"><FluentTrashIcon /> Recycle Bin</span>
            <span class="nav-count">{overview?.recycle_bin_entries ?? 0}</span>
          </button>

          <div class="nav-section-label">
            <span>Namespaces</span>
            {!overview?.read_only && (
              <button
                type="button"
                class="f-btn f-btn-sm f-btn-subtle"
                style={{ padding: "2px 6px", minHeight: "20px" }}
                onClick={handleNewFolder}
              >
                + Folder
              </button>
            )}
          </div>
          {renderGroupTree(groups)}

          {tagEntries.length > 0 && (
            <>
              <div class="nav-section-label">Tags</div>
              <div class="tag-cloud">
                {tagEntries.map(([tag, count]) => (
                  <button
                    key={tag}
                    type="button"
                    class={`tag-chip ${selectedTag === tag ? "active" : ""}`}
                    onClick={() => setSelectedTag((prev) => (prev === tag ? "" : tag))}
                  >
                    #{tag} ({count})
                  </button>
                ))}
              </div>
            </>
          )}
        </div>
      </aside>

      {/* Middle Entry List Pane */}
      <section class="pane-list">
        <div class="pane-list-toolbar">
          <TypeaheadSearch
            query={searchQuery}
            onQueryChange={setSearchQuery}
            catalog={catalog}
            groupPaths={allGroupPaths}
            tags={Object.keys(overview?.tag_counts || {})}
            selectedUuid={selectedUuid}
            enableDirectTypeToFind={mode === "view"}
            onSelectEntry={(uuid) => {
              if (nav.type === "audit") setNav({ type: "all" });
              setSelectedUuid(uuid);
              setMode("view");
            }}
          />
          <div class="list-toolbar-row">
            <select
              class="f-select"
              style={{ flex: 1, fontSize: "12.5px", minHeight: "28px", padding: "3px 8px" }}
              value={kindFilter}
              onChange={(e) => setKindFilter((e.target as HTMLSelectElement).value)}
            >
              <option value="">All kinds</option>
              <option value="login">Logins</option>
              <option value="service_token">Service Tokens</option>
              <option value="api_key">API Keys</option>
              <option value="ssh_key">SSH Keys</option>
              <option value="tls_cert">TLS Certs</option>
              <option value="database">Databases / Infra</option>
              <option value="note">Secure Notes</option>
            </select>
            {!overview?.read_only && (
              <button
                type="button"
                class="f-btn f-btn-primary f-btn-sm"
                onClick={() => setMode("create")}
              >
                + New
              </button>
            )}
          </div>
        </div>

        <div class="pane-list-scroll">
          {nav.type === "audit" ? (
            <div class="empty-state" style={{ padding: "28px 12px" }}>
              Viewing Vault Audit in detail pane →
            </div>
          ) : entries.length === 0 ? (
            <div class="empty-state" style={{ padding: "36px 14px" }}>
              No matching entries found.
            </div>
          ) : (
            entries.map((item) => (
              <button
                key={item.uuid}
                type="button"
                class={`entry-row ${selectedUuid === item.uuid && mode !== "create" ? "selected" : ""}`}
                onClick={() => {
                  setSelectedUuid(item.uuid);
                  setMode("view");
                }}
              >
                <div class="entry-row-top">
                  <span class="entry-row-title">
                    <KindFluentIcon kind={item.kind} size={14} /> {highlightMatches(item.title, searchQuery)}
                  </span>
                  <div style={{ display: "flex", gap: "4px", flexShrink: 0 }}>
                    {item.has_otp && <span class="f-badge f-badge-brand">2FA</span>}
                    {item.expired && <span class="f-badge f-badge-danger">Exp</span>}
                  </div>
                </div>
                <div class="entry-row-sub">
                  {item.username ? (
                    <>
                      {highlightMatches(item.username, searchQuery)} ·{" "}
                    </>
                  ) : null}
                  {highlightMatches(item.group_path || "(root)", searchQuery)}
                </div>
              </button>
            ))
          )}
        </div>
      </section>

      {/* Right Detail / Editor / Audit Pane */}
      <main class="pane-detail">
        {mode === "create" ? (
          <EntryEditor
            initial={null}
            defaultGroupPath={nav.type === "group" ? nav.path : "logins/example.com"}
            groupPaths={allGroupPaths}
            onCancel={() => setMode("view")}
            onToast={showToast}
            onSaved={async (saved) => {
              setMode("view");
              setSelectedUuid(saved.uuid);
              if (nav.type === "audit") setNav({ type: "all" });
              await refreshSidebar();
              await loadEntries();
              await loadSelectedEntry(saved.uuid);
            }}
          />
        ) : mode === "edit" && detail ? (
          <EntryEditor
            initial={detail}
            groupPaths={allGroupPaths}
            onCancel={() => setMode("view")}
            onToast={showToast}
            onSaved={async (saved) => {
              setMode("view");
              setSelectedUuid(saved.uuid);
              await refreshSidebar();
              await loadEntries();
              await loadSelectedEntry(saved.uuid);
            }}
          />
        ) : nav.type === "audit" ? (
          <div class="detail-container">
            <div class="f-card">
              <div class="f-card-header">
                <div>
                  <h2 class="detail-hero-title" style={{ margin: 0 }}>
                    Vault Hygiene &amp; Security Audit
                  </h2>
                  <div class="form-hint">
                    Checked {auditReport?.checked_entries ?? 0} active entries against expiry, entropy, secret-protection, and namespace guidelines.
                  </div>
                </div>
                <button type="button" class="f-btn" onClick={() => void loadEntries()}>
                  Re-run Audit
                </button>
              </div>

              {!auditReport || auditReport.findings.length === 0 ? (
                <div class="alert-box" style={{ background: "var(--colorStatusSuccessBg)", color: "var(--colorStatusSuccessFg)" }}>
                  ✓ Zero hygiene or security issues detected.
                </div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
                  {auditReport.findings.map((f, idx) => (
                    <div key={idx} class="field-value-box" style={{ flexDirection: "column", alignItems: "flex-start", padding: "12px" }}>
                      <div style={{ display: "flex", justifyContent: "space-between", width: "100%", gap: "8px", alignItems: "center" }}>
                        <div style={{ display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap" }}>
                          <span
                            class={`f-badge ${
                              f.severity === "high"
                                ? "f-badge-danger"
                                : f.severity === "medium"
                                ? "f-badge-warning"
                                : ""
                            }`}
                          >
                            {f.severity.toUpperCase()}
                          </span>
                          <code style={{ fontWeight: 600 }}>{f.code}</code>
                          <span class="mono" style={{ color: "var(--colorNeutralForeground2)" }}>
                            {f.path}
                          </span>
                        </div>
                        {f.uuid && (
                          <button
                            type="button"
                            class="f-btn f-btn-sm"
                            onClick={() => {
                              setNav({ type: "all" });
                              setSelectedUuid(f.uuid!);
                            }}
                          >
                            Inspect →
                          </button>
                        )}
                      </div>
                      <div style={{ fontSize: "13px", marginTop: "4px" }}>{f.message}</div>
                      <div class="form-hint">Recommendation: {f.recommendation}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        ) : !detail ? (
          <div class="empty-state">
            Select an entry from the list to inspect credentials, OTP QR codes, keys, or notes.
          </div>
        ) : (
          <div class="detail-container">
            {/* Hero Header Card */}
            <div class="f-card">
              <div class="f-card-header" style={{ marginBottom: "8px" }}>
                <div>
                  <div class="detail-breadcrumb">{detail.path}</div>
                  <h2 class="detail-hero-title">
                    <KindFluentIcon kind={detail.kind} size={20} /> {detail.title}
                  </h2>
                  <div style={{ display: "flex", gap: "6px", flexWrap: "wrap", marginTop: "6px" }}>
                    <span class="f-badge f-badge-brand">{detail.kind}</span>
                    {detail.has_otp && <span class="f-badge f-badge-success">TOTP 2FA</span>}
                    {detail.expired && <span class="f-badge f-badge-danger">Expired</span>}
                    {detail.expires && !detail.expired && (
                      <span class="f-badge">Expires {detail.expires_at?.slice(0, 10)}</span>
                    )}
                    {detail.in_recycle_bin && <span class="f-badge f-badge-warning">In Recycle Bin</span>}
                    {detail.tags.map((t) => (
                      <span key={t} class="f-badge">
                        #{t}
                      </span>
                    ))}
                  </div>
                </div>

                {!overview?.read_only && (
                  <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
                    <button type="button" class="f-btn f-btn-primary" onClick={() => setMode("edit")}>
                      Edit
                    </button>
                    {detail.has_password && (
                      <button type="button" class="f-btn" onClick={handleRotate}>
                        Rotate
                      </button>
                    )}
                    <button
                      type="button"
                      class="f-btn f-btn-danger"
                      onClick={() => handleDelete(Boolean(detail.in_recycle_bin))}
                    >
                      {detail.in_recycle_bin ? "Purge" : "Delete"}
                    </button>
                  </div>
                )}
              </div>

              {detail.warnings && detail.warnings.length > 0 && (
                <div class="alert-box alert-warning" style={{ marginTop: "10px" }}>
                  <strong>Guideline Hints:</strong>
                  <ul style={{ margin: "4px 0 0 18px", padding: 0 }}>
                    {detail.warnings.map((w, i) => (
                      <li key={i}>{w}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>

            {/* Primary Credentials Card */}
            <div class="f-card">
              <h3 class="f-card-title" style={{ marginBottom: "14px" }}>
                Credentials
              </h3>
              <div class="field-grid">
                <div class="field-label">
                  {detail.kind === "service_token" || detail.kind === "api_key"
                    ? "Principal / Key ID"
                    : "Username"}
                </div>
                <div class="field-value-box">
                  <span class="mono">{detail.username || "—"}</span>
                  {detail.username && (
                    <button
                      type="button"
                      class="f-btn f-btn-sm"
                      onClick={async () => {
                        await copyToClipboard(detail.username);
                        showToast("Copied username");
                      }}
                    >
                      Copy
                    </button>
                  )}
                </div>

                <div class="field-label">
                  {detail.kind === "service_token" || detail.kind === "api_key"
                    ? "Token / Secret"
                    : "Password"}
                </div>
                <div class="field-value-box">
                  <span class="mono" style={{ wordBreak: "break-all" }}>
                    {!detail.has_password
                      ? "—"
                      : revealedPw !== null
                      ? revealedPw
                      : "••••••••••••••••••••"}
                  </span>
                  {detail.has_password && (
                    <div style={{ display: "flex", gap: "6px", flexShrink: 0 }}>
                      <button type="button" class="f-btn f-btn-sm" onClick={toggleRevealPassword}>
                        {revealedPw !== null ? "Hide" : "Reveal"}
                      </button>
                      <button
                        type="button"
                        class="f-btn f-btn-sm f-btn-primary"
                        onClick={() => copySecretField("Password", "password")}
                      >
                        Copy
                      </button>
                    </div>
                  )}
                </div>

                {detail.url && (
                  <>
                    <div class="field-label">URL</div>
                    <div class="field-value-box">
                      <a
                        href={detail.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        class="mono"
                        style={{ color: "var(--colorBrandForeground1)", textDecoration: "none" }}
                      >
                        {detail.url}
                      </a>
                      <button
                        type="button"
                        class="f-btn f-btn-sm"
                        onClick={async () => {
                          await copyToClipboard(detail.url);
                          showToast("Copied URL");
                        }}
                      >
                        Copy
                      </button>
                    </div>
                  </>
                )}

                <div class="field-label">Entry UUID</div>
                <div class="field-value-box">
                  <span class="mono" style={{ fontSize: "12px", color: "var(--colorNeutralForeground3)" }}>
                    {detail.uuid}
                  </span>
                  <button
                    type="button"
                    class="f-btn f-btn-sm f-btn-subtle"
                    onClick={async () => {
                      await copyToClipboard(detail.uuid);
                      showToast("Copied UUID");
                    }}
                  >
                    Copy
                  </button>
                </div>
              </div>
            </div>

            {/* Live OTP & QR Code Card */}
            {detail.has_otp && <OtpLiveCard uuid={detail.uuid} onToast={showToast} />}

            {/* SSH / TLS Key Identity Card */}
            {keyInspection && (keyInspection.public_key || keyInspection.fingerprint_sha256 || keyInspection.cert_subject) && (
              <div class="f-card">
                <h3 class="f-card-title" style={{ marginBottom: "14px" }}>
                  Cryptographic Key Identity
                </h3>
                <div class="field-grid">
                  {keyInspection.key_algorithm && (
                    <>
                      <div class="field-label">Algorithm</div>
                      <div class="field-value-box mono">{keyInspection.key_algorithm}</div>
                    </>
                  )}
                  {keyInspection.fingerprint_sha256 && (
                    <>
                      <div class="field-label">Fingerprint</div>
                      <div class="field-value-box">
                        <span class="mono" style={{ wordBreak: "break-all" }}>
                          {keyInspection.fingerprint_sha256}
                        </span>
                        <button
                          type="button"
                          class="f-btn f-btn-sm"
                          onClick={async () => {
                            await copyToClipboard(keyInspection.fingerprint_sha256!);
                            showToast("Copied fingerprint");
                          }}
                        >
                          Copy
                        </button>
                      </div>
                    </>
                  )}
                  {keyInspection.public_key && (
                    <>
                      <div class="field-label">Public Key</div>
                      <div class="field-value-box">
                        <span class="mono" style={{ fontSize: "12px", wordBreak: "break-all" }}>
                          {keyInspection.public_key}
                        </span>
                        <button
                          type="button"
                          class="f-btn f-btn-sm"
                          onClick={async () => {
                            await copyToClipboard(keyInspection.public_key!);
                            showToast("Copied public key");
                          }}
                        >
                          Copy
                        </button>
                      </div>
                    </>
                  )}
                  {keyInspection.cert_subject && (
                    <>
                      <div class="field-label">Certificate</div>
                      <div class="field-value-box mono" style={{ fontSize: "12px" }}>
                        {keyInspection.cert_subject} (valid until {keyInspection.cert_not_after?.slice(0, 10)})
                      </div>
                    </>
                  )}
                </div>
              </div>
            )}

            {/* Custom Fields & Annotations */}
            {detail.custom_fields.filter((cf) => cf.key.toLowerCase() !== "otp").length > 0 && (
              <div class="f-card">
                <h3 class="f-card-title" style={{ marginBottom: "14px" }}>
                  Custom Fields &amp; Annotations
                </h3>
                <div class="field-grid">
                  {detail.custom_fields
                    .filter((cf) => cf.key.toLowerCase() !== "otp")
                    .map((cf) => {
                      const isRevealed = revealedCustom[cf.key] !== undefined;
                      const displayVal = cf.protected
                        ? isRevealed
                          ? revealedCustom[cf.key]
                          : "••••••••••••"
                        : cf.value || "—";
                      return (
                        <div key={cf.key} style={{ display: "contents" }}>
                          <div class="field-label mono" style={{ wordBreak: "break-all" }}>
                            {cf.key}
                          </div>
                          <div class="field-value-box">
                            <span class="mono" style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}>
                              {displayVal}
                            </span>
                            <div style={{ display: "flex", gap: "6px", flexShrink: 0 }}>
                              {cf.protected && (
                                <button
                                  type="button"
                                  class="f-btn f-btn-sm"
                                  onClick={() => toggleRevealCustom(cf.key)}
                                >
                                  {isRevealed ? "Hide" : "Reveal"}
                                </button>
                              )}
                              <button
                                type="button"
                                class="f-btn f-btn-sm"
                                onClick={() => copySecretField(cf.key, cf.key)}
                              >
                                Copy
                              </button>
                            </div>
                          </div>
                        </div>
                      );
                    })}
                </div>
              </div>
            )}

            {/* Notes Card */}
            {detail.notes && (
              <div class="f-card">
                <h3 class="f-card-title" style={{ marginBottom: "10px" }}>
                  Notes
                </h3>
                <pre class="notes-pre">{detail.notes}</pre>
              </div>
            )}

            {/* Attachments & History Card */}
            <div class="f-card">
              <div class="f-card-header">
                <h3 class="f-card-title">Attachments &amp; Revision History</h3>
                {!overview?.read_only && (
                  <>
                    <input
                      ref={fileInputRef}
                      type="file"
                      style={{ display: "none" }}
                      onChange={(e) => {
                        const f = (e.target as HTMLInputElement).files?.[0];
                        if (f) void handleUploadAttachment(f);
                        (e.target as HTMLInputElement).value = "";
                      }}
                    />
                    <button
                      type="button"
                      class="f-btn f-btn-sm"
                      onClick={() => fileInputRef.current?.click()}
                    >
                      + Attach File
                    </button>
                  </>
                )}
              </div>

              {detail.attachments && detail.attachments.length > 0 ? (
                <div style={{ display: "flex", flexDirection: "column", gap: "6px", marginBottom: "14px" }}>
                  {detail.attachments.map((att) => (
                    <div key={att.name} class="field-value-box">
                      <span class="mono">
                        {att.name} ({att.size_bytes} bytes)
                      </span>
                      <div style={{ display: "flex", gap: "6px" }}>
                        <button
                          type="button"
                          class="f-btn f-btn-sm"
                          onClick={() => handleDownloadAttachment(att.name)}
                        >
                          Download
                        </button>
                        {!overview?.read_only && (
                          <button
                            type="button"
                            class="f-btn f-btn-sm f-btn-subtle"
                            onClick={async () => {
                              if (!window.confirm(`Remove attachment "${att.name}"?`)) return;
                              await api.deleteAttachment(detail.uuid, att.name);
                              showToast("Removed attachment");
                              await loadSelectedEntry(detail.uuid);
                            }}
                          >
                            Remove
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div class="form-hint" style={{ marginBottom: "12px" }}>
                  No binary attachments.
                </div>
              )}

              <div class="field-label" style={{ marginBottom: "6px" }}>
                History Snapshots ({detail.history_count})
              </div>
              {detail.history && detail.history.length > 0 ? (
                <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                  {detail.history.slice(0, 5).map((h) => (
                    <div key={h.index} class="field-value-box">
                      <span style={{ fontSize: "12.5px" }}>
                        <strong>#{h.index}</strong> · {h.modified_at?.replace("T", " ").replace("Z", " UTC") || "prior"} ·{" "}
                        <span class="mono">{h.title}</span>
                      </span>
                      <button
                        type="button"
                        class="f-btn f-btn-sm"
                        onClick={() => copySecretField("Password", `historical password #${h.index}`, h.index)}
                      >
                        Copy Old Secret
                      </button>
                    </div>
                  ))}
                </div>
              ) : (
                <div class="form-hint">No prior revisions recorded yet.</div>
              )}
            </div>
          </div>
        )}
      </main>

      {toast && <div class="toast">{toast}</div>}
    </div>
  );
}
