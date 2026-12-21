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
  FluentAlertIcon,
  FluentAllIcon,
  FluentAuditIcon,
  FluentFolderIcon,
  FluentKeyIcon,
  FluentMenuIcon,
  FluentOtpIcon,
  FluentTokenIcon,
  FluentTrashIcon,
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

type ThemeChoice = "system" | "light" | "dark";

const THEME_STORAGE_KEY = "keepass-mcp.theme";

function applyThemeChoice(choice: ThemeChoice) {
  const root = document.documentElement;
  if (choice === "light" || choice === "dark") {
    root.dataset.theme = choice;
  } else {
    delete root.dataset.theme;
  }
}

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
  const [theme, setTheme] = useState<ThemeChoice>(() => {
    try {
      const saved = localStorage.getItem(THEME_STORAGE_KEY);
      if (saved === "light" || saved === "dark" || saved === "system") return saved;
    } catch {
      // ignore
    }
    return "system";
  });

  const [checkingSession, setCheckingSession] = useState(true);
  const [authenticated, setAuthenticated] = useState(false);
  const [overview, setOverview] = useState<VaultOverview | null>(null);
  const [groups, setGroups] = useState<GroupNode[]>([]);

  const [drawerOpen, setDrawerOpen] = useState(false);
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

  useEffect(() => {
    applyThemeChoice(theme);
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // ignore
    }
  }, [theme]);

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
    return (
      <div class="empty-state">
        <p>Connecting…</p>
      </div>
    );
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

  const selectNav = (next: NavSelection) => {
    setNav(next);
    setMode("view");
    setDrawerOpen(false);
  };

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
    if (
      !window.confirm(
        `Generate a new 24-character CSPRNG secret for "${detail.path}"? Previous versions remain in History.`
      )
    ) {
      return;
    }
    try {
      await api.rotateSecret(detail.uuid);
      showToast("Rotated secret (saved prior version in history)");
      await loadSelectedEntry(detail.uuid);
      await refreshSidebar();
    } catch (e: any) {
      showToast(e?.message || "Rotation failed");
    }
  };

  const handleDelete = async (permanent: boolean) => {
    if (!detail || overview?.read_only) return;
    const promptMsg = permanent
      ? `Permanently delete "${detail.path}"? This cannot be undone.`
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
    const input = window.prompt("Folder path to create:", defaultPrefix);
    if (!input || !input.trim()) return;
    try {
      await api.createGroup(input.trim());
      await refreshSidebar();
      selectNav({ type: "group", path: input.trim().replace(/^\/+|\/+$/g, "") });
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
            class="nav-item"
            aria-current={isSelected ? "true" : undefined}
            style={{ paddingLeft: `${10 + depth * 14}px` }}
            onClick={() => selectNav({ type: "group", path: node.path })}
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

  const topbarLabel =
    mode === "create"
      ? "New entry"
      : mode === "edit" && detail
      ? `Editing · ${detail.path}`
      : nav.type === "audit"
      ? "Vault audit"
      : detail
      ? detail.path
      : "KeePass Vault";

  return (
    <div class="workspace">
      {/* Left Navigation Sidebar */}
      <aside id="sidebar" class={`pane-nav ${drawerOpen ? "open" : ""}`} aria-label="Vault navigation">
        <header>
          <h1>{overview?.database_name || "KeePass Vault"}</h1>
          <button type="button" class="quiet sm" onClick={handleLogout} title="Lock vault">
            Lock
          </button>
        </header>

        <nav class="pane-nav-scroll" aria-label="Views and namespaces">
          <div class="nav-section-header">Views</div>
          <button
            type="button"
            class="nav-item"
            aria-current={nav.type === "all" ? "true" : undefined}
            onClick={() => selectNav({ type: "all" })}
          >
            <span class="nav-label">
              <FluentAllIcon /> All entries
            </span>
            <span class="nav-count">{overview?.total_entries ?? 0}</span>
          </button>
          <button
            type="button"
            class="nav-item"
            aria-current={nav.type === "otp" ? "true" : undefined}
            onClick={() => selectNav({ type: "otp" })}
          >
            <span class="nav-label">
              <FluentOtpIcon /> 2FA / OTP
            </span>
            <span class="nav-count">{overview?.otp_configured_count ?? 0}</span>
          </button>
          <button
            type="button"
            class="nav-item"
            aria-current={nav.type === "tokens" ? "true" : undefined}
            onClick={() => selectNav({ type: "tokens" })}
          >
            <span class="nav-label">
              <FluentTokenIcon /> Service tokens
            </span>
          </button>
          <button
            type="button"
            class="nav-item"
            aria-current={nav.type === "keys" ? "true" : undefined}
            onClick={() => selectNav({ type: "keys" })}
          >
            <span class="nav-label">
              <FluentKeyIcon /> SSH and keys
            </span>
          </button>
          <button
            type="button"
            class="nav-item"
            aria-current={nav.type === "audit" ? "true" : undefined}
            onClick={() => selectNav({ type: "audit" })}
          >
            <span class="nav-label">
              <FluentAuditIcon /> Vault audit
            </span>
            {(overview?.expired_count ?? 0) > 0 && (
              <span class="meta-tag bad">{overview?.expired_count}</span>
            )}
          </button>
          <button
            type="button"
            class="nav-item"
            aria-current={nav.type === "recycle" ? "true" : undefined}
            onClick={() => selectNav({ type: "recycle" })}
          >
            <span class="nav-label">
              <FluentTrashIcon /> Recycle bin
            </span>
            <span class="nav-count">{overview?.recycle_bin_entries ?? 0}</span>
          </button>

          <div class="nav-section-header">
            <span>Namespaces</span>
            {!overview?.read_only && (
              <button type="button" class="sm" onClick={handleNewFolder}>
                + Folder
              </button>
            )}
          </div>
          {renderGroupTree(groups)}

          {tagEntries.length > 0 && (
            <>
              <div class="nav-section-header">Tags</div>
              <div class="tag-cloud">
                {tagEntries.map(([tag, count]) => (
                  <button
                    key={tag}
                    type="button"
                    class="tag-btn"
                    aria-pressed={selectedTag === tag}
                    onClick={() => setSelectedTag((prev) => (prev === tag ? "" : tag))}
                  >
                    {tag} · {count}
                  </button>
                ))}
              </div>
            </>
          )}
        </nav>

        <footer>
          <span class="vault-status" role="status">
            KDBX {overview?.kdbx_version} · {overview?.cipher}
            {overview?.read_only ? " · Read-only" : ""}
          </span>
          <label class="sr" for="theme-select">
            Appearance
          </label>
          <select
            id="theme-select"
            title="Appearance"
            value={theme}
            onChange={(e) => setTheme((e.target as HTMLSelectElement).value as ThemeChoice)}
          >
            <option value="system">System</option>
            <option value="light">Light</option>
            <option value="dark">Dark</option>
          </select>
        </footer>
      </aside>

      <div id="scrim" class={drawerOpen ? "open" : ""} onClick={() => setDrawerOpen(false)} />

      {/* Middle Entry List Column */}
      <section class="pane-list" aria-label="Entries">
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
            <label class="sr" for="kind-filter">
              Filter by kind
            </label>
            <select
              id="kind-filter"
              value={kindFilter}
              onChange={(e) => setKindFilter((e.target as HTMLSelectElement).value)}
            >
              <option value="">All kinds</option>
              <option value="login">Logins</option>
              <option value="service_token">Service tokens</option>
              <option value="api_key">API keys</option>
              <option value="ssh_key">SSH keys</option>
              <option value="tls_cert">TLS certificates</option>
              <option value="database">Databases / infra</option>
              <option value="note">Secure notes</option>
            </select>
            {!overview?.read_only && (
              <button
                type="button"
                class="primary sm"
                onClick={() => setMode("create")}
              >
                + New
              </button>
            )}
          </div>
        </div>

        <div class="pane-list-scroll">
          {nav.type === "audit" ? (
            <p class="muted" style={{ padding: "0.75rem 0.6rem", fontSize: "12px" }}>
              Audit results shown in the detail column.
            </p>
          ) : entries.length === 0 ? (
            <p class="muted" style={{ padding: "0.75rem 0.6rem", fontSize: "13px" }}>
              No matching entries.
            </p>
          ) : (
            entries.map((item) => {
              const isSelected = selectedUuid === item.uuid && mode !== "create";
              return (
                <button
                  key={item.uuid}
                  type="button"
                  class="entry-row"
                  aria-current={isSelected ? "true" : undefined}
                  onClick={() => {
                    setSelectedUuid(item.uuid);
                    setMode("view");
                  }}
                >
                  <div class="entry-row-top">
                    <span class="entry-row-title">
                      <KindFluentIcon kind={item.kind} size={14} />{" "}
                      {highlightMatches(item.title, searchQuery)}
                    </span>
                    <span style={{ display: "inline-flex", gap: "4px", flex: "none" }}>
                      {item.has_otp && <span class="meta-tag ok">2FA</span>}
                      {item.expired && <span class="meta-tag bad">Expired</span>}
                    </span>
                  </div>
                  <span class="entry-row-sub">
                    {item.username ? (
                      <>
                        {highlightMatches(item.username, searchQuery)} ·{" "}
                      </>
                    ) : null}
                    {highlightMatches(item.group_path || "(root)", searchQuery)}
                  </span>
                </button>
              );
            })
          )}
        </div>
      </section>

      {/* Right Main Inspector / Editor Column */}
      <main class="pane-detail">
        <header class="topbar">
          <button
            id="menu"
            type="button"
            class="iconbtn"
            aria-label="Vault navigation"
            aria-expanded={drawerOpen}
            aria-controls="sidebar"
            onClick={() => setDrawerOpen((v) => !v)}
          >
            <FluentMenuIcon />
          </button>

          <span class="topbar-title mono">{topbarLabel}</span>

          {mode === "view" && detail && nav.type !== "audit" && !overview?.read_only && (
            <div style={{ display: "flex", gap: "0.4rem" }}>
              <button type="button" class="primary sm" onClick={() => setMode("edit")}>
                Edit
              </button>
              {detail.has_password && (
                <button type="button" class="quiet sm" onClick={handleRotate}>
                  Rotate
                </button>
              )}
              <button
                type="button"
                class="delete-confirm sm"
                onClick={() => handleDelete(Boolean(detail.in_recycle_bin))}
              >
                {detail.in_recycle_bin ? "Purge" : "Delete"}
              </button>
            </div>
          )}

          {nav.type === "audit" && mode === "view" && (
            <button type="button" class="quiet sm" onClick={() => void loadEntries()}>
              Re-run audit
            </button>
          )}
        </header>

        <div class="detail-scroll">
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
            <div class="content">
              <div class="entry-header">
                <h2 class="entry-heading" style={{ margin: 0 }}>
                  Vault hygiene and security audit
                </h2>
                <p class="form-hint" style={{ marginTop: "0.25rem" }}>
                  Checked {auditReport?.checked_entries ?? 0} active entries against expiry, secret strength, stream protection, and namespace rules.
                </p>
              </div>

              {!auditReport || auditReport.findings.length === 0 ? (
                <div class="notice" role="status">
                  <span class="notice-body">No hygiene or security issues found.</span>
                </div>
              ) : (
                <dl class="prop-list" style={{ borderTop: 0 }}>
                  {auditReport.findings.map((f, idx) => (
                    <div key={idx} class="prop-row" style={{ gridTemplateColumns: "1fr auto" }}>
                      <div>
                        <div style={{ display: "flex", gap: "0.45rem", alignItems: "center", flexWrap: "wrap" }}>
                          <span
                            class={`meta-tag ${
                              f.severity === "high"
                                ? "bad"
                                : f.severity === "medium"
                                ? "warn"
                                : ""
                            }`}
                          >
                            {f.severity}
                          </span>
                          <code style={{ fontWeight: 600 }}>{f.code}</code>
                          <span class="mono muted" style={{ fontSize: "12px" }}>
                            {f.path}
                          </span>
                        </div>
                        <p style={{ marginTop: "0.25rem" }}>{f.message}</p>
                        <p class="form-hint" style={{ marginTop: "0.15rem" }}>
                          {f.recommendation}
                        </p>
                      </div>
                      {f.uuid && (
                        <button
                          type="button"
                          class="quiet sm"
                          onClick={() => {
                            setNav({ type: "all" });
                            setSelectedUuid(f.uuid!);
                          }}
                        >
                          Open
                        </button>
                      )}
                    </div>
                  ))}
                </dl>
              )}
            </div>
          ) : !detail ? (
            <div class="empty-state">
              <h2>Select an entry</h2>
              <p>Choose an item from the list or press / to search.</p>
            </div>
          ) : (
            <div class="content">
              <div class="entry-header">
                <h2 class="entry-heading">
                  <KindFluentIcon kind={detail.kind} size={18} />
                  <span>{detail.title}</span>
                </h2>
                <div class="entry-meta-row">
                  <span class="meta-tag">{detail.kind}</span>
                  {detail.has_otp && <span class="meta-tag ok">TOTP 2FA</span>}
                  {detail.expired && <span class="meta-tag bad">Expired</span>}
                  {detail.expires && !detail.expired && (
                    <span class="meta-tag">Expires {detail.expires_at?.slice(0, 10)}</span>
                  )}
                  {detail.in_recycle_bin && <span class="meta-tag warn">Recycle bin</span>}
                  {detail.tags.map((t) => (
                    <span key={t} class="meta-tag">
                      {t}
                    </span>
                  ))}
                </div>

                {detail.warnings && detail.warnings.length > 0 && (
                  <div class="notice" role="status">
                    <FluentAlertIcon size={16} />
                    <div class="notice-body">
                      <strong>Guideline suggestions</strong>
                      <ul style={{ margin: "0.25rem 0 0 1.1rem", padding: 0 }}>
                        {detail.warnings.map((w, i) => (
                          <li key={i}>{w}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                )}
              </div>

              {/* Credentials Section */}
              <section class="section" aria-labelledby="cred-heading">
                <div class="section-head">
                  <h3 id="cred-heading">Credentials</h3>
                </div>
                <dl class="prop-list">
                  <div class="prop-row">
                    <dt>
                      {detail.kind === "service_token" || detail.kind === "api_key"
                        ? "Principal / key ID"
                        : "Username"}
                    </dt>
                    <dd class="mono">{detail.username || "—"}</dd>
                    <div class="prop-actions">
                      {detail.username && (
                        <button
                          type="button"
                          class="quiet sm"
                          onClick={async () => {
                            await copyToClipboard(detail.username);
                            showToast("Copied username");
                          }}
                        >
                          Copy
                        </button>
                      )}
                    </div>
                  </div>

                  <div class="prop-row">
                    <dt>
                      {detail.kind === "service_token" || detail.kind === "api_key"
                        ? "Token / secret"
                        : "Password"}
                    </dt>
                    <dd class="mono">
                      {!detail.has_password
                        ? "—"
                        : revealedPw !== null
                        ? revealedPw
                        : "••••••••••••••••••••"}
                    </dd>
                    <div class="prop-actions">
                      {detail.has_password && (
                        <>
                          <button type="button" class="quiet sm" onClick={toggleRevealPassword}>
                            {revealedPw !== null ? "Hide" : "Reveal"}
                          </button>
                          <button
                            type="button"
                            class="primary sm"
                            onClick={() => copySecretField("Password", "password")}
                          >
                            Copy
                          </button>
                        </>
                      )}
                    </div>
                  </div>

                  {detail.url && (
                    <div class="prop-row">
                      <dt>URL</dt>
                      <dd class="mono">
                        <a href={detail.url} target="_blank" rel="noopener noreferrer">
                          {detail.url}
                        </a>
                      </dd>
                      <div class="prop-actions">
                        <button
                          type="button"
                          class="quiet sm"
                          onClick={async () => {
                            await copyToClipboard(detail.url);
                            showToast("Copied URL");
                          }}
                        >
                          Copy
                        </button>
                      </div>
                    </div>
                  )}

                  <div class="prop-row">
                    <dt>UUID</dt>
                    <dd class="mono muted" style={{ fontSize: "12px" }}>
                      {detail.uuid}
                    </dd>
                    <div class="prop-actions">
                      <button
                        type="button"
                        class="sm"
                        onClick={async () => {
                          await copyToClipboard(detail.uuid);
                          showToast("Copied UUID");
                        }}
                      >
                        Copy
                      </button>
                    </div>
                  </div>
                </dl>
              </section>

              {/* Live TOTP & QR Code Section */}
              {detail.has_otp && <OtpLiveCard uuid={detail.uuid} onToast={showToast} />}

              {/* Cryptographic Key Identity Section */}
              {keyInspection &&
                (keyInspection.public_key ||
                  keyInspection.fingerprint_sha256 ||
                  keyInspection.cert_subject) && (
                  <section class="section" aria-labelledby="key-heading">
                    <div class="section-head">
                      <h3 id="key-heading">Cryptographic key</h3>
                    </div>
                    <dl class="prop-list">
                      {keyInspection.key_algorithm && (
                        <div class="prop-row">
                          <dt>Algorithm</dt>
                          <dd class="mono">{keyInspection.key_algorithm}</dd>
                          <div class="prop-actions" />
                        </div>
                      )}
                      {keyInspection.fingerprint_sha256 && (
                        <div class="prop-row">
                          <dt>Fingerprint</dt>
                          <dd class="mono">{keyInspection.fingerprint_sha256}</dd>
                          <div class="prop-actions">
                            <button
                              type="button"
                              class="quiet sm"
                              onClick={async () => {
                                await copyToClipboard(keyInspection.fingerprint_sha256!);
                                showToast("Copied fingerprint");
                              }}
                            >
                              Copy
                            </button>
                          </div>
                        </div>
                      )}
                      {keyInspection.public_key && (
                        <div class="prop-row">
                          <dt>Public key</dt>
                          <dd class="mono" style={{ fontSize: "12px" }}>
                            {keyInspection.public_key}
                          </dd>
                          <div class="prop-actions">
                            <button
                              type="button"
                              class="quiet sm"
                              onClick={async () => {
                                await copyToClipboard(keyInspection.public_key!);
                                showToast("Copied public key");
                              }}
                            >
                              Copy
                            </button>
                          </div>
                        </div>
                      )}
                      {keyInspection.cert_subject && (
                        <div class="prop-row">
                          <dt>Certificate</dt>
                          <dd class="mono" style={{ fontSize: "12px" }}>
                            {keyInspection.cert_subject} · valid until{" "}
                            {keyInspection.cert_not_after?.slice(0, 10)}
                          </dd>
                          <div class="prop-actions" />
                        </div>
                      )}
                    </dl>
                  </section>
                )}

              {/* Custom Fields & Annotations */}
              {detail.custom_fields.filter((cf) => cf.key.toLowerCase() !== "otp").length > 0 && (
                <section class="section" aria-labelledby="custom-heading">
                  <div class="section-head">
                    <h3 id="custom-heading">Custom fields</h3>
                  </div>
                  <dl class="prop-list">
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
                          <div key={cf.key} class="prop-row">
                            <dt class="mono">{cf.key}</dt>
                            <dd class="mono" style={{ whiteSpace: "pre-wrap" }}>
                              {displayVal}
                            </dd>
                            <div class="prop-actions">
                              {cf.protected && (
                                <button
                                  type="button"
                                  class="quiet sm"
                                  onClick={() => toggleRevealCustom(cf.key)}
                                >
                                  {isRevealed ? "Hide" : "Reveal"}
                                </button>
                              )}
                              <button
                                type="button"
                                class="quiet sm"
                                onClick={() => copySecretField(cf.key, cf.key)}
                              >
                                Copy
                              </button>
                            </div>
                          </div>
                        );
                      })}
                  </dl>
                </section>
              )}

              {/* Notes Section */}
              {detail.notes && (
                <section class="section" aria-labelledby="notes-heading">
                  <div class="section-head">
                    <h3 id="notes-heading">Notes</h3>
                  </div>
                  <pre class="notes-block">{detail.notes}</pre>
                </section>
              )}

              {/* Attachments & Revision History */}
              <section class="section" aria-labelledby="att-heading">
                <div class="section-head">
                  <h3 id="att-heading">Attachments and history ({detail.history_count})</h3>
                  {!overview?.read_only && (
                    <>
                      <input
                        ref={fileInputRef}
                        type="file"
                        hidden
                        onChange={(e) => {
                          const f = (e.target as HTMLInputElement).files?.[0];
                          if (f) void handleUploadAttachment(f);
                          (e.target as HTMLInputElement).value = "";
                        }}
                      />
                      <button
                        type="button"
                        class="quiet sm"
                        onClick={() => fileInputRef.current?.click()}
                      >
                        + Attach file
                      </button>
                    </>
                  )}
                </div>

                {(detail.attachments && detail.attachments.length > 0) ||
                (detail.history && detail.history.length > 0) ? (
                  <dl class="prop-list">
                    {(detail.attachments || []).map((att) => (
                      <div key={att.name} class="prop-row">
                        <dt>Attachment</dt>
                        <dd class="mono">
                          {att.name} <span class="muted">({att.size_bytes} B)</span>
                        </dd>
                        <div class="prop-actions">
                          <button
                            type="button"
                            class="quiet sm"
                            onClick={() => handleDownloadAttachment(att.name)}
                          >
                            Download
                          </button>
                          {!overview?.read_only && (
                            <button
                              type="button"
                              class="sm"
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

                    {(detail.history || []).slice(0, 5).map((h) => (
                      <div key={h.index} class="prop-row">
                        <dt>Revision #{h.index}</dt>
                        <dd style={{ fontSize: "13px" }}>
                          {h.modified_at?.replace("T", " ").replace("Z", " UTC") || "prior"} ·{" "}
                          <span class="mono">{h.title}</span>
                        </dd>
                        <div class="prop-actions">
                          <button
                            type="button"
                            class="quiet sm"
                            onClick={() =>
                              copySecretField("Password", `historical secret #${h.index}`, h.index)
                            }
                          >
                            Copy old secret
                          </button>
                        </div>
                      </div>
                    ))}
                  </dl>
                ) : (
                  <p class="form-hint">No attachments or prior revisions recorded.</p>
                )}
              </section>
            </div>
          )}
        </div>
      </main>

      <output class="sr" aria-live="polite">
        {toast}
      </output>
      {toast && <div class="toast">{toast}</div>}
    </div>
  );
}
