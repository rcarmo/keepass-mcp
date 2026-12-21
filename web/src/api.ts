export interface VaultOverview {
  database_name: string;
  database_description?: string;
  kdbx_version: string;
  cipher: string;
  read_only: boolean;
  recycle_bin_enabled: boolean;
  total_groups: number;
  total_entries: number;
  recycle_bin_entries: number;
  otp_configured_count: number;
  expired_count: number;
  top_namespaces: Record<string, number>;
  tag_counts: Record<string, number>;
}

export interface GroupNode {
  uuid: string;
  name: string;
  path: string;
  notes?: string;
  is_recycle_bin?: boolean;
  entry_count: number;
  total_entries: number;
  subgroup_count: number;
  children?: GroupNode[];
}

export interface EntrySummary {
  uuid: string;
  path: string;
  group_path: string;
  title: string;
  kind: string;
  username?: string;
  url?: string;
  tags?: string[];
  has_password: boolean;
  has_otp: boolean;
  has_notes: boolean;
  attachment_count?: number;
  custom_keys?: string[];
  annotations?: Record<string, string>;
  expires: boolean;
  expires_at?: string;
  expired: boolean;
  in_recycle_bin?: boolean;
  created_at?: string;
  modified_at?: string;
}

export interface CustomFieldMeta {
  key: string;
  protected: boolean;
  value?: string;
}

export interface AttachmentMeta {
  name: string;
  id: number;
  size_bytes: number;
  sha256?: string;
  is_utf8: boolean;
  mime_hint?: string;
}

export interface HistorySummary {
  index: number;
  title: string;
  username?: string;
  modified_at?: string;
}

export interface EntryDetail {
  uuid: string;
  path: string;
  group_uuid: string;
  group_path: string;
  title: string;
  kind: string;
  username: string;
  password: string;
  has_password: boolean;
  url: string;
  notes: string;
  tags: string[];
  custom_fields: CustomFieldMeta[];
  custom_data?: Record<string, string>;
  attachments?: AttachmentMeta[];
  has_otp: boolean;
  otp_issuer?: string;
  otp_account?: string;
  foreground_color?: string;
  background_color?: string;
  expires: boolean;
  expires_at?: string;
  expired: boolean;
  in_recycle_bin?: boolean;
  created_at?: string;
  modified_at?: string;
  history_count: number;
  history?: HistorySummary[];
  warnings?: string[];
}

export interface OTPCodeResult {
  uuid: string;
  path: string;
  code: string;
  digits: number;
  period: number;
  remaining_seconds: number;
  algorithm: string;
  issuer?: string;
  account?: string;
  issued_at: string;
  expires_at: string;
  otpauth_uri?: string;
}

export interface KeyInspection {
  has_private_key: boolean;
  encrypted_private_key?: boolean;
  key_algorithm?: string;
  public_key?: string;
  fingerprint_sha256?: string;
  comment?: string;
  cert_subject?: string;
  cert_issuer?: string;
  cert_dns_names?: string[];
  cert_not_before?: string;
  cert_not_after?: string;
  cert_expired?: boolean;
}

export interface AuditFinding {
  severity: string;
  code: string;
  uuid?: string;
  path: string;
  message: string;
  recommendation: string;
}

export interface AuditReport {
  checked_entries: number;
  summary_counts: Record<string, number>;
  findings: AuditFinding[];
}

export class UnauthorizedError extends Error {
  constructor(message = "Session locked or unauthorized") {
    super(message);
    this.name = "UnauthorizedError";
  }
}

/**
 * Copies text to clipboard in both HTTPS/localhost secure contexts and plain HTTP LAN contexts.
 */
export async function copyToClipboard(text: string): Promise<void> {
  if (typeof navigator !== "undefined" && navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.top = "-9999px";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  document.execCommand("copy");
  document.body.removeChild(ta);
}

async function apiRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers || {});
  headers.set("X-Keepass-UI", "1");
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const resp = await fetch(path, {
    ...init,
    headers,
    credentials: "same-origin",
  });
  if (resp.status === 401) {
    throw new UnauthorizedError();
  }
  const text = await resp.text();
  let parsed: any = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { error: text };
    }
  }
  if (!resp.ok) {
    throw new Error(parsed?.error || `HTTP ${resp.status}`);
  }
  return parsed as T;
}

export const api = {
  session: () =>
    apiRequest<{ authenticated: boolean; principal?: string; overview?: VaultOverview }>("/api/auth/session"),

  login: (token: string) =>
    apiRequest<{ authenticated: boolean; overview: VaultOverview }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ token }),
    }),

  logout: () =>
    apiRequest<{ ok: boolean }>("/api/auth/logout", {
      method: "POST",
    }),

  overview: () => apiRequest<VaultOverview>("/api/vault"),

  groups: (includeRecycleBin = true) =>
    apiRequest<{ groups: GroupNode[] }>(`/api/groups?include_recycle_bin=${includeRecycleBin ? "1" : "0"}`),

  createGroup: (path: string, notes = "") =>
    apiRequest<{ group: GroupNode }>("/api/groups", {
      method: "POST",
      body: JSON.stringify({ operation: "ensure", path, notes }),
    }),

  search: (params: {
    query?: string;
    path_prefix?: string;
    kind?: string;
    tag?: string;
    has_otp?: boolean;
    include_recycle_bin?: boolean;
  }) => {
    const q = new URLSearchParams();
    if (params.query) q.set("query", params.query);
    if (params.path_prefix) q.set("path_prefix", params.path_prefix);
    if (params.kind) q.set("kind", params.kind);
    if (params.tag) q.set("tag", params.tag);
    if (params.has_otp !== undefined) q.set("has_otp", params.has_otp ? "true" : "false");
    if (params.include_recycle_bin) q.set("include_recycle_bin", "true");
    q.set("limit", "250");
    return apiRequest<{ entries: EntrySummary[] }>(`/api/entries?${q.toString()}`);
  },

  getEntry: (uuid: string, includeSecrets = false) =>
    apiRequest<{ entry: EntryDetail; key_inspection?: KeyInspection }>(
      `/api/entries/${encodeURIComponent(uuid)}?include_secrets=${includeSecrets ? "1" : "0"}&include_history=1`
    ),

  getSecret: (uuid: string, field: string, historyIndex?: number) => {
    const q = new URLSearchParams({ field });
    if (historyIndex !== undefined) q.set("history_index", String(historyIndex));
    return apiRequest<{ value: string; field: string; protected: boolean }>(
      `/api/entries/${encodeURIComponent(uuid)}/secret?${q.toString()}`
    );
  },

  getOtp: (uuid: string, includeQrUri = false) =>
    apiRequest<OTPCodeResult>(
      `/api/entries/${encodeURIComponent(uuid)}/otp?qr=${includeQrUri ? "1" : "0"}`
    ),

  saveEntry: (payload: Record<string, any>) =>
    apiRequest<{ created: boolean; entry: EntryDetail; warnings?: string[] }>("/api/entries", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  rotateSecret: (uuid: string, generatorKind = "password", length = 24) =>
    apiRequest<{ uuid: string; path: string; history_count: number }>(
      `/api/entries/${encodeURIComponent(uuid)}/rotate`,
      {
        method: "POST",
        body: JSON.stringify({
          generate: true,
          generator: { kind: generatorKind, length, words: 6 },
          rotation_note: "Rotated via Web UI",
        }),
      }
    ),

  deleteEntry: (uuid: string, permanent = false) =>
    apiRequest<{ uuid: string; moved_to_recycle_bin: boolean; permanently_purged: boolean }>(
      `/api/entries/${encodeURIComponent(uuid)}?permanent=${permanent ? "1" : "0"}`,
      { method: "DELETE" }
    ),

  generateSecret: (opts: {
    kind: string;
    length?: number;
    words?: number;
    bytes?: number;
    symbols?: boolean;
  }) =>
    apiRequest<{ value: string; entropy_bits: number; kind: string }>("/api/generate", {
      method: "POST",
      body: JSON.stringify(opts),
    }),

  getAttachment: (uuid: string, name: string) =>
    apiRequest<{ name: string; base64: string; text?: string; mime_hint: string; size_bytes: number }>(
      `/api/entries/${encodeURIComponent(uuid)}/attachments/${encodeURIComponent(name)}`
    ),

  putAttachment: (uuid: string, name: string, base64Content: string) =>
    apiRequest<{ attachment: AttachmentMeta }>(
      `/api/entries/${encodeURIComponent(uuid)}/attachments`,
      {
        method: "POST",
        body: JSON.stringify({ name, base64: base64Content, overwrite: true }),
      }
    ),

  deleteAttachment: (uuid: string, name: string) =>
    apiRequest<{ ok: boolean }>(
      `/api/entries/${encodeURIComponent(uuid)}/attachments/${encodeURIComponent(name)}`,
      { method: "DELETE" }
    ),

  audit: () => apiRequest<AuditReport>("/api/audit"),
};
