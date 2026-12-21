import { useEffect, useState } from "preact/hooks";
import { api, type EntryDetail } from "../api";
import { OtpQrCode } from "./OtpQrCode";

interface EditableCustomField {
  id: number;
  key: string;
  value: string;
  protected: boolean;
}

interface EntryEditorProps {
  initial?: EntryDetail | null;
  defaultGroupPath?: string;
  groupPaths: string[];
  onSaved: (entry: EntryDetail) => void;
  onCancel: () => void;
  onToast: (msg: string) => void;
}

const NAMESPACE_TEMPLATES = [
  { label: "logins/", path: "logins/example.com", kind: "login" },
  { label: "tokens/", path: "tokens/provider/prod", kind: "service_token" },
  { label: "infra/", path: "infra/system/prod", kind: "database" },
  { label: "keys/ssh/", path: "keys/ssh/host", kind: "ssh_key" },
  { label: "notes/", path: "notes/general", kind: "note" },
  { label: "agents/", path: "agents/agent-name/prod", kind: "service_token" },
];

export function EntryEditor({
  initial,
  defaultGroupPath = "logins/example.com",
  groupPaths,
  onSaved,
  onCancel,
  onToast,
}: EntryEditorProps) {
  const isEdit = Boolean(initial?.uuid);

  const [groupPath, setGroupPath] = useState(initial?.group_path || defaultGroupPath);
  const [title, setTitle] = useState(initial?.title || "");
  const [kind, setKind] = useState(initial?.kind || "login");
  const [username, setUsername] = useState(initial?.username || "");
  const [password, setPassword] = useState(initial ? initial.password : "");
  const [showPassword, setShowPassword] = useState(false);
  const [url, setUrl] = useState(initial?.url || "");
  const [expiresDate, setExpiresDate] = useState(
    initial?.expires && initial?.expires_at ? initial.expires_at.slice(0, 10) : ""
  );
  const [tagsText, setTagsText] = useState((initial?.tags || []).join(", "));
  const [notes, setNotes] = useState(initial?.notes || "");
  const [otpInput, setOtpInput] = useState("");
  const [otpLoaded, setOtpLoaded] = useState(false);

  const [customFields, setCustomFields] = useState<EditableCustomField[]>(() => {
    let seq = 1;
    return (initial?.custom_fields || [])
      .filter((cf) => cf.key.toLowerCase() !== "otp")
      .map((cf) => ({
        id: seq++,
        key: cf.key,
        value: cf.value || "",
        protected: cf.protected,
      }));
  });
  const [originalKeys] = useState<string[]>(() =>
    (initial?.custom_fields || [])
      .filter((cf) => cf.key.toLowerCase() !== "otp")
      .map((cf) => cf.key)
  );

  const [genOpen, setGenOpen] = useState(false);
  const [genKind, setGenKind] = useState<"password" | "passphrase" | "token">("password");
  const [genLen, setGenLen] = useState(24);
  const [genWords, setGenWords] = useState(6);

  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  // When editing an existing entry, load its unredacted secrets & otpauth URI so edits preserve everything cleanly!
  useEffect(() => {
    if (!initial?.uuid) {
      setOtpLoaded(true);
      return;
    }
    let cancelled = false;
    (async () => {
      try {
        const full = await api.getEntry(initial.uuid, true);
        if (cancelled) return;
        setPassword(full.entry.password || "");
        let seq = 1;
        const otpField = full.entry.custom_fields.find((f) => f.key.toLowerCase() === "otp");
        if (otpField?.value) {
          setOtpInput(otpField.value);
        } else if (full.entry.has_otp) {
          try {
            const otpRes = await api.getOtp(initial.uuid, true);
            if (!cancelled && otpRes.otpauth_uri) setOtpInput(otpRes.otpauth_uri);
          } catch {
            // ignore
          }
        }
        setCustomFields(
          full.entry.custom_fields
            .filter((cf) => cf.key.toLowerCase() !== "otp")
            .map((cf) => ({
              id: seq++,
              key: cf.key,
              value: cf.value || "",
              protected: cf.protected,
            }))
        );
      } catch (e: any) {
        if (!cancelled) setError(e?.message || "Failed to load unredacted fields");
      } finally {
        if (!cancelled) setOtpLoaded(true);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [initial?.uuid]);

  const runGenerator = async () => {
    try {
      const res = await api.generateSecret({
        kind: genKind,
        length: genLen,
        words: genWords,
        bytes: 32,
      });
      setPassword(res.value);
      setShowPassword(true);
      onToast(`Generated ${res.kind} (${res.entropy_bits} bits entropy)`);
    } catch (e: any) {
      setError(e?.message || "Generator failed");
    }
  };

  const addCustomField = (presetKey = "", presetProtected = false) => {
    setCustomFields((prev) => [
      ...prev,
      { id: Date.now() + Math.random(), key: presetKey, value: "", protected: presetProtected },
    ]);
  };

  const handleSave = async (e?: Event) => {
    e?.preventDefault();
    const cleanTitle = title.trim();
    if (!cleanTitle) {
      setError("Title is required.");
      return;
    }
    const cleanGroup = groupPath.trim().replace(/^\/+|\/+$/g, "");
    const fullPath = cleanGroup ? `${cleanGroup}/${cleanTitle}` : cleanTitle;

    const fieldsMap: Record<string, string> = {};
    const protList: string[] = [];
    const currentKeys = new Set<string>();

    for (const cf of customFields) {
      const k = cf.key.trim();
      if (!k) continue;
      fieldsMap[k] = cf.value;
      currentKeys.add(k);
      if (cf.protected) protList.push(k);
    }
    fieldsMap["mcp.kind"] = kind;
    currentKeys.add("mcp.kind");

    const deletedKeys = originalKeys.filter((ok) => !currentKeys.has(ok));

    const tags = tagsText
      .split(/[,;]+/)
      .map((t) => t.trim().toLowerCase())
      .filter(Boolean);

    const payload: Record<string, any> = {
      uuid: initial?.uuid || undefined,
      path: fullPath,
      title: cleanTitle,
      kind,
      username,
      password,
      url: url.trim(),
      notes,
      tags,
      replace_tags: true,
      expires_at: expiresDate ? `${expiresDate}T23:59:59Z` : "never",
      fields: fieldsMap,
      protected_fields: protList,
      delete_fields: deletedKeys,
      mode: "upsert",
    };

    if (otpLoaded) {
      payload.otp_secret = otpInput.trim();
    }

    setSaving(true);
    setError("");
    try {
      const res = await api.saveEntry(payload);
      onToast(isEdit ? "Saved changes" : "Created entry");
      onSaved(res.entry);
    } catch (err: any) {
      setError(err?.message || "Failed to save entry");
    } finally {
      setSaving(false);
    }
  };

  return (
    <form class="detail-container" onSubmit={handleSave}>
      <div class="f-card">
        <div class="f-card-header">
          <div>
            <h2 class="detail-hero-title" style={{ margin: 0 }}>
              {isEdit ? `Edit: ${initial?.title}` : "New Vault Entry"}
            </h2>
            <div class="detail-breadcrumb">
              {(groupPath.trim().replace(/^\/+|\/+$/g, "") || "(root)") + "/" + (title.trim() || "untitled")}
            </div>
          </div>
          <div style={{ display: "flex", gap: "8px" }}>
            <button type="button" class="f-btn" onClick={onCancel} disabled={saving}>
              Cancel
            </button>
            <button type="submit" class="f-btn f-btn-primary" disabled={saving}>
              {saving ? "Saving…" : "Save Entry"}
            </button>
          </div>
        </div>

        {error && (
          <div class="alert-box alert-danger" style={{ marginBottom: "14px" }}>
            {error}
          </div>
        )}

        <div class="form-grid-2">
          <div class="form-field">
            <label>Group / Namespace Path</label>
            <input
              class="f-input mono"
              list="existing-group-paths"
              value={groupPath}
              onInput={(e) => setGroupPath((e.target as HTMLInputElement).value)}
              placeholder="logins/github.com"
            />
            <datalist id="existing-group-paths">
              {groupPaths.map((gp) => (
                <option key={gp} value={gp} />
              ))}
            </datalist>
            <div class="ns-pills">
              {NAMESPACE_TEMPLATES.map((tpl) => (
                <button
                  key={tpl.label}
                  type="button"
                  class="tag-chip"
                  onClick={() => {
                    setGroupPath(tpl.path);
                    setKind(tpl.kind);
                  }}
                >
                  {tpl.label}
                </button>
              ))}
            </div>
          </div>

          <div class="form-field">
            <label>Item Kind</label>
            <select
              class="f-select"
              value={kind}
              onChange={(e) => setKind((e.target as HTMLSelectElement).value)}
            >
              <option value="login">Login (Username &amp; Password)</option>
              <option value="service_token">Service Token / PAT / OAuth</option>
              <option value="api_key">API Key</option>
              <option value="database">Database / Infrastructure</option>
              <option value="ssh_key">SSH Key</option>
              <option value="tls_cert">TLS Certificate</option>
              <option value="note">Secure Note</option>
            </select>
            <span class="form-hint">Stored as <code>mcp.kind</code> for agent routing &amp; hygiene checks.</span>
          </div>
        </div>

        <div class="form-grid-2">
          <div class="form-field">
            <label>Title (Role / Account / Purpose)</label>
            <input
              class="f-input"
              value={title}
              onInput={(e) => setTitle((e.target as HTMLInputElement).value)}
              placeholder="e.g. personal, prod-deploy, billing-admin"
              required
            />
          </div>

          <div class="form-field">
            <label>
              {kind === "service_token" || kind === "api_key"
                ? "Principal / Key ID / Token Prefix"
                : "Username / Login Identifier"}
            </label>
            <input
              class="f-input mono"
              value={username}
              onInput={(e) => setUsername((e.target as HTMLInputElement).value)}
              placeholder={
                kind === "service_token" ? "e.g. client_id or ghp_...8f2a" : "user@example.com"
              }
            />
          </div>
        </div>

        <div class="form-field">
          <label>Password / Primary Secret</label>
          <div style={{ display: "flex", gap: "6px" }}>
            <input
              class="f-input mono"
              type={(showPassword ? "text" : "password") as any}
              value={password}
              onInput={(e) => setPassword((e.target as HTMLInputElement).value)}
              placeholder="Protected in KDBX stream cipher…"
            />
            <button
              type="button"
              class="f-btn"
              onClick={() => setShowPassword((v) => !v)}
            >
              {showPassword ? "Hide" : "Reveal"}
            </button>
            <button
              type="button"
              class="f-btn"
              onClick={() => setGenOpen((v) => !v)}
            >
              Generate ▾
            </button>
          </div>

          {genOpen && (
            <div
              class="field-value-box"
              style={{ marginTop: "6px", flexWrap: "wrap", padding: "10px 12px" }}
            >
              <div style={{ display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap" }}>
                <select
                  class="f-select"
                  style={{ width: "auto" }}
                  value={genKind}
                  onChange={(e) => setGenKind((e.target as HTMLSelectElement).value as any)}
                >
                  <option value="password">Random Password</option>
                  <option value="passphrase">Word Passphrase</option>
                  <option value="token">256-bit API Token</option>
                </select>

                {genKind === "password" && (
                  <label style={{ display: "flex", alignItems: "center", gap: "6px", fontSize: "12px" }}>
                    Length ({genLen}):
                    <input
                      type="range"
                      min="14"
                      max="64"
                      value={genLen}
                      onInput={(e) => setGenLen(Number((e.target as HTMLInputElement).value))}
                    />
                  </label>
                )}

                {genKind === "passphrase" && (
                  <label style={{ display: "flex", alignItems: "center", gap: "6px", fontSize: "12px" }}>
                    Words ({genWords}):
                    <input
                      type="range"
                      min="4"
                      max="12"
                      value={genWords}
                      onInput={(e) => setGenWords(Number((e.target as HTMLInputElement).value))}
                    />
                  </label>
                )}

                <button type="button" class="f-btn f-btn-primary f-btn-sm" onClick={runGenerator}>
                  Fill CSPRNG Secret
                </button>
              </div>
            </div>
          )}
        </div>

        <div class="form-grid-2">
          <div class="form-field">
            <label>URL / Endpoint</label>
            <input
              class="f-input mono"
              value={url}
              onInput={(e) => setUrl((e.target as HTMLInputElement).value)}
              placeholder="https://example.com/login"
            />
          </div>

          <div class="form-field">
            <label>Expiration Date (optional)</label>
            <div style={{ display: "flex", gap: "6px" }}>
              <input
                class="f-input"
                type="date"
                value={expiresDate}
                onInput={(e) => setExpiresDate((e.target as HTMLInputElement).value)}
              />
              {expiresDate && (
                <button type="button" class="f-btn" onClick={() => setExpiresDate("")}>
                  Clear
                </button>
              )}
            </div>
          </div>
        </div>

        <div class="form-field">
          <label>Tags (comma-separated)</label>
          <input
            class="f-input"
            value={tagsText}
            onInput={(e) => setTagsText((e.target as HTMLInputElement).value)}
            placeholder="prod, service-token, auto-rotated"
          />
        </div>
      </div>

      {/* OTP / TOTP Configuration + Live QR Preview */}
      <div class="f-card">
        <div class="f-card-header" style={{ marginBottom: "8px" }}>
          <div>
            <h3 class="f-card-title">TOTP / 2FA Token &amp; QR Enrollment</h3>
            <span class="form-hint">
              Paste a Base32 seed or <code>otpauth://totp/...</code> URI (leave empty to clear).
            </span>
          </div>
        </div>

        <div class="form-field" style={{ marginBottom: otpInput.trim() ? "8px" : "0" }}>
          <input
            class="f-input mono"
            value={otpInput}
            onInput={(e) => setOtpInput((e.target as HTMLInputElement).value)}
            placeholder="JBSWY3DPEHPK3PXP or otpauth://totp/Issuer:Account?secret=..."
          />
        </div>

        {otpInput.trim() && (
          <OtpQrCode
            uriOrSecret={otpInput}
            issuer={url ? url.replace(/^https?:\/\//i, "").split("/")[0] : title}
            account={username || title}
            onCopy={onToast}
          />
        )}
      </div>

      {/* Custom Fields & mcp.* Annotations */}
      <div class="f-card">
        <div class="f-card-header">
          <div>
            <h3 class="f-card-title">Custom Fields &amp; Annotations</h3>
            <span class="form-hint">
              Add protected extra secrets (e.g. <code>recovery_codes</code>, <code>webhook_secret</code>) or <code>mcp.*</code> metadata.
            </span>
          </div>
          <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
            <button type="button" class="f-btn f-btn-sm" onClick={() => addCustomField("mcp.scopes", false)}>
              + mcp.scopes
            </button>
            <button type="button" class="f-btn f-btn-sm" onClick={() => addCustomField("mcp.rotation_days", false)}>
              + mcp.rotation_days
            </button>
            <button type="button" class="f-btn f-btn-sm" onClick={() => addCustomField("recovery_codes", true)}>
              + recovery_codes
            </button>
            <button type="button" class="f-btn f-btn-sm" onClick={() => addCustomField("", false)}>
              + Field
            </button>
          </div>
        </div>

        {customFields.length === 0 && (
          <div class="form-hint">No custom fields configured.</div>
        )}

        {customFields.map((cf, idx) => (
          <div key={cf.id} class="custom-field-row">
            <input
              class="f-input mono"
              placeholder="Field key"
              value={cf.key}
              onInput={(e) => {
                const val = (e.target as HTMLInputElement).value;
                setCustomFields((prev) =>
                  prev.map((item, i) => (i === idx ? { ...item, key: val } : item))
                );
              }}
            />
            <input
              class="f-input mono"
              placeholder="Value"
              value={cf.value}
              onInput={(e) => {
                const val = (e.target as HTMLInputElement).value;
                setCustomFields((prev) =>
                  prev.map((item, i) => (i === idx ? { ...item, value: val } : item))
                );
              }}
            />
            <label
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "4px",
                fontSize: "12px",
                whiteSpace: "nowrap",
              }}
              title="Encrypt value in KDBX protected stream"
            >
              <input
                type="checkbox"
                checked={cf.protected}
                onChange={(e) => {
                  const checked = (e.target as HTMLInputElement).checked;
                  setCustomFields((prev) =>
                    prev.map((item, i) => (i === idx ? { ...item, protected: checked } : item))
                  );
                }}
              />
              Protected
            </label>
            <button
              type="button"
              class="f-btn f-btn-sm f-btn-subtle"
              onClick={() => setCustomFields((prev) => prev.filter((_, i) => i !== idx))}
              title="Remove field"
            >
              ✕
            </button>
          </div>
        ))}
      </div>

      {/* Markdown Notes */}
      <div class="f-card">
        <div class="f-card-header" style={{ marginBottom: "8px" }}>
          <div>
            <h3 class="f-card-title">Notes (Markdown)</h3>
            <span class="form-hint">
              Use <code>## Summary</code>, <code>## Rotation &amp; Recovery</code>, and <code>## Agent Notes</code> sections.
            </span>
          </div>
        </div>
        <textarea
          class="f-textarea mono"
          rows={7}
          value={notes}
          onInput={(e) => setNotes((e.target as HTMLTextAreaElement).value)}
          placeholder="## Summary&#10;Context, usage notes, and non-secret operational guidance…"
        />
      </div>
    </form>
  );
}
