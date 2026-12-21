import { useState } from "preact/hooks";
import { api, type VaultOverview } from "../api";
import { FluentVaultIcon } from "./Icons";

interface LoginViewProps {
  onSuccess: (overview: VaultOverview) => void;
}

export function LoginView({ onSuccess }: LoginViewProps) {
  const [token, setToken] = useState("");
  const [reveal, setReveal] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const handleSubmit = async (e: Event) => {
    e.preventDefault();
    if (!token.trim()) {
      setError("Enter the MCP Bearer token to unlock the vault.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const res = await api.login(token);
      setToken("");
      onSuccess(res.overview);
    } catch (err: any) {
      setError(err?.message || "Invalid Bearer token — unable to unlock .kdbx database.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div class="login-shell">
      <form class="login-card" onSubmit={handleSubmit}>
        <div class="login-header">
          <div class="login-logo" aria-hidden="true">
            <FluentVaultIcon size={22} />
          </div>
          <div>
            <h1 class="login-title">KeePass Vault</h1>
            <div style={{ fontSize: "12px", color: "var(--colorNeutralForeground3)" }}>
              MCP Credential &amp; Key Server
            </div>
          </div>
        </div>

        <p class="login-subtitle">
          Sign in with your MCP Bearer token to unlock and inspect the KeePass <code>.kdbx</code> database.
        </p>

        {error && (
          <div class="alert-box alert-danger" style={{ marginBottom: "14px" }}>
            {error}
          </div>
        )}

        <div class="form-field">
          <label for="bearer-token-input">Bearer Token (Master Key)</label>
          <div style={{ display: "flex", gap: "6px" }}>
            <input
              id="bearer-token-input"
              class="f-input mono"
              type={(reveal ? "text" : "password") as any}
              value={token}
              onInput={(e) => setToken((e.target as HTMLInputElement).value)}
              placeholder="Enter MCP bearer token…"
              autocomplete="current-password"
              autofocus
            />
            <button
              type="button"
              class="f-btn"
              onClick={() => setReveal((v) => !v)}
              title={reveal ? "Hide token" : "Show token"}
            >
              {reveal ? "Hide" : "Show"}
            </button>
          </div>
        </div>

        <button
          type="submit"
          class="f-btn f-btn-primary"
          style={{ width: "100%", marginTop: "8px", minHeight: "36px" }}
          disabled={busy}
        >
          {busy ? "Unlocking KDBX…" : "Unlock Vault"}
        </button>

        <div class="form-hint" style={{ marginTop: "16px", textAlign: "center" }}>
          Protected by HttpOnly session cookie · Secrets stay encrypted at rest in KDBX
        </div>
      </form>
    </div>
  );
}
