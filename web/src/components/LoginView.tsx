import { useState } from "preact/hooks";
import { api, type VaultOverview } from "../api";
import { FluentAlertIcon } from "./Icons";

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
      setError("Enter the MCP bearer token to unlock the vault.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const res = await api.login(token);
      setToken("");
      onSuccess(res.overview);
    } catch (err: any) {
      setError(err?.message || "Invalid bearer token — unable to unlock .kdbx database.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div id="auth">
      <form onSubmit={handleSubmit}>
        <div class="auth-brand">
          <img src="/assets/favicon.svg" alt="" width="36" height="36" />
          <h1>KeePass Vault</h1>
        </div>
        <p class="muted">
          Enter the MCP bearer token to unlock the KeePass <code>.kdbx</code> database.
        </p>

        {error && (
          <div class="notice bad" role="alert">
            <FluentAlertIcon size={16} />
            <span class="notice-body">{error}</span>
          </div>
        )}

        <label class="sr" for="bearer-token-input">
          Bearer token
        </label>
        <div class="auth-input-row">
          <input
            id="bearer-token-input"
            class="mono"
            type={(reveal ? "text" : "password") as any}
            value={token}
            onInput={(e) => setToken((e.target as HTMLInputElement).value)}
            placeholder="Bearer token"
            autocomplete="current-password"
            spellcheck={false}
            autofocus
            required
          />
          <button
            type="button"
            class="quiet"
            onClick={() => setReveal((v) => !v)}
            title={reveal ? "Hide token" : "Show token"}
          >
            {reveal ? "Hide" : "Show"}
          </button>
        </div>

        <button type="submit" class="primary" disabled={busy || !token.trim()}>
          {busy ? "Unlocking…" : "Unlock vault"}
        </button>
      </form>
    </div>
  );
}
