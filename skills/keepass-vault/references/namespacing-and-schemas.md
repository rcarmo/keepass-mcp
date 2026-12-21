# KeePass Vault Namespacing & Credential Schemas

## 1. Namespace Matrix

| Top-Level Folder | Path Template | `mcp.kind` | Default Tags |
|---|---|---|---|
| `logins/` | `logins/<domain>/<account>` | `login` | `login`, `<env>`, `otp` (if 2FA) |
| `tokens/` | `tokens/<provider>/<env>/<purpose>` | `service_token` or `api_key` | `service-token`, `<env>` |
| `agents/` | `agents/<agent>/<env>/<purpose>` | `service_token` | `service-token`, `<env>` |
| `infra/` | `infra/<system>/<env>/<role>` | `database` | `database`, `<env>` |
| `keys/` | `keys/<ssh\|tls\|gpg\|age>/<scope>/<id>` | `ssh_key` / `tls_cert` / `gpg_key` / `age_key` | `ssh-key` / `tls-cert`, `<env>` |
| `notes/` | `notes/<category>/<topic>` | `note` | `secure-note` |

Allowed `<env>` values: `prod`, `staging`, `dev`, `personal`, `homelab`.

---

## 2. Entry Field Schemas by Credential Class

### A. Interactive Web/App Login (`logins/<domain>/<account>`)
- `Title`: `personal`, `work`, `billing-admin`
- `UserName`: Login email or username
- `Password`: `Protected=true` — 24+ char random password or 6+ word passphrase
- `URL`: `https://<domain>/login`
- Custom Fields:
  - `otp` (`Protected=true`): `otpauth://totp/<Issuer>:<Account>?secret=...`
  - `recovery_codes` (`Protected=true`): newline-separated 2FA backup codes
  - `handle` / `account_id` (`Protected=false`): secondary non-secret identifier
  - `KP2A_URL_1` (`Protected=false`): secondary matching login domain

### B. Service Token / API Key / OAuth Client (`tokens/<provider>/<env>/<purpose>`)
- `Title`: `actions-release`, `caddy-dns-acme`, `billing-webhook`
- `UserName`: Non-secret token ID, `client_id`, `AKIA...` key ID, or visible prefix
- `Password`: `Protected=true` — primary bearer token / API secret / `client_secret`
- `URL`: Base API URL (e.g. `https://api.github.com`)
- `Expires` + `ExpiryTime`: Hard token expiration timestamp when applicable
- Custom Fields:
  - `mcp.kind` = `service_token`
  - `mcp.env` = `prod | staging | dev | personal | homelab`
  - `mcp.scopes` = comma-separated scopes (`contents:read,packages:write`)
  - `mcp.owner` = owning team, human, or agent
  - `mcp.rotation_days` = `"90"` (recommended for production non-expiring keys)
  - `mcp.last_rotated_at` = RFC3339 timestamp (maintained automatically by `keepass_rotate_secret`)
  - `mcp.issuer_url` = provider console URL where token is rotated/revoked
  - `webhook_secret` / `refresh_token` (`Protected=true`): companion secrets

### C. SSH / TLS / GPG / Age Keys (`keys/<type>/<scope>/<identity>`)
- `Title`: `deploy`, `signing`, `ingress-wildcard`
- `UserName`: Principal or comment (`deploy@bastion.example.com`)
- `Password`: `Protected=true` — key passphrase (empty if unencrypted key)
- Custom Fields:
  - `private_key` (`Protected=true`): OpenSSH/PEM private key
  - `public_key` (`Protected=false`): OpenSSH `authorized_keys` line or PEM public key
  - `fingerprint` (`Protected=false`): `SHA256:...` fingerprint
  - `certificate` (`Protected=false`): PEM X.509 certificate chain
- Binary Attachments (optional via `store_as_attachment=true`):
  - `id_ed25519` & `id_ed25519.pub` (compatible with KeePassXC SSH Agent)

### D. Database & Infrastructure Credentials (`infra/<system>/<env>/<role>`)
- `Title`: `orders-rw`, `analytics-ro`, `redis-cache`
- `UserName`: DB role/user
- `Password`: `Protected=true` — DB password
- `URL`: `postgres://db.internal:5432/orders`
- Custom Fields:
  - `host`, `port`, `database`, `region` (`Protected=false`)
  - `connection_string` (`Protected=true` whenever credentials are embedded)

### E. Secure Notes (`notes/<category>/<topic>`)
- `Notes` Markdown template:
  ```markdown
  ## Summary
  High-level description of what this note covers.

  ## Details
  Non-secret configuration, serial numbers, or instructions.

  ## Rotation & Recovery
  Steps to recover or verify access.

  ## Agent Notes
  Machine-updated operational notes.
  ```
- Protected Custom Fields (`Protected=true`): `recovery_codes`, `seed_phrase`, `license_key`, `pin`, `psk`.

---

## 3. Binary Attachments (`io.modelcontextprotocol/files` & Fallbacks)

- **Preferred (MCP `2026-07-28` Streamable HTTP + `io.modelcontextprotocol/files`)**:
  - **Add / replace**: `keepass_upload_attachment(target, idempotency_key, overwrite, file)` — 3-step out-of-band HTTP upload (`POST /mcp/files/upload`) verified by exact byte size + `SHA-256` digest without placing file bytes in LLM context.
  - **Download**: `keepass_download_attachment(target, name)` — returns metadata in `structuredContent` and an authenticated `GET /mcp/files/download` descriptor in `_meta["io.modelcontextprotocol/files"].downloads`.
- **Fallback (MCP `2024-11-05`–`2025-11-25` or `stdio`)**:
  - `keepass_put_attachment(target, name, content_base64 | text, overwrite)` and `keepass_get_attachment(target, name)`.
- **Inspect & Delete (all revisions)**:
  - `keepass_list_attachments(target)` — metadata + `SHA-256` only.
  - `keepass_delete_attachment(target, name)` — snapshots `Entry.Histories` before deleting.

