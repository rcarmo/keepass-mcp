<img src="docs/icon-256.png" alt="keepass-mcp app icon" width="96" height="96" align="right" />

# keepass-mcp

A self-contained [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server and Fluent 2 human Web UI in Go for KeePass `.kdbx` vaults — modeled directly after the [`rcarmo/umcp`](https://github.com/rcarmo/umcp) core and unlocked by the MCP `Authorization: Bearer <token>` header.

<br clear="right" />

![keepass-mcp Fluent 2 Web UI with Typeahead Find, live TOTP, and QR code enrollment](docs/screenshot.png)

---

## Why

I wanted a shared keyvault for my agents that used a more or less standard desktop keychain format and that I could import/export existing passwords to directly, making it trivial to manage without weird APIs or interfaces.

## ✨ Features

- **Go `umcp` Core (`pkg/umcp`)**:
  - Faithful Go port of `rcarmo/umcp`: MCP revisions `2025-11-25`, `2025-06-18`, `2025-03-26`, and `2024-11-05`, plus stateless `2026-07-28` Streamable HTTP for experimental **`io.modelcontextprotocol/files`** out-of-band attachment transfer ([`docs/MCP_FILES.md`](docs/MCP_FILES.md)).
  - Session-aware **Streamable HTTP** (`POST /mcp`, SSE `GET /mcp` with `Last-Event-ID` bounded event replay and keepalives, `DELETE /mcp`, `/mcp/files/upload` & `/mcp/files/download`, CORS preflight), legacy HTTP+SSE (`--sse`), and `stdio`.
  - Reflection-driven JSON Schema generation (`additionalProperties: false`), strict unknown-parameter rejection, lenient stringy-client type coercion, automatic `readOnlyHint` / `destructiveHint` inference, cursor pagination, sanitized logging, `completion/complete`, and **form elicitation** (`elicitation/create` on `2025-06-18`+ over both Streamable HTTP SSE and `stdio`, used to confirm irreversible purges or opt-in secret rotations).
  - **Caddy-ready**: `--trust-proxy` honors `X-Forwarded-Proto`, `X-Forwarded-Host`, and `X-Forwarded-For`, disables proxy SSE buffering (`X-Accel-Buffering: no`), and exposes `/healthz`.
- **Bearer-Unlocked KeePass `.kdbx` Engine (`pkg/vault`)**:
  - Full KDBX **3.1**, **4.0**, and **4.1** support (`AES-256`, `ChaCha20`, `Twofish`, `Argon2d`, `Argon2id`, `AES-KDF`, optional server-held `--key-file`).
  - The MCP Bearer token unlocks the `.kdbx` database; sessions are bound to an opaque `HMAC-SHA256` principal digest (never storing or logging raw credentials).
  - Bounded Argon2 KDF concurrency + mtime/size/SHA-256 fingerprint cache so external edits (e.g. KeePassXC or Syncthing) reload automatically.
  - Atomic `temp-file -> fsync -> rename` persistence and automatic **KeePass `History`** snapshotting before every update, rotation, or attachment change.
- **Agent-Ergonomic Credential, Key, OTP, Annotation & Audit Primitives**:
  - **Least-exposure design**: `keepass_search` and `keepass_get_entry` redact protected values by default; `keepass_get_secret` retrieves one targeted field; `keepass_get_otp` computes live 6-digit RFC 6238 TOTP codes server-side without exposing Base32 seeds; `keepass_inspect_key` extracts OpenSSH `authorized_keys` public keys, `SHA256:...` fingerprints, and X.509 validity without exposing private keys.
  - **Server-side CSPRNG**: Generates random passwords, curated 1,024-word passphrases, 256-bit API tokens, and Ed25519 / RSA-4096 OpenSSH keypairs so LLMs never invent weak secrets.
  - **`CHAINING.md` patterns**: `keepass_help` workflow planner, `dry_run` / `strict` modes, and `next_tools` / `usage` forward breadcrumbs.
- **Built-in Guidelines, Prompts, Resources & Agent Skill**:
  - Canonical item namespacing (`logins/`, `tokens/`, `agents/`, `infra/`, `keys/`, `notes/`), `mcp.*` custom attributes, Markdown `## Section` note conventions, 7 MCP prompts, 7 `keepass://guidelines/*` Markdown resources, and an installable [Agent Skills](https://agentskills.io/specification) package in [`skills/keepass-vault/`](skills/keepass-vault/).
- **Embedded Preact + Fluent 2 Web UI (`pkg/webui`, `web/`)**:
  - Bundled and type-checked with **Bun 1.5**, embedded directly into the Go binary via `//go:embed`.
  - `/login` unlocks the vault with the Bearer token into an encrypted `HttpOnly; SameSite=Strict` session cookie.
  - Fluent 2 UX design ([`docs/DESIGN_SYSTEM.md`](docs/DESIGN_SYSTEM.md)) aligned with Microsoft Fluent 2 for Web and `rcarmo/ms-durable`: calm neutral surface hierarchy, crisp inline SVG iconography, automatic OS **light/dark** system colors (`prefers-color-scheme`) plus manual theme switcher, forced-colours & coarse-pointer support, and native system font CSS.
  - Instant **Typeahead Find** (`/` or `Ctrl/Cmd+K`, inline `Tab`/`→` ghost completion, and synchronous vault-wide ranking directly in the unified results list with live inspector selection), folder/tag browsing, create/edit/tweak, inline CSPRNG generator, custom fields, attachments, revision history, vault audit, and a dedicated **`<OtpQrCode />` Preact SVG component** for live TOTP codes + scannable `otpauth://` QR codes.

![keepass-mcp architecture](docs/architecture.svg)

---

## 🚀 Quick Start

### Build

Requires **Go 1.24+** and **Bun 1.5+**:

```bash
make all
```

This runs `bun check`, `bun test`, and `bun run build` in `web/`, embeds `pkg/webui/dist/*` into Go, runs `go vet` + `go test -race ./...`, and produces `bin/keepass-mcp`.

### Initialize a New KDBX 4.1 Vault

```bash
printf '%s\n' 'your-strong-bearer-master-key' | ./bin/keepass-mcp init --kdbx ./vault.kdbx --db-name "Ops Vault"
```

### Run Behind Caddy (Streamable HTTP + Embedded Web UI)

```bash
./bin/keepass-mcp \
  --kdbx ./vault.kdbx \
  --http \
  --host 127.0.0.1 \
  --port 8080 \
  --trust-proxy
```

- **MCP Endpoint**: `http://127.0.0.1:8080/mcp` (`Authorization: Bearer <token>`)
- **Human Web UI**: `http://127.0.0.1:8080/login`
- **Health Check**: `http://127.0.0.1:8080/healthz`

See [`deploy/Caddyfile`](deploy/Caddyfile) and [`deploy/keepass-mcp.service`](deploy/keepass-mcp.service) for TLS reverse-proxy and `systemd` hardening.

---

## 🔌 MCP Client Configuration

### Streamable HTTP (Claude Code, Cursor, VS Code, Pi)

```json
{
  "mcpServers": {
    "keepass": {
      "type": "http",
      "url": "https://vault.example.com/mcp",
      "headers": {
        "Authorization": "Bearer ${KEEPASS_BEARER_TOKEN}"
      }
    }
  }
}
```

### Local `stdio`

```json
{
  "mcpServers": {
    "keepass": {
      "command": "/usr/local/bin/keepass-mcp",
      "args": ["--kdbx", "/path/to/vault.kdbx"],
      "env": {
        "KEEPASS_PASSWORD": "${KEEPASS_BEARER_TOKEN}"
      }
    }
  }
}
```

---

## 🗂️ Canonical Item Namespacing

```text
<namespace>/<provider-or-system>/[<env>/]<concise-title>
```

| Namespace | Pattern | Example | Key Conventions |
|---|---|---|---|
| `logins/` | `logins/<domain>/<account>` | `logins/github.com/personal` | `URL` set, CSPRNG `Password`, `otp` + protected `recovery_codes` |
| `tokens/` | `tokens/<provider>/<env>/<purpose>` | `tokens/github.com/prod/actions-release` | `UserName` = key ID/prefix, `mcp.scopes`, `expires_at` or `mcp.rotation_days` |
| `agents/` | `agents/<agent>/<env>/<purpose>` | `agents/deploy-bot/prod/cloudflare-dns` | Scoped agent credentials isolated from human accounts |
| `infra/` | `infra/<system>/<env>/<role>` | `infra/aws/prod/rds-orders-app` | DB/broker/IAM roles; `connection_string` protected |
| `keys/` | `keys/<ssh\|tls\|gpg\|age>/<scope>/<id>` | `keys/ssh/prod-bastion/deploy` | `private_key` protected; `public_key` + `fingerprint` unprotected |
| `notes/` | `notes/<category>/<topic>` | `notes/recovery/apple-id` | Markdown `## Sections`; raw secrets in protected custom fields |

---

## 🧰 MCP Surface

### Tools (`keepass_*`)

| Category | Tools |
|---|---|
| **Planning & Discovery** | `keepass_help`, `keepass_vault_info`, `keepass_list_groups`, `keepass_list_tags`, `keepass_search`, `keepass_audit` |
| **Minimal-Exposure Reads** | `keepass_get_entry`, `keepass_get_secret`, `keepass_get_otp`, `keepass_inspect_key`, `keepass_list_attachments`, `keepass_get_attachment`, `keepass_download_attachment` *(MCP `2026-07-28` files)* |
| **CSPRNG Generation** | `keepass_generate_secret` (`password`, `passphrase`, `token`, `base64url`, `hex`) |
| **Mutations** | `keepass_upsert_entry`, `keepass_rotate_secret`, `keepass_configure_otp`, `keepass_store_key`, `keepass_annotate_entry`, `keepass_put_attachment`, `keepass_upload_attachment` *(MCP `2026-07-28` files)*, `keepass_move_entry`, `keepass_manage_group` |
| **Destructive** | `keepass_delete_entry` (Recycle Bin default), `keepass_delete_attachment` |

### Prompts (`prompts/list`, `prompts/get`)

- `store_login` — Web/application username+password + optional 2FA
- `store_service_token` — API keys, PATs, OAuth secrets & agent tokens
- `store_ssh_key` — Ed25519/RSA SSH keypair generation/import + fingerprint inspection
- `store_secure_note` — Sectioned Markdown notes + protected secret attributes
- `setup_otp` — Attach & verify TOTP + protected backup codes
- `rotate_credential` — History-preserving secret rotation playbook
- `audit_and_organize_vault` — Hygiene audit & namespace normalization

### Resources (`resources/list`, `resources/templates/list`, `resources/read`)

- `keepass://guidelines/overview`
- `keepass://guidelines/namespacing`
- `keepass://guidelines/credentials`
- `keepass://guidelines/service-tokens`
- `keepass://guidelines/keys-and-certs`
- `keepass://guidelines/otp-and-mfa`
- `keepass://guidelines/notes-and-annotations`
- `keepass://vault/summary`
- `keepass://vault/group/{path+}`
- `keepass://vault/entry/{target+}`

### Attachment Transfer (`io.modelcontextprotocol/files` & Fallbacks)

- **MCP `2026-07-28` Streamable HTTP ([`docs/MCP_FILES.md`](docs/MCP_FILES.md))**: Clients declaring `extensions["io.modelcontextprotocol/files"]` attach and fetch binary files **out-of-band** without placing raw bytes in LLM context:
  - **Add / replace**: `keepass_upload_attachment` (`resultType: "upload_required"` -> `POST /mcp/files/upload` -> `requestState` confirmation)
  - **Download**: `keepass_download_attachment` (`_meta["io.modelcontextprotocol/files"].downloads` -> `GET /mcp/files/download`)
  - **Remove**: `keepass_delete_attachment` (snapshots `Entry.Histories` before deleting)
- **Legacy MCP (`2024-11-05`–`2025-11-25`) & `stdio`**: Use `keepass_list_attachments`, `keepass_put_attachment` (Base64), `keepass_get_attachment`, and `keepass_delete_attachment`.

### Agent Skill

Copy or symlink [`skills/keepass-vault`](skills/keepass-vault) into `~/.agents/skills/` (or `.agents/skills/`, already linked in this repository) for agents supporting the [Agent Skills specification](https://agentskills.io/specification).

---

## ⚙️ CLI Flags

| Flag | Env Var | Description |
|---|---|---|
| `--kdbx` | `KEEPASS_KDBX` | Path to `.kdbx` file (required) |
| `--key-file` | `KEEPASS_KEY_FILE` | Optional server-held key file combined with Bearer token |
| `--read-only` | `KEEPASS_READ_ONLY` | Reject all mutating operations (`dry_run` still permitted) |
| `--create-if-missing` | `KEEPASS_CREATE_IF_MISSING` | Initialize KDBX 4.1 file on first unlock if absent |
| `--cache-ttl` | `KEEPASS_CACHE_TTL` | Unlocked vault cache TTL (default `5m`; `0` disables caching) |
| `--http` | `MCP_TRANSPORT=streamable-http` | Run Streamable HTTP server (plus embedded Web UI) |
| `--sse` | `MCP_TRANSPORT=sse` | Run legacy HTTP+SSE server |
| `--host` | `MCP_HOST` | Bind address (default `127.0.0.1`) |
| `--port`, `-p` | `MCP_PORT` | Listen port |
| `--endpoint` | `MCP_ENDPOINT` | MCP HTTP path (default `/mcp`) |
| `--allowed-origin` | — | Repeatable allowed CORS `Origin` |
| `--trust-proxy` | `KEEPASS_TRUST_PROXY` | Honor Caddy `X-Forwarded-*` headers |
| `--no-webui` | `KEEPASS_NO_WEBUI` | Disable embedded `/login` & `/` Preact Web UI |

---

## 📄 License

MIT
