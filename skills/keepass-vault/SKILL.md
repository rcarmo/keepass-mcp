---
name: keepass-vault
description: Manage credentials, API/service tokens, SSH/TLS keys, TOTP 2FA codes, and secure notes in a KeePass .kdbx vault via keepass-mcp. Use whenever reading, searching, creating, rotating, auditing, or organizing secrets, passwords, OTP codes, keys, or notes in KeePass.
license: MIT
compatibility: Works with keepass-mcp over Streamable HTTP (Bearer token) or stdio.
---

# KeePass Vault Skill (`keepass-mcp`)

Follow these operational rules whenever interacting with a KeePass `.kdbx` vault through `keepass-mcp`. For complete entry schemas and field tables per credential class, read `references/namespacing-and-schemas.md`.

## 1. Core Tool Chain (`discover -> inspect -> fetch/mutate -> verify`)

1. **Plan**: Call `keepass_help(goal=...)` (or `keepass_help(task=...)`) when starting a multi-step credential workflow.
2. **Discover without leaking secrets**:
   - Call `keepass_search(query=..., url=..., path_prefix=..., kind=..., tags=...)`.
   - Search results intentionally redact all protected values; never dump passwords across multiple entries.
3. **Read with minimal exposure**:
   - Metadata & structure: `keepass_get_entry(target, include_secrets=false)`
   - Single secret at point of use: `keepass_get_secret(target, field="password"|"token"|"recovery_codes")`
   - Live 2FA code (without exposing Base32 seed): `keepass_get_otp(target)` — if `remaining_seconds < 4`, wait briefly and call again.
   - SSH/TLS public identity (without exposing private key): `keepass_inspect_key(target)` -> returns `public_key` (`authorized_keys` line), `fingerprint_sha256`, and X.509 certificate validity.
4. **Never invent secrets in model output**:
   - LLMs must **never** fabricate passwords, passphrases, or tokens.
   - Always pass `generate_password=true` to `keepass_upsert_entry`, `generate=true` to `keepass_rotate_secret` / `keepass_store_key`, or call `keepass_generate_secret` for OS CSPRNG entropy.
   - Do not repeat raw passwords or tokens back in chat prose unless the user explicitly asks to see them.

## 2. Canonical Item Namespacing

Store every item at `<namespace>/<provider-or-system>/[<env>/]<concise-title>` using lowercase `kebab-case` or DNS domains for folders:

- **`logins/<domain>/<account>`** — Interactive web/app logins (`logins/github.com/personal`, `logins/cloudflare.com/ops-admin`).
  - `Title`: concise role (`personal`, `billing-admin`), never repeating the domain.
  - `UserName`: exact login identifier; `URL`: canonical sign-in HTTPS URL.
  - Attach 2FA via `keepass_configure_otp`; put backup codes in protected field `recovery_codes`.
- **`tokens/<provider>/<env>/<purpose>`** — API keys, PATs, OAuth client secrets, webhook secrets (`tokens/github.com/prod/actions-release`).
  - `UserName`: **non-secret** key ID, `client_id`, IAM access key (`AKIA...`), or token prefix (`ghp_...8f2a`).
  - `Password`: primary secret token (`Protected=true`).
  - Always set `expires_at` (if expiring) or `fields["mcp.rotation_days"]` (e.g. `"90"`), plus `mcp.scopes`, `mcp.env`, and `mcp.issuer_url`.
- **`agents/<agent-name>/<env>/<credential>`** — Credentials provisioned specifically for autonomous agents/MCPs, isolated from human interactive logins.
- **`infra/<system>/<env>/<service-or-role>`** — Databases, caches, message brokers, cloud IAM, homelab endpoints (`infra/aws/prod/rds-orders-app`).
- **`keys/<ssh|tls|gpg|age>/<scope>/<identity>`** — Cryptographic keys (`keys/ssh/prod-bastion/deploy`).
  - Provision or import with `keepass_store_key(..., store_as_attachment=true)` so `private_key` is protected while `public_key` and `fingerprint` remain inspectable safely.
- **`notes/<category>/<topic>`** — Structured Markdown secure notes (`notes/recovery/apple-id`, `notes/licenses/jetbrains`).
  - Organize `Notes` into `## Summary`, `## Details`, `## Rotation & Recovery`, and `## Agent Notes`.
  - Update individual sections via `keepass_annotate_entry(..., notes_mode="set_section", section="Agent Notes")` instead of overwriting human prose.
  - Store high-entropy values (`recovery_codes`, `seed_phrase`, `license_key`, `pin`) in **protected custom fields**, never plain unprotected `Notes`.

## 3. Safe Rotation, Deletion & Hygiene

- **Rotate in place**: Use `keepass_rotate_secret(target=..., generate=true, rotation_note=...)`. Previous secrets are automatically preserved in KeePass `History` (`history_index=0`) for instant rollback if an upstream update fails.
- **Rehearse risky changes**: Pass `mode="dry_run"` to `keepass_upsert_entry`, `keepass_move_entry`, `keepass_annotate_entry`, or `keepass_delete_entry` before applying batch changes.
- **Soft delete by default**: Use `keepass_delete_entry(target, permanent=false)` so retired items move to the KeePass Recycle Bin.
- **Attachments (out-of-band first)**:
  - Inspect attachment names/digests first via `keepass_list_attachments(target)`.
  - On MCP `2026-07-28` Streamable HTTP with `io.modelcontextprotocol/files`, prefer **`keepass_upload_attachment`** and **`keepass_download_attachment`** so binary bytes transfer out-of-band and never enter model context; fall back to `keepass_put_attachment` / `keepass_get_attachment` (Base64) on older revisions or `stdio`.
  - Remove obsolete binaries with **`keepass_delete_attachment(target, name)`** (previous state is automatically preserved in KeePass `History`).
- **Verify**: Run `keepass_audit()` after organizing or importing items to verify zero `UNPROTECTED_SECRET_FIELD`, `ROOT_LEVEL_ENTRY`, or `MISSING_LIFECYCLE_POLICY` findings.
