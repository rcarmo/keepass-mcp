package keepassmcp

import (
	"context"
	"fmt"
	"strings"

	"github.com/rcarmo/keepass-mcp/pkg/umcp"
)

func registerPrompts(srv *umcp.Server) {
	// 1. store_login
	type storeLoginArgs struct {
		Domain      string `json:"domain" desc:"Canonical service domain (e.g. 'github.com' or 'fastmail.com')"`
		Username    string `json:"username" desc:"Login identifier (email or username)"`
		AccountRole string `json:"account_role,omitempty" desc:"Short entry title within the domain folder (default 'personal')"`
		HasOTP      bool   `json:"has_otp,omitempty" desc:"Whether TOTP 2FA will also be configured"`
	}
	umcp.RegisterPrompt(srv, "store_login",
		"Guided workflow for storing a normalized interactive username/password login with CSPRNG secret generation.",
		[]string{"credentials", "login", "namespacing"},
		func(_ context.Context, args storeLoginArgs) (any, error) {
			role := strings.TrimSpace(args.AccountRole)
			if role == "" {
				role = "personal"
			}
			dom := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(args.Domain, "https://"), "http://")))
			dom = strings.Split(dom, "/")[0]
			path := fmt.Sprintf("logins/%s/%s", dom, role)

			otpStep := "4. Confirm structure via `keepass_get_entry(target='" + path + "')` without echoing the password."
			if args.HasOTP {
				otpStep = "4. Attach 2FA via `keepass_configure_otp(target='" + path + "', secret='<BASE32_OR_OTPAUTH>', recovery_codes='...')` and verify live code generation with `keepass_get_otp`."
			}

			return []umcp.PromptMessage{
				{
					Role: "user",
					Content: umcp.TextContent(fmt.Sprintf(strings.TrimSpace(`
Store a web/application login for domain %q (user %q) following KeePass vault guidelines:

1. Search first with `+"`keepass_search(url=%q, username=%q)`"+` to avoid creating duplicates.
2. Upsert at canonical path `+"`%s`"+`:
   - `+"`kind='login'`"+`
   - `+"`username=%q`"+`
   - `+"`generate_password=true`"+` (24-char CSPRNG password — do NOT invent a password in model text!)
   - `+"`url='https://%s'`"+`
   - `+"`tags=['login']`"+`
3. Add any non-secret context under `+"`## Summary`"+` in `+"`Notes`"+` (never put raw backup codes in unprotected notes).
%s`), dom, args.Username, dom, args.Username, path, args.Username, dom, otpStep)),
				},
			}, nil
		},
		umcp.WithPromptTitle("Store Web/App Login"),
	)

	// 2. store_service_token
	type storeTokenArgs struct {
		Provider    string `json:"provider" desc:"Service or API provider (e.g. 'github.com', 'openai.com', 'stripe.com')"`
		Purpose     string `json:"purpose" desc:"Specific workload purpose (e.g. 'actions-release', 'caddy-acme')"`
		Environment string `json:"environment,omitempty" enum:"prod,staging,dev,personal,homelab" desc:"Deployment environment (default 'prod')"`
		Scopes      string `json:"scopes,omitempty" desc:"Granted least-privilege scopes"`
		ForAgent    bool   `json:"for_agent,omitempty" desc:"Set true if this token is dedicated to an AI agent / MCP server"`
	}
	umcp.RegisterPrompt(srv, "store_service_token",
		"Guided workflow for storing an API key, PAT, OAuth secret, or agent token with scopes, principal ID, and lifecycle policy.",
		[]string{"tokens", "api", "namespacing", "security"},
		func(_ context.Context, args storeTokenArgs) (any, error) {
			env := strings.TrimSpace(args.Environment)
			if env == "" {
				env = "prod"
			}
			prov := strings.ToLower(strings.TrimSpace(args.Provider))
			purp := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(args.Purpose, " ", "-")))
			ns := "tokens"
			if args.ForAgent {
				ns = "agents"
			}
			path := fmt.Sprintf("%s/%s/%s/%s", ns, prov, env, purp)
			scopes := args.Scopes
			if scopes == "" {
				scopes = "<specify-least-privilege-scopes>"
			}

			return fmt.Sprintf(strings.TrimSpace(`
Store a scoped service token at canonical path `+"`%s`"+`:

1. Check existing tokens under `+"`%s/%s`"+` via `+"`keepass_search(path_prefix='%s/%s')`"+`.
2. Call `+"`keepass_upsert_entry`"+` with:
   - `+"`path=%q`"+`
   - `+"`kind='service_token'`"+`
   - `+"`username='<non-secret-key-id-or-prefix>'`"+` (so operators can identify the token in %s's console without decrypting the secret)
   - `+"`password='<token-secret>'`"+` (or `+"`generate_password=true, generator={'kind':'token','bytes':32}`"+` if self-issued)
   - `+"`expires_at='<YYYY-MM-DD>'`"+` (if the token expires)
   - `+"`tags=[%q, 'service-token']`"+`
   - `+"`fields={'mcp.env':%q, 'mcp.scopes':%q, 'mcp.rotation_days':'90', 'mcp.issuer_url':'https://...'}`"+`
3. Verify metadata with `+"`keepass_get_entry(target=%q)`"+` and confirm zero convention warnings.
`), path, ns, prov, ns, prov, path, prov, env, env, scopes, path), nil
		},
		umcp.WithPromptTitle("Store Service Token / API Key"),
	)

	// 3. store_ssh_key
	type storeSSHArgs struct {
		Scope    string `json:"scope" desc:"Target host, cluster, or Git forge (e.g. 'prod-bastion' or 'github.com')"`
		Identity string `json:"identity" desc:"Role or key name (e.g. 'deploy' or 'signing')"`
		Generate bool   `json:"generate,omitempty" desc:"Generate a new Ed25519 keypair server-side (default true)"`
	}
	umcp.RegisterPrompt(srv, "store_ssh_key",
		"Guided workflow for generating or importing an SSH keypair under keys/ssh/ with public key, SHA256 fingerprint, and binary attachments.",
		[]string{"keys", "ssh", "security"},
		func(_ context.Context, args storeSSHArgs) (any, error) {
			path := fmt.Sprintf("keys/ssh/%s/%s",
				strings.ToLower(strings.TrimSpace(args.Scope)),
				strings.ToLower(strings.TrimSpace(args.Identity)),
			)
			return fmt.Sprintf(strings.TrimSpace(`
Provision or import an SSH identity at `+"`%s`"+`:

1. Run `+"`keepass_store_key`"+`:
   - `+"`path=%q`"+`
   - `+"`key_type='ssh'`"+`
   - `+"`generate=%t`"+` (`+"`algorithm='ed25519'`"+`, `+"`store_as_attachment=true`"+`)
   - `+"`principal='%s@%s'`"+`
2. Call `+"`keepass_inspect_key(target=%q)`"+` to retrieve the OpenSSH `+"`public_key`"+` (`+"`authorized_keys`"+` line) and `+"`fingerprint_sha256`"+` without exposing the private key.
3. Document authorized target hosts and rotation notes via `+"`keepass_annotate_entry(target=%q, notes_mode='set_section', section='Usage & Endpoints', notes='...')`"+`.
`), path, path, args.Generate, args.Identity, args.Scope, path, path), nil
		},
		umcp.WithPromptTitle("Provision or Import SSH Keypair"),
	)

	// 4. store_secure_note
	type storeNoteArgs struct {
		Category string `json:"category" desc:"Note category folder (e.g. 'recovery', 'licenses', 'network', 'runbooks')"`
		Topic    string `json:"topic" desc:"Concise topic slug (e.g. 'apple-account-kit', 'home-vlan-wifi')"`
	}
	umcp.RegisterPrompt(srv, "store_secure_note",
		"Guided workflow for creating structured Markdown secure notes while keeping raw secrets in protected custom fields.",
		[]string{"notes", "annotations", "namespacing"},
		func(_ context.Context, args storeNoteArgs) (any, error) {
			path := fmt.Sprintf("notes/%s/%s",
				strings.ToLower(strings.TrimSpace(args.Category)),
				strings.ToLower(strings.TrimSpace(strings.ReplaceAll(args.Topic, " ", "-"))),
			)
			return fmt.Sprintf(strings.TrimSpace(`
Create a structured secure note at `+"`%s`"+`:

1. Place human-readable Markdown context in `+"`Notes`"+` using level-2 headings:
   - `+"`## Summary`"+`
   - `+"`## Details`"+`
   - `+"`## Recovery & Verification`"+`
2. Store any high-entropy secret values (recovery codes, seed phrases, license keys, Wi-Fi PSKs, PINs) in **protected custom fields** (`+"`fields={'recovery_codes':'...'}, protected_fields=['recovery_codes']`"+`) rather than plain Markdown notes.
3. Save via `+"`keepass_upsert_entry(path=%q, kind='note', tags=['secure-note', %q], ...)`"+`.
`), path, path, strings.ToLower(strings.TrimSpace(args.Category))), nil
		},
		umcp.WithPromptTitle("Create Structured Secure Note"),
	)

	// 5. setup_otp
	type setupOTPArgs struct {
		Target string `json:"target" desc:"Existing entry UUID or canonical path"`
	}
	umcp.RegisterPrompt(srv, "setup_otp",
		"Guided workflow for configuring TOTP 2FA and protected backup codes on an existing login.",
		[]string{"otp", "2fa", "security"},
		func(_ context.Context, args setupOTPArgs) (any, error) {
			return fmt.Sprintf(strings.TrimSpace(`
Configure TOTP 2FA on `+"`%s`"+`:

1. Inspect the entry with `+"`keepass_get_entry(target=%q)`"+` to confirm `+"`URL`"+` and `+"`UserName`"+`.
2. Call `+"`keepass_configure_otp(target=%q, secret='<BASE32_OR_OTPAUTH_URI>', recovery_codes='<OPTIONAL_BACKUP_CODES>')`"+`.
3. Call `+"`keepass_get_otp(target=%q)`"+` (with `+"`include_seed=false`"+`) to verify the live 6-digit code and check `+"`remaining_seconds`"+` before completing upstream 2FA enrollment.
`), args.Target, args.Target, args.Target, args.Target), nil
		},
		umcp.WithPromptTitle("Configure & Verify TOTP 2FA"),
	)

	// 6. rotate_credential
	type rotatePromptArgs struct {
		Target string `json:"target" desc:"Entry UUID or canonical path to rotate"`
		Reason string `json:"reason,omitempty" desc:"Reason for rotation (default 'scheduled rotation')"`
	}
	umcp.RegisterPrompt(srv, "rotate_credential",
		"Safe step-by-step credential rotation playbook preserving prior secrets in KeePass History.",
		[]string{"rotation", "security", "lifecycle"},
		func(_ context.Context, args rotatePromptArgs) (any, error) {
			reason := strings.TrimSpace(args.Reason)
			if reason == "" {
				reason = "scheduled rotation"
			}
			return fmt.Sprintf(strings.TrimSpace(`
Safely rotate credential `+"`%s`"+` (reason: %s):

1. Inspect metadata and `+"`mcp.issuer_url`"+` / `+"`mcp.scopes`"+` via `+"`keepass_get_entry(target=%q, include_history=true)`"+`.
2. Rehearse rotation with `+"`keepass_rotate_secret(target=%q, generate=true, mode='dry_run')`"+`.
3. Commit rotation with `+"`keepass_rotate_secret(target=%q, generate=true, rotation_note=%q)`"+`. The previous secret is automatically snapshotted at `+"`history_index=0`"+`.
4. Fetch the new secret via `+"`keepass_get_secret(target=%q)`"+` to apply upstream; if the upstream update fails, `+"`keepass_get_secret(target=%q, history_index=0)`"+` recovers the prior secret immediately.
`), args.Target, reason, args.Target, args.Target, args.Target, reason, args.Target, args.Target), nil
		},
		umcp.WithPromptTitle("Rotate Credential Safely"),
	)

	// 7. audit_and_organize_vault
	type auditPromptArgs struct {
		PathPrefix string `json:"path_prefix,omitempty" desc:"Optional folder subtree to focus on"`
		DryRun     bool   `json:"dry_run,omitempty" desc:"Rehearse proposed moves and annotations first"`
	}
	umcp.RegisterPrompt(srv, "audit_and_organize_vault",
		"Audit vault hygiene and normalize entries into canonical namespaces, tags, and protected fields.",
		[]string{"audit", "hygiene", "namespacing"},
		func(_ context.Context, args auditPromptArgs) (any, error) {
			mode := "apply"
			if args.DryRun {
				mode = "dry_run"
			}
			return fmt.Sprintf(strings.TrimSpace(`
Audit and normalize the KeePass vault (subtree: %q, mutation mode: %q):

1. Run `+"`keepass_vault_info()`"+`, `+"`keepass_list_groups()`"+`, and `+"`keepass_audit(path_prefix=%q)`"+`.
2. Review `+"`keepass_help()`"+` or read `+"`keepass://guidelines/namespacing`"+` for the canonical hierarchy (`+"`logins/`"+`, `+"`tokens/`"+`, `+"`infra/`"+`, `+"`keys/`"+`, `+"`notes/`"+`, `+"`agents/`"+`).
3. Address high-severity findings first:
   - `+"`UNPROTECTED_SECRET_FIELD`"+`: run `+"`keepass_annotate_entry(..., protect_fields=[...], mode=%q)`"+`.
   - `+"`EXPIRED_ENTRY`"+` / `+"`WEAK_SHORT_SECRET`"+` / `+"`REUSED_PASSWORD`"+`: flag for human confirmation or rotate where authorized.
4. Relocate misplaced root/legacy entries via `+"`keepass_move_entry(target=..., destination_path=..., mode=%q)`"+` and backfill `+"`mcp.kind`"+` / tags via `+"`keepass_annotate_entry`"+`.
5. Re-run `+"`keepass_audit(path_prefix=%q)`"+` to verify findings dropped cleanly.
`), args.PathPrefix, mode, args.PathPrefix, mode, mode, args.PathPrefix), nil
		},
		umcp.WithPromptTitle("Audit & Normalize Vault"),
	)
}
