package keepassmcp

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/rcarmo/keepass-mcp/pkg/guidelines"
	"github.com/rcarmo/keepass-mcp/pkg/umcp"
	"github.com/rcarmo/keepass-mcp/pkg/vault"
)

func registerTools(srv *umcp.Server, mgr *vault.Manager, onMutate func(entryUUID string)) {
	// 1. keepass_help — workflow planner & namespace guide (CHAINING.md core entry point)
	type helpArgs struct {
		Goal   string `json:"goal,omitempty" desc:"Canonical workflow key or alias (e.g. find_credential, get_2fa_code, store_login, store_service_token, manage_ssh_key, annotate_or_note, rotate_credential, organize_and_audit)"`
		Task   string `json:"task,omitempty" desc:"Free-text description of what you want to accomplish"`
		Format string `json:"format,omitempty" enum:"summary,detailed" desc:"Output verbosity (summary or detailed)"`
	}
	umcp.RegisterTool(srv, "keepass_help",
		"Plan KeePass vault workflows and inspect canonical item namespacing, credential conventions, and recommended tool chains.",
		func(_ context.Context, args helpArgs) (map[string]any, error) {
			return guidelines.BuildHelpResponse(args.Goal, args.Task, args.Format), nil
		},
		umcp.WithToolTitle("Vault Workflow & Guidelines Planner"),
	)

	// 2. keepass_vault_info
	umcp.RegisterTool(srv, "keepass_vault_info",
		"Inspect high-level vault metadata, KDBX version, cipher, entry/group counts, top-level namespaces, and tag distribution.",
		func(ctx context.Context, _ umcp.EmptyStruct) (map[string]any, error) {
			ov, err := mgr.Overview(ctx)
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			return map[string]any{
				"overview":   ov,
				"next_tools": []string{"keepass_search", "keepass_list_groups", "keepass_audit"},
			}, nil
		},
		umcp.WithToolTitle("Vault Overview"),
	)

	// 3. keepass_list_groups
	type listGroupsArgs struct {
		Path              string `json:"path,omitempty" desc:"Optional parent group path (e.g. 'tokens' or 'logins/github.com')"`
		MaxDepth          int    `json:"max_depth,omitempty" desc:"Maximum recursion depth (0 = unlimited)"`
		IncludeRecycleBin bool   `json:"include_recycle_bin,omitempty" desc:"Include the Recycle Bin group"`
	}
	umcp.RegisterTool(srv, "keepass_list_groups",
		"List the hierarchical KeePass folder tree and item counts.",
		func(ctx context.Context, args listGroupsArgs) (map[string]any, error) {
			groups, err := mgr.ListGroups(ctx, args.Path, args.MaxDepth, args.IncludeRecycleBin)
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			return map[string]any{
				"groups":     groups,
				"next_tools": []string{"keepass_search", "keepass_manage_group", "keepass_upsert_entry"},
			}, nil
		},
		umcp.WithToolTitle("List Vault Groups"),
	)

	// 4. keepass_list_tags
	umcp.RegisterTool(srv, "keepass_list_tags",
		"List all tags currently in use across active vault entries with counts and sample paths.",
		func(ctx context.Context, _ umcp.EmptyStruct) (map[string]any, error) {
			tags, err := mgr.ListTags(ctx)
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			return map[string]any{
				"tags":       tags,
				"next_tools": []string{"keepass_search", "keepass_annotate_entry"},
			}, nil
		},
		umcp.WithToolTitle("List Vault Tags"),
	)

	// 5. keepass_search
	type searchArgs struct {
		Query             string   `json:"query,omitempty" desc:"Free-text keywords matched across title, path, username, URL, tags, and custom field names"`
		PathPrefix        string   `json:"path_prefix,omitempty" desc:"Restrict search to a namespace or folder subtree (e.g. 'tokens/github.com')"`
		Tags              []string `json:"tags,omitempty" desc:"Require all specified tags (e.g. ['prod', 'service-token'])"`
		Kind              string   `json:"kind,omitempty" enum:"any,login,service_token,api_key,ssh_key,tls_cert,gpg_key,age_key,database,note" desc:"Filter by credential kind"`
		URL               string   `json:"url,omitempty" desc:"Match by URL or domain host (e.g. 'https://api.github.com' matches 'github.com')"`
		Username          string   `json:"username,omitempty" desc:"Substring filter on UserName / Principal"`
		HasOTP            *bool    `json:"has_otp,omitempty" desc:"Filter entries that do (true) or do not (false) have TOTP configured"`
		HasAttachments    *bool    `json:"has_attachments,omitempty" desc:"Filter entries with binary attachments"`
		Expired           string   `json:"expired,omitempty" enum:"include,exclude,only" desc:"Filter by expiration state"`
		SearchNotes       bool     `json:"search_notes,omitempty" desc:"Also match query keywords inside entry Notes"`
		IncludeRecycleBin bool     `json:"include_recycle_bin,omitempty" desc:"Include entries inside the Recycle Bin"`
		Limit             int      `json:"limit,omitempty" desc:"Maximum matches to return (default 50, max 500)"`
	}
	umcp.RegisterTool(srv, "keepass_search",
		"Search vault entries by keywords, namespace path, URL/domain, kind, tags, or OTP status without exposing secret values.",
		func(ctx context.Context, args searchArgs) (map[string]any, error) {
			results, err := mgr.Search(ctx, vault.SearchQuery{
				Query:             args.Query,
				PathPrefix:        args.PathPrefix,
				Tags:              args.Tags,
				Kind:              args.Kind,
				URL:               args.URL,
				Username:          args.Username,
				HasOTP:            args.HasOTP,
				HasAttachments:    args.HasAttachments,
				Expired:           args.Expired,
				SearchNotes:       args.SearchNotes,
				IncludeRecycleBin: args.IncludeRecycleBin,
				Limit:             args.Limit,
			})
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			var usage string
			next := []string{"keepass_get_entry", "keepass_get_secret"}
			if len(results) > 0 {
				first := results[0]
				usage = fmt.Sprintf("keepass_get_secret(target=%q, field='password')", first.UUID)
				if first.HasOTP {
					next = append(next, "keepass_get_otp")
				}
				if first.Kind == "ssh_key" || first.Kind == "tls_cert" {
					next = append(next, "keepass_inspect_key")
				}
			} else {
				next = []string{"keepass_list_groups", "keepass_upsert_entry"}
			}
			out := map[string]any{
				"count":      len(results),
				"entries":    results,
				"next_tools": next,
			}
			if usage != "" {
				out["usage"] = usage
			}
			return out, nil
		},
		umcp.WithToolTitle("Search Vault Entries"),
	)

	// 6. keepass_get_entry
	type getEntryArgs struct {
		Target         string `json:"target" desc:"Entry UUID or canonical slash path (e.g. 'logins/github.com/personal')"`
		IncludeSecrets bool   `json:"include_secrets,omitempty" desc:"Set true only when all protected secret values are needed; otherwise use keepass_get_secret for one field"`
		IncludeHistory bool   `json:"include_history,omitempty" desc:"Include historical revision timestamps and titles"`
	}
	umcp.RegisterTool(srv, "keepass_get_entry",
		"Inspect a single entry's metadata, notes, tags, custom field names, OTP availability, attachments, and convention warnings (secrets redacted by default).",
		func(ctx context.Context, args getEntryArgs) (map[string]any, error) {
			detail, err := mgr.GetEntry(ctx, args.Target, args.IncludeSecrets, args.IncludeHistory)
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			next := []string{"keepass_get_secret", "keepass_upsert_entry", "keepass_annotate_entry"}
			if detail.HasOTP {
				next = append([]string{"keepass_get_otp"}, next...)
			}
			return map[string]any{
				"entry":      detail,
				"usage":      fmt.Sprintf("keepass_get_secret(target=%q, field='password')", detail.UUID),
				"next_tools": next,
			}, nil
		},
		umcp.WithToolTitle("Inspect Vault Entry"),
	)

	// 7. keepass_get_secret
	type getSecretArgs struct {
		Target       string `json:"target" desc:"Entry UUID or canonical slash path"`
		Field        string `json:"field,omitempty" desc:"Field name to retrieve (default 'Password'; also accepts 'token', 'private_key', 'recovery_codes', or any custom field)"`
		HistoryIndex *int   `json:"history_index,omitempty" desc:"Optional historical snapshot index (0 = most recent prior version)"`
	}
	umcp.RegisterTool(srv, "keepass_get_secret",
		"Fetch a single secret or custom field value from an entry (or from entry revision history) with minimal context exposure.",
		func(ctx context.Context, args getSecretArgs) (*vault.SecretValueResult, error) {
			res, err := mgr.GetSecret(ctx, args.Target, args.Field, args.HistoryIndex)
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			return res, nil
		},
		umcp.WithToolTitle("Get Single Secret Field"),
	)

	// 8. keepass_get_otp
	type getOTPArgs struct {
		Target      string `json:"target" desc:"Entry UUID or canonical slash path"`
		IncludeSeed bool   `json:"include_seed,omitempty" desc:"Include raw otpauth:// URI (default false; leave false when you only need the live 6-digit code)"`
	}
	umcp.RegisterTool(srv, "keepass_get_otp",
		"Generate a live RFC 6238 TOTP code and remaining validity window from an entry's OTP configuration without exposing the OTP seed.",
		func(ctx context.Context, args getOTPArgs) (*vault.OTPCodeResult, error) {
			res, err := mgr.GetOTP(ctx, args.Target, args.IncludeSeed, time.Now())
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			return res, nil
		},
		umcp.WithToolTitle("Generate Live TOTP Code"),
	)

	// 9. keepass_inspect_key
	type inspectKeyArgs struct {
		Target string `json:"target" desc:"Entry UUID or canonical slash path"`
	}
	umcp.RegisterTool(srv, "keepass_inspect_key",
		"Inspect a stored SSH, TLS, GPG, or Age key entry's public key, SHA256 fingerprint, algorithm, and X.509 certificate metadata without exposing private keys.",
		func(ctx context.Context, args inspectKeyArgs) (*vault.InspectKeyResult, error) {
			res, err := mgr.InspectKey(ctx, args.Target)
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			return res, nil
		},
		umcp.WithToolTitle("Inspect Public Key & Fingerprint"),
	)

	// 10. keepass_list_attachments
	umcp.RegisterTool(srv, "keepass_list_attachments",
		"List binary attachments on an entry with sizes, SHA-256 digests, and MIME hints.",
		func(ctx context.Context, args inspectKeyArgs) (map[string]any, error) {
			list, err := mgr.ListAttachments(ctx, args.Target)
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			return map[string]any{
				"attachments": list,
				"next_tools":  []string{"keepass_get_attachment", "keepass_put_attachment"},
			}, nil
		},
		umcp.WithToolTitle("List Entry Attachments"),
	)

	// 11. keepass_get_attachment
	type getAttachmentArgs struct {
		Target      string `json:"target" desc:"Entry UUID or canonical slash path"`
		Name        string `json:"name" desc:"Attachment filename (e.g. 'id_ed25519.pub', 'ca.crt')"`
		IncludeText *bool  `json:"include_text,omitempty" desc:"Include decoded UTF-8 text when attachment is valid UTF-8 (default true)"`
	}
	umcp.RegisterTool(srv, "keepass_get_attachment",
		"Read a named binary attachment from an entry as UTF-8 text and/or base64.",
		func(ctx context.Context, args getAttachmentArgs) (*vault.AttachmentContent, error) {
			incText := args.IncludeText == nil || *args.IncludeText
			res, err := mgr.GetAttachment(ctx, args.Target, args.Name, incText)
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			return res, nil
		},
		umcp.WithToolTitle("Read Entry Attachment"),
	)

	// 12. keepass_generate_secret
	type generateSecretArgs struct {
		Kind             string `json:"kind,omitempty" enum:"password,passphrase,token,base64url,hex" desc:"Generator mode (default 'password')"`
		Length           int    `json:"length,omitempty" desc:"Character length for kind='password' (default 24, range 8..512)"`
		Words            int    `json:"words,omitempty" desc:"Word count for kind='passphrase' (default 6, range 4..24)"`
		Bytes            int    `json:"bytes,omitempty" desc:"Random byte count for kind='token'|'hex'|'base64url' (default 32 = 256 bits)"`
		Separator        string `json:"separator,omitempty" desc:"Word separator for passphrases (default '-')"`
		Capitalize       bool   `json:"capitalize,omitempty" desc:"Capitalize passphrase words"`
		IncludeNumber    bool   `json:"include_number,omitempty" desc:"Append a random number to one passphrase word"`
		Symbols          *bool  `json:"symbols,omitempty" desc:"Include symbols in random passwords (default true)"`
		ExcludeAmbiguous bool   `json:"exclude_ambiguous,omitempty" desc:"Exclude visually ambiguous characters (0O1lI|)"`
		Prefix           string `json:"prefix,omitempty" desc:"Optional literal prefix (e.g. 'tok_')"`
	}
	umcp.RegisterTool(srv, "keepass_generate_secret",
		"Generate a cryptographically random password, multi-word passphrase, or API token using OS CSPRNG.",
		func(_ context.Context, args generateSecretArgs) (*vault.GeneratedSecret, error) {
			res, err := vault.GenerateSecret(vault.GenerateOptions{
				Kind:             args.Kind,
				Length:           args.Length,
				Words:            args.Words,
				Bytes:            args.Bytes,
				Separator:        args.Separator,
				Capitalize:       args.Capitalize,
				IncludeNumber:    args.IncludeNumber,
				Symbols:          args.Symbols,
				ExcludeAmbiguous: args.ExcludeAmbiguous,
				Prefix:           args.Prefix,
			})
			if err != nil {
				return nil, umcp.NewToolError("%s", err.Error())
			}
			return res, nil
		},
		umcp.WithToolTitle("Generate CSPRNG Secret"),
	)

	// 13. keepass_audit
	type auditArgs struct {
		PathPrefix         string `json:"path_prefix,omitempty" desc:"Optional namespace/group subtree to audit"`
		ExpiringWithinDays int    `json:"expiring_within_days,omitempty" desc:"Flag entries expiring within N days (default 30)"`
	}
	umcp.RegisterTool(srv, "keepass_audit",
		"Audit vault entries for expiration, weak or reused passwords, unprotected secret fields, overdue rotations, and namespace convention deviations.",
		func(ctx context.Context, args auditArgs) (map[string]any, error) {
			rep, err := mgr.Audit(ctx, args.PathPrefix, args.ExpiringWithinDays)
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			next := []string{"keepass_vault_info"}
			if len(rep.Findings) > 0 {
				next = []string{"keepass_rotate_secret", "keepass_annotate_entry", "keepass_move_entry"}
			}
			return map[string]any{
				"checked_entries": rep.CheckedEntries,
				"summary_counts":  rep.SummaryCounts,
				"findings":        rep.Findings,
				"next_tools":      next,
			}, nil
		},
		umcp.WithToolTitle("Audit Vault Hygiene & Security"),
	)

	// 14. keepass_upsert_entry
	type upsertArgs struct {
		UUID             string                 `json:"uuid,omitempty" desc:"Target entry UUID when updating an existing item"`
		Path             string                 `json:"path,omitempty" desc:"Canonical slash path '<namespace>/<provider>/[<env>/]<title>' (e.g. 'logins/github.com/personal')"`
		Title            *string                `json:"title,omitempty" desc:"Optional explicit entry Title override"`
		Kind             string                 `json:"kind,omitempty" enum:"login,service_token,api_key,ssh_key,tls_cert,gpg_key,age_key,database,note" desc:"Logical credential class (stored in mcp.kind)"`
		Username         *string                `json:"username,omitempty" desc:"Login username, email, principal, or non-secret token/key ID"`
		Password         *string                `json:"password,omitempty" desc:"Explicit secret/password (prefer generate_password=true instead of inventing passwords)"`
		GeneratePassword bool                   `json:"generate_password,omitempty" desc:"Generate a fresh CSPRNG password/passphrase/token server-side"`
		Generator        *vault.GenerateOptions `json:"generator,omitempty" desc:"Optional CSPRNG generator parameters when generate_password=true"`
		URL              *string                `json:"url,omitempty" desc:"Primary login origin or service endpoint URL"`
		Notes            *string                `json:"notes,omitempty" desc:"Structured Markdown notes"`
		Tags             []string               `json:"tags,omitempty" desc:"Lowercase tags (e.g. ['prod', 'service-token'])"`
		ReplaceTags      bool                   `json:"replace_tags,omitempty" desc:"Replace existing tags instead of merging"`
		ExpiresAt        *string                `json:"expires_at,omitempty" desc:"RFC3339 timestamp, YYYY-MM-DD date, or 'never'"`
		OTPSecret        *string                `json:"otp_secret,omitempty" desc:"Optional Base32 TOTP seed or otpauth://totp/... URI"`
		Fields           map[string]string      `json:"fields,omitempty" desc:"Custom attributes and mcp.* annotations (e.g. {'mcp.scopes':'repo', 'mcp.env':'prod'})"`
		ProtectedFields  []string               `json:"protected_fields,omitempty" desc:"Custom field keys to encrypt with KDBX stream protection"`
		DeleteFields     []string               `json:"delete_fields,omitempty" desc:"Custom field keys to remove"`
		Mode             string                 `json:"mode,omitempty" enum:"upsert,create_only,update_only,strict,dry_run" desc:"Execution mode (default 'upsert'; 'dry_run' rehearses without saving; 'strict' enforces convention lint)"`
	}
	umcp.RegisterTool(srv, "keepass_upsert_entry",
		"Create or update a KeePass entry with automatic History preservation, optional server-side CSPRNG secret generation, protected custom attributes, and namespace linting.",
		func(ctx context.Context, args upsertArgs) (map[string]any, error) {
			res, err := mgr.UpsertEntry(ctx, vault.UpsertEntryInput{
				UUID:             args.UUID,
				Path:             args.Path,
				Title:            args.Title,
				Kind:             args.Kind,
				Username:         args.Username,
				Password:         args.Password,
				GeneratePassword: args.GeneratePassword,
				Generator:        args.Generator,
				URL:              args.URL,
				Notes:            args.Notes,
				Tags:             args.Tags,
				ReplaceTags:      args.ReplaceTags,
				ExpiresAt:        args.ExpiresAt,
				OTPSecret:        args.OTPSecret,
				Fields:           args.Fields,
				ProtectedFields:  args.ProtectedFields,
				DeleteFields:     args.DeleteFields,
				Mode:             args.Mode,
			})
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			if !res.DryRun {
				onMutate(res.Entry.UUID)
			}
			status := "updated"
			if res.Created {
				status = "created"
			}
			if res.DryRun {
				status = "dry_run"
			}
			return map[string]any{
				"status":     status,
				"created":    res.Created,
				"dry_run":    res.DryRun,
				"entry":      res.Entry,
				"warnings":   res.Warnings,
				"next_tools": []string{"keepass_get_entry", "keepass_get_secret", "keepass_audit"},
			}, nil
		},
		umcp.WithToolTitle("Create or Update Vault Entry"),
	)

	// 15. keepass_rotate_secret
	type rotateArgs struct {
		Target       string                 `json:"target" desc:"Entry UUID or canonical slash path"`
		Field        string                 `json:"field,omitempty" desc:"Secret field to rotate (default 'Password')"`
		NewValue     *string                `json:"new_value,omitempty" desc:"Explicit replacement secret (omit when generate=true)"`
		Generate     bool                   `json:"generate,omitempty" desc:"Generate new secret via server-side CSPRNG"`
		Generator    *vault.GenerateOptions `json:"generator,omitempty" desc:"CSPRNG generator options when generate=true"`
		ExpiresAt    *string                `json:"expires_at,omitempty" desc:"Updated expiration date/RFC3339 or 'never'"`
		RotationNote string                 `json:"rotation_note,omitempty" desc:"Audit note appended under '## Rotation Log' in Notes"`
		Confirm      bool                   `json:"confirm,omitempty" desc:"Request interactive user confirmation via MCP form elicitation when supported"`
		Mode         string                 `json:"mode,omitempty" enum:"apply,dry_run" desc:"Execution mode (default 'apply')"`
	}
	umcp.RegisterTool(srv, "keepass_rotate_secret",
		"Rotate an entry's password or custom secret field while preserving the prior version in KeePass History and stamping mcp.last_rotated_at.",
		func(ctx context.Context, args rotateArgs) (map[string]any, error) {
			dryRun := strings.EqualFold(args.Mode, "dry_run")
			if args.Confirm && !dryRun && srv.CanElicit(ctx) {
				ok, err := elicitConfirmation(ctx, srv, fmt.Sprintf("Rotate secret field on %q?", args.Target))
				if err != nil {
					return nil, umcp.NewToolError("%s", err.Error())
				}
				if !ok {
					return map[string]any{
						"status":     "cancelled",
						"reason":     "User declined secret rotation via MCP form elicitation.",
						"target":     args.Target,
						"next_tools": []string{"keepass_get_entry"},
					}, nil
				}
			}
			res, err := mgr.RotateSecret(ctx, vault.RotateSecretInput{
				Target:       args.Target,
				Field:        args.Field,
				NewValue:     args.NewValue,
				Generate:     args.Generate,
				Generator:    args.Generator,
				ExpiresAt:    args.ExpiresAt,
				RotationNote: args.RotationNote,
				DryRun:       dryRun,
			})
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			if !dryRun {
				onMutate(res.UUID)
			}
			return map[string]any{
				"status":     "rotated",
				"result":     res,
				"usage":      fmt.Sprintf("keepass_get_secret(target=%q, field=%q)", res.UUID, res.RotatedField),
				"next_tools": []string{"keepass_get_secret", "keepass_get_entry"},
			}, nil
		},
		umcp.WithToolTitle("Rotate Secret with History"),
	)

	// 16. keepass_configure_otp
	type configureOTPArgs struct {
		Target        string `json:"target" desc:"Entry UUID or canonical slash path"`
		Secret        string `json:"secret,omitempty" desc:"Base32 TOTP secret or full otpauth://totp/... URI"`
		Issuer        string `json:"issuer,omitempty" desc:"Issuer label (defaults to entry domain or title)"`
		Account       string `json:"account,omitempty" desc:"Account label (defaults to UserName)"`
		Digits        int    `json:"digits,omitempty" desc:"OTP digits (6, 7, or 8; default 6)"`
		Period        int    `json:"period,omitempty" desc:"TOTP step period in seconds (default 30)"`
		Algorithm     string `json:"algorithm,omitempty" enum:"SHA1,SHA256,SHA512" desc:"HMAC digest algorithm (default SHA1)"`
		RecoveryCodes string `json:"recovery_codes,omitempty" desc:"Optional 2FA backup/recovery codes stored in protected custom field 'recovery_codes'"`
		Remove        bool   `json:"remove,omitempty" desc:"Remove OTP configuration from the entry"`
		Mode          string `json:"mode,omitempty" enum:"apply,dry_run" desc:"Execution mode (default 'apply')"`
	}
	umcp.RegisterTool(srv, "keepass_configure_otp",
		"Attach, update, validate, or remove TOTP 2FA configuration (and optional protected recovery_codes) on an entry.",
		func(ctx context.Context, args configureOTPArgs) (map[string]any, error) {
			dryRun := strings.EqualFold(args.Mode, "dry_run")
			res, err := mgr.ConfigureOTP(ctx, vault.ConfigureOTPInput{
				Target:        args.Target,
				Secret:        args.Secret,
				Issuer:        args.Issuer,
				Account:       args.Account,
				Digits:        args.Digits,
				Period:        args.Period,
				Algorithm:     args.Algorithm,
				RecoveryCodes: args.RecoveryCodes,
				Remove:        args.Remove,
				DryRun:        dryRun,
			})
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			if !dryRun {
				onMutate(res.UUID)
			}
			return map[string]any{
				"status":     "configured",
				"dry_run":    dryRun,
				"otp":        res,
				"next_tools": []string{"keepass_get_otp", "keepass_get_entry"},
			}, nil
		},
		umcp.WithToolTitle("Configure TOTP 2FA"),
	)

	// 17. keepass_store_key
	type storeKeyArgs struct {
		Path              string   `json:"path" desc:"Canonical key path (e.g. 'keys/ssh/prod-bastion/deploy' or 'tokens/github.com/prod/ci')"`
		KeyType           string   `json:"key_type" enum:"ssh,tls,gpg,age,api_key,service_token" desc:"Cryptographic key or token category"`
		Generate          bool     `json:"generate,omitempty" desc:"Generate a fresh Ed25519/RSA SSH keypair or 256-bit API token server-side"`
		Algorithm         string   `json:"algorithm,omitempty" enum:"ed25519,rsa" desc:"SSH key algorithm when generate=true (default 'ed25519')"`
		Bits              int      `json:"bits,omitempty" desc:"RSA bit length when algorithm='rsa' (2048, 3072, or 4096; default 4096)"`
		Principal         string   `json:"principal,omitempty" desc:"Key principal, SSH comment (user@host), or non-secret key ID"`
		PrivateKey        string   `json:"private_key,omitempty" desc:"PEM/OpenSSH private key or raw API token when importing"`
		PublicKey         string   `json:"public_key,omitempty" desc:"OpenSSH authorized_keys line or PEM public key (auto-derived for SSH keys if omitted)"`
		Certificate       string   `json:"certificate,omitempty" desc:"X.509 PEM certificate chain"`
		Passphrase        string   `json:"passphrase,omitempty" desc:"Optional private key passphrase"`
		Scopes            string   `json:"scopes,omitempty" desc:"Comma-separated scopes/roles (mcp.scopes)"`
		Environment       string   `json:"environment,omitempty" enum:"prod,staging,dev,personal,homelab" desc:"Target environment (mcp.env)"`
		Owner             string   `json:"owner,omitempty" desc:"Owning human, team, or agent (mcp.owner)"`
		ExpiresAt         string   `json:"expires_at,omitempty" desc:"RFC3339 or YYYY-MM-DD expiry (auto-detected from X.509 certificate if omitted)"`
		Notes             string   `json:"notes,omitempty" desc:"Markdown operational notes"`
		Tags              []string `json:"tags,omitempty" desc:"Additional lowercase tags"`
		StoreAsAttachment bool     `json:"store_as_attachment,omitempty" desc:"Also attach key files (e.g. id_ed25519 and id_ed25519.pub) as KDBX binaries"`
		Mode              string   `json:"mode,omitempty" enum:"apply,dry_run" desc:"Execution mode (default 'apply')"`
	}
	umcp.RegisterTool(srv, "keepass_store_key",
		"Generate or import SSH keypairs, TLS certificates, GPG/Age keys, or scoped service tokens with public-key/fingerprint extraction and optional binary attachments.",
		func(ctx context.Context, args storeKeyArgs) (map[string]any, error) {
			dryRun := strings.EqualFold(args.Mode, "dry_run")
			res, err := mgr.StoreKey(ctx, vault.StoreKeyInput{
				Path:              args.Path,
				KeyType:           args.KeyType,
				Generate:          args.Generate,
				Algorithm:         args.Algorithm,
				Bits:              args.Bits,
				Principal:         args.Principal,
				PrivateKey:        args.PrivateKey,
				PublicKey:         args.PublicKey,
				Certificate:       args.Certificate,
				Passphrase:        args.Passphrase,
				Scopes:            args.Scopes,
				Environment:       args.Environment,
				Owner:             args.Owner,
				ExpiresAt:         args.ExpiresAt,
				Notes:             args.Notes,
				Tags:              args.Tags,
				StoreAsAttachment: args.StoreAsAttachment,
				DryRun:            dryRun,
			})
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			if !dryRun {
				onMutate(res.Entry.UUID)
			}
			return map[string]any{
				"created":    res.Created,
				"dry_run":    res.DryRun,
				"entry":      res.Entry,
				"inspection": res.Inspection,
				"next_tools": []string{"keepass_inspect_key", "keepass_get_secret"},
			}, nil
		},
		umcp.WithToolTitle("Store or Generate Cryptographic Key"),
	)

	// 18. keepass_annotate_entry
	type annotateArgs struct {
		Target          string            `json:"target" desc:"Entry UUID or canonical slash path"`
		AddTags         []string          `json:"add_tags,omitempty" desc:"Tags to add"`
		RemoveTags      []string          `json:"remove_tags,omitempty" desc:"Tags to remove"`
		SetTags         []string          `json:"set_tags,omitempty" desc:"Exact tag list to set"`
		SetFields       map[string]string `json:"set_fields,omitempty" desc:"Custom fields / mcp.* attributes to set"`
		ProtectFields   []string          `json:"protect_fields,omitempty" desc:"Custom fields to mark Protected=true"`
		UnprotectFields []string          `json:"unprotect_fields,omitempty" desc:"Non-password custom fields to mark Protected=false"`
		DeleteFields    []string          `json:"delete_fields,omitempty" desc:"Custom fields to delete"`
		CustomData      map[string]string `json:"custom_data,omitempty" desc:"KDBX CustomData plugin/agent metadata items (empty value deletes key)"`
		NotesMode       string            `json:"notes_mode,omitempty" enum:"replace,append,prepend,set_section" desc:"How to apply 'notes' (use 'set_section' with 'section' to update one ## Heading cleanly)"`
		Section         string            `json:"section,omitempty" desc:"Markdown ## heading name when notes_mode='set_section' (e.g. 'Agent Notes', 'Rotation & Recovery')"`
		Notes           *string           `json:"notes,omitempty" desc:"Markdown text to write or insert"`
		ExpiresAt       *string           `json:"expires_at,omitempty" desc:"RFC3339, YYYY-MM-DD, or 'never'"`
		ForegroundColor *string           `json:"foreground_color,omitempty" desc:"Optional hex color (#RRGGBB)"`
		BackgroundColor *string           `json:"background_color,omitempty" desc:"Optional hex color (#RRGGBB)"`
		Mode            string            `json:"mode,omitempty" enum:"apply,dry_run" desc:"Execution mode (default 'apply')"`
	}
	umcp.RegisterTool(srv, "keepass_annotate_entry",
		"Update tags, mcp.* custom attributes, protection flags, KDBX CustomData, or individual Markdown ## Sections in Notes without clobbering other fields.",
		func(ctx context.Context, args annotateArgs) (map[string]any, error) {
			dryRun := strings.EqualFold(args.Mode, "dry_run")
			detail, err := mgr.AnnotateEntry(ctx, vault.AnnotateEntryInput{
				Target:          args.Target,
				AddTags:         args.AddTags,
				RemoveTags:      args.RemoveTags,
				SetTags:         args.SetTags,
				SetFields:       args.SetFields,
				ProtectFields:   args.ProtectFields,
				UnprotectFields: args.UnprotectFields,
				DeleteFields:    args.DeleteFields,
				CustomData:      args.CustomData,
				NotesMode:       args.NotesMode,
				Section:         args.Section,
				Notes:           args.Notes,
				ExpiresAt:       args.ExpiresAt,
				ForegroundColor: args.ForegroundColor,
				BackgroundColor: args.BackgroundColor,
				DryRun:          dryRun,
			})
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			if !dryRun {
				onMutate(detail.UUID)
			}
			return map[string]any{
				"dry_run":    dryRun,
				"entry":      detail,
				"next_tools": []string{"keepass_get_entry", "keepass_audit"},
			}, nil
		},
		umcp.WithToolTitle("Annotate Entry Metadata & Notes"),
	)

	// 19. keepass_put_attachment
	type putAttachmentArgs struct {
		Target    string `json:"target" desc:"Entry UUID or canonical slash path"`
		Name      string `json:"name" desc:"Attachment filename (e.g. 'client.pem', 'wg0.conf')"`
		Text      string `json:"text,omitempty" desc:"UTF-8 text content (use 'base64' for arbitrary binary files)"`
		Base64    string `json:"base64,omitempty" desc:"Base64-encoded binary content"`
		Overwrite bool   `json:"overwrite,omitempty" desc:"Allow replacing an existing attachment with the same filename"`
		Mode      string `json:"mode,omitempty" enum:"apply,dry_run" desc:"Execution mode (default 'apply')"`
	}
	umcp.RegisterTool(srv, "keepass_put_attachment",
		"Attach a text or binary file to an entry while snapshotting prior state into KeePass History.",
		func(ctx context.Context, args putAttachmentArgs) (map[string]any, error) {
			dryRun := strings.EqualFold(args.Mode, "dry_run")
			meta, err := mgr.PutAttachment(ctx, vault.PutAttachmentInput{
				Target:    args.Target,
				Name:      args.Name,
				Text:      args.Text,
				Base64:    args.Base64,
				Overwrite: args.Overwrite,
				DryRun:    dryRun,
			})
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			if !dryRun {
				onMutate("")
			}
			return map[string]any{
				"dry_run":    dryRun,
				"attachment": meta,
				"next_tools": []string{"keepass_list_attachments", "keepass_get_attachment"},
			}, nil
		},
		umcp.WithToolTitle("Attach File to Entry"),
	)

	// 20. keepass_move_entry
	type moveEntryArgs struct {
		Target          string `json:"target" desc:"Entry UUID or current slash path"`
		DestinationPath string `json:"destination_path" desc:"New canonical slash path including entry title (e.g. 'tokens/github.com/prod/release-ci')"`
		Mode            string `json:"mode,omitempty" enum:"apply,dry_run" desc:"Execution mode (default 'apply')"`
	}
	umcp.RegisterTool(srv, "keepass_move_entry",
		"Move and/or rename an entry to a new canonical namespace path, creating parent groups if needed.",
		func(ctx context.Context, args moveEntryArgs) (map[string]any, error) {
			dryRun := strings.EqualFold(args.Mode, "dry_run")
			detail, err := mgr.MoveEntry(ctx, args.Target, args.DestinationPath, dryRun)
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			if !dryRun {
				onMutate(detail.UUID)
			}
			return map[string]any{
				"dry_run":    dryRun,
				"entry":      detail,
				"next_tools": []string{"keepass_get_entry", "keepass_audit"},
			}, nil
		},
		umcp.WithToolTitle("Move or Rename Entry"),
	)

	// 21. keepass_manage_group
	type manageGroupArgs struct {
		Operation       string  `json:"operation" enum:"ensure,update,move,delete" desc:"Group operation ('ensure' creates missing folders recursively)"`
		Path            string  `json:"path" desc:"Group slash path (e.g. 'tokens/stripe.com/prod')"`
		NewPath         string  `json:"new_path,omitempty" desc:"Destination group path for 'update' or 'move'"`
		Notes           *string `json:"notes,omitempty" desc:"Optional folder description/notes"`
		Permanent       bool    `json:"permanent,omitempty" desc:"When operation='delete', permanently purge instead of moving to Recycle Bin"`
		SkipElicitation bool    `json:"skip_elicitation,omitempty" desc:"Skip interactive MCP form confirmation on permanent deletion"`
		Mode            string  `json:"mode,omitempty" enum:"apply,dry_run" desc:"Execution mode (default 'apply')"`
	}
	umcp.RegisterTool(srv, "keepass_manage_group",
		"Create (ensure), update, move, annotate, or delete KeePass folders.",
		func(ctx context.Context, args manageGroupArgs) (map[string]any, error) {
			dryRun := strings.EqualFold(args.Mode, "dry_run")
			if strings.EqualFold(args.Operation, "delete") && args.Permanent && !dryRun && !args.SkipElicitation && srv.CanElicit(ctx) {
				ok, err := elicitConfirmation(ctx, srv, fmt.Sprintf("Permanently purge folder %q and all entries inside it? This cannot be undone.", args.Path))
				if err != nil {
					return nil, umcp.NewToolError("%s", err.Error())
				}
				if !ok {
					return map[string]any{
						"status":     "cancelled",
						"reason":     "User declined permanent folder deletion via MCP form elicitation.",
						"path":       args.Path,
						"next_tools": []string{"keepass_list_groups"},
					}, nil
				}
			}
			grp, err := mgr.ManageGroup(ctx, vault.ManageGroupInput{
				Operation: args.Operation,
				Path:      args.Path,
				NewPath:   args.NewPath,
				Notes:     args.Notes,
				Permanent: args.Permanent,
				DryRun:    dryRun,
			})
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			if !dryRun {
				onMutate("")
			}
			return map[string]any{
				"dry_run":    dryRun,
				"group":      grp,
				"next_tools": []string{"keepass_list_groups", "keepass_upsert_entry"},
			}, nil
		},
		umcp.WithToolTitle("Manage Vault Folder"),
	)

	// 22. keepass_delete_entry (Destructive)
	type deleteEntryArgs struct {
		Target          string `json:"target" desc:"Entry UUID or canonical slash path"`
		Permanent       bool   `json:"permanent,omitempty" desc:"If false (default), moves entry safely to Recycle Bin; if true, purges permanently (prompts via form elicitation when supported)"`
		SkipElicitation bool   `json:"skip_elicitation,omitempty" desc:"Skip interactive MCP form confirmation on permanent deletion"`
		Mode            string `json:"mode,omitempty" enum:"apply,dry_run" desc:"Execution mode (default 'apply')"`
	}
	umcp.RegisterTool(srv, "keepass_delete_entry",
		"Delete an entry by moving it to the KeePass Recycle Bin (default) or permanently purging it.",
		func(ctx context.Context, args deleteEntryArgs) (map[string]any, error) {
			dryRun := strings.EqualFold(args.Mode, "dry_run")
			if !dryRun && !args.SkipElicitation && srv.CanElicit(ctx) {
				detail, getErr := mgr.GetEntry(ctx, args.Target, false, false)
				if getErr == nil && (args.Permanent || detail.InRecycleBin) {
					ok, err := elicitConfirmation(ctx, srv, fmt.Sprintf("Permanently purge entry %q (%s) from the KeePass vault? This cannot be undone.", detail.Path, detail.UUID))
					if err != nil {
						return nil, umcp.NewToolError("%s", err.Error())
					}
					if !ok {
						return map[string]any{
							"status":     "cancelled",
							"reason":     "User declined permanent deletion via MCP form elicitation.",
							"target":     detail.Path,
							"uuid":       detail.UUID,
							"next_tools": []string{"keepass_get_entry", "keepass_search"},
						}, nil
					}
				}
			}
			res, err := mgr.DeleteEntry(ctx, args.Target, args.Permanent, dryRun)
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			if !dryRun {
				onMutate(res.UUID)
			}
			return map[string]any{
				"status":     "deleted",
				"result":     res,
				"next_tools": []string{"keepass_search", "keepass_vault_info"},
			}, nil
		},
		umcp.WithToolTitle("Delete Vault Entry"),
	)

	// 23. keepass_delete_attachment (Destructive)
	type deleteAttachmentArgs struct {
		Target string `json:"target" desc:"Entry UUID or canonical slash path"`
		Name   string `json:"name" desc:"Attachment filename to remove"`
		Mode   string `json:"mode,omitempty" enum:"apply,dry_run" desc:"Execution mode (default 'apply')"`
	}
	umcp.RegisterTool(srv, "keepass_delete_attachment",
		"Remove a named binary attachment from an entry (prior state is preserved in Entry History).",
		func(ctx context.Context, args deleteAttachmentArgs) (map[string]any, error) {
			dryRun := strings.EqualFold(args.Mode, "dry_run")
			if err := mgr.DeleteAttachment(ctx, args.Target, args.Name, dryRun); err != nil {
				return nil, wrapVaultErr(err)
			}
			if !dryRun {
				onMutate("")
			}
			return map[string]any{
				"deleted":    args.Name,
				"dry_run":    dryRun,
				"next_tools": []string{"keepass_list_attachments", "keepass_get_entry"},
			}, nil
		},
		umcp.WithToolTitle("Delete Entry Attachment"),
	)
}

func elicitConfirmation(ctx context.Context, srv *umcp.Server, prompt string) (bool, error) {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"confirm": map[string]any{
				"type":        "boolean",
				"title":       "Confirm irreversible action",
				"description": prompt,
				"default":     false,
			},
		},
		"required": []string{"confirm"},
	}
	ans, err := srv.Elicit(ctx, prompt, schema, 0)
	if err != nil {
		return false, err
	}
	if !ans.Accepted() {
		return false, nil
	}
	confirmed, _ := ans.Content["confirm"].(bool)
	return confirmed, nil
}
