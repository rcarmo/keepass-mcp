package guidelines

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// NamespaceSpec describes one top-level canonical KeePass group namespace.
type NamespaceSpec struct {
	Namespace   string   `json:"namespace"`
	Pattern     string   `json:"pattern"`
	Examples    []string `json:"examples"`
	Description string   `json:"description"`
	DefaultKind string   `json:"default_kind"`
}

// CanonicalNamespaces defines the recommended top-level group hierarchy.
var CanonicalNamespaces = []NamespaceSpec{
	{
		Namespace:   "logins",
		Pattern:     "logins/<domain>/<account-or-role>",
		Examples:    []string{"logins/github.com/personal", "logins/cloudflare.com/ops-admin"},
		Description: "Interactive web and application username/password accounts.",
		DefaultKind: "login",
	},
	{
		Namespace:   "tokens",
		Pattern:     "tokens/<provider>/<env>/<purpose>",
		Examples:    []string{"tokens/github.com/prod/actions-release", "tokens/openai.com/dev/eval-runner"},
		Description: "Non-interactive API keys, PATs, OAuth client secrets, and webhook signing secrets.",
		DefaultKind: "service_token",
	},
	{
		Namespace:   "infra",
		Pattern:     "infra/<provider-or-cluster>/<env>/<service-or-role>",
		Examples:    []string{"infra/aws/prod/rds-orders-app", "infra/homelab/prod/proxmox-ve"},
		Description: "Databases, caches, brokers, cloud IAM roles, and infrastructure endpoints.",
		DefaultKind: "database",
	},
	{
		Namespace:   "keys",
		Pattern:     "keys/<ssh|tls|gpg|age>/<scope-or-host>/<identity>",
		Examples:    []string{"keys/ssh/prod-bastion/deploy", "keys/age/backups/offsite", "keys/tls/internal-ca/ingress"},
		Description: "Cryptographic keypairs, SSH identities, GPG keys, Age keys, and TLS certificates.",
		DefaultKind: "ssh_key",
	},
	{
		Namespace:   "notes",
		Pattern:     "notes/<category>/<topic>",
		Examples:    []string{"notes/recovery/github-personal", "notes/licenses/jetbrains-all-products", "notes/network/home-vlan-psk"},
		Description: "Structured Markdown secure notes, recovery kits, software licenses, and runbook secrets.",
		DefaultKind: "note",
	},
	{
		Namespace:   "agents",
		Pattern:     "agents/<agent-or-mcp>/<env>/<credential>",
		Examples:    []string{"agents/ci-bot/prod/github-app", "agents/coding-agent/dev/sandbox-db"},
		Description: "Scoped credentials dedicated to autonomous agents and MCP servers, isolated from human accounts.",
		DefaultKind: "service_token",
	},
}

// RecommendedStep represents a step in a keepass_help workflow plan.
type RecommendedStep struct {
	Tool string `json:"tool"`
	Why  string `json:"why"`
}

// WorkflowPlan is the structured guidance record returned by keepass_help (modeled after rcarmo/umcp CHAINING.md).
type WorkflowPlan struct {
	Goal          string            `json:"goal"`
	Summary       string            `json:"summary"`
	Recommended   []RecommendedStep `json:"recommended"`
	Fallbacks     []string          `json:"fallbacks"`
	WatchFor      []string          `json:"watch_for"`
	NextStep      string            `json:"next_step"`
	RelatedTools  []string          `json:"related_tools"`
	WorkflowSteps []string          `json:"workflow_steps,omitempty"`
	Notes         []string          `json:"notes,omitempty"`
}

// CoreTools lists the primary verb surface agents should reach for first.
var CoreTools = []string{
	"keepass_help",
	"keepass_search",
	"keepass_get_entry",
	"keepass_get_secret",
	"keepass_get_otp",
	"keepass_upsert_entry",
	"keepass_annotate_entry",
	"keepass_audit",
}

// SpecializedToolClasses partitions expert/domain tools by role.
var SpecializedToolClasses = map[string][]string{
	"navigation": {
		"keepass_vault_info",
		"keepass_list_groups",
		"keepass_list_tags",
	},
	"keys_and_generation": {
		"keepass_generate_secret",
		"keepass_store_key",
		"keepass_inspect_key",
		"keepass_configure_otp",
		"keepass_rotate_secret",
	},
	"attachments": {
		"keepass_list_attachments",
		"keepass_upload_attachment",
		"keepass_download_attachment",
		"keepass_get_attachment",
		"keepass_put_attachment",
		"keepass_delete_attachment",
	},
	"organization_and_cleanup": {
		"keepass_move_entry",
		"keepass_manage_group",
		"keepass_delete_entry",
	},
}

var workflowTable = map[string]WorkflowPlan{
	"find_credential": {
		Goal:    "find_credential",
		Summary: "Locate a credential by path, domain, username, or tag without exposing unrelated secrets, then fetch only the needed secret field.",
		Recommended: []RecommendedStep{
			{Tool: "keepass_search", Why: "Searches titles, paths, URLs/domains, usernames, and tags while keeping secret values redacted."},
			{Tool: "keepass_get_entry", Why: "Inspects full metadata, custom field names, OTP availability, and notes before reading secrets."},
			{Tool: "keepass_get_secret", Why: "Fetches just the target secret field (e.g. password or token) with minimal context exposure."},
		},
		Fallbacks:    []string{"keepass_list_groups", "keepass_list_tags"},
		WatchFor:     []string{"ambiguous path match", "expired=true", "has_otp=true"},
		NextStep:     "Call keepass_search(query=..., url=...) to locate the entry UUID or canonical path, then call keepass_get_secret(target=..., field='password').",
		RelatedTools: []string{"keepass_get_otp", "keepass_inspect_key"},
		Notes: []string{
			"Never list or dump passwords across multiple entries when only one credential is needed.",
			"If has_otp is true on the matched entry, follow up with keepass_get_otp(target=...) for the live TOTP code.",
		},
	},
	"get_2fa_code": {
		Goal:    "get_2fa_code",
		Summary: "Generate a live RFC 6238 TOTP code from an entry's stored OTP configuration without exposing the raw OTP seed.",
		Recommended: []RecommendedStep{
			{Tool: "keepass_search", Why: "Finds the login entry with has_otp=true if you do not yet have its exact path or UUID."},
			{Tool: "keepass_get_otp", Why: "Computes the current TOTP code and remaining validity window directly on the server."},
		},
		Fallbacks:    []string{"keepass_get_entry"},
		WatchFor:     []string{"remaining_seconds < 5", "no OTP configured on entry"},
		NextStep:     "Run keepass_get_otp(target=...) and check remaining_seconds before submitting the 2FA code.",
		RelatedTools: []string{"keepass_configure_otp", "keepass_get_secret"},
		Notes: []string{
			"If remaining_seconds is under 3-5 seconds, wait briefly and call keepass_get_otp again to avoid boundary expiry.",
			"Backup/recovery codes belong in the protected custom field 'recovery_codes', retrievable via keepass_get_secret(target=..., field='recovery_codes').",
		},
	},
	"store_login": {
		Goal:    "store_login",
		Summary: "Create or update a normalized interactive login under logins/<domain>/<account> using server-generated CSPRNG passwords.",
		Recommended: []RecommendedStep{
			{Tool: "keepass_search", Why: "Checks whether an entry already exists for the domain and username to avoid duplicates."},
			{Tool: "keepass_upsert_entry", Why: "Creates or updates logins/<domain>/<account> with CSPRNG password generation, URL, tags, and protected fields."},
			{Tool: "keepass_get_entry", Why: "Verifies the saved entry structure and namespace compliance without echoing the password."},
		},
		Fallbacks:    []string{"keepass_generate_secret", "keepass_configure_otp"},
		WatchFor:     []string{"warnings", "already exists"},
		NextStep:     "Check for existing logins with keepass_search(url=...), then call keepass_upsert_entry(path='logins/<domain>/<account>', generate_password=true, ...).",
		RelatedTools: []string{"keepass_configure_otp", "keepass_annotate_entry"},
		Notes: []string{
			"Never invent passwords in model text; pass generate_password=true (or use keepass_generate_secret) so CSPRNG entropy is guaranteed.",
			"Keep Title short (e.g. 'personal' or 'billing-admin') because the domain is already encoded in the group path 'logins/<domain>/'.",
		},
	},
	"store_service_token": {
		Goal:    "store_service_token",
		Summary: "Store an API key, PAT, OAuth secret, or webhook token under tokens/<provider>/<env>/<purpose> with scopes, owner, and expiry.",
		Recommended: []RecommendedStep{
			{Tool: "keepass_upsert_entry", Why: "Stores the token under tokens/<provider>/<env>/<purpose> with kind='service_token', expiry, and protected custom fields."},
			{Tool: "keepass_annotate_entry", Why: "Adds structured mcp.scopes, mcp.owner, mcp.rotation_days, and mcp.issuer_url metadata."},
			{Tool: "keepass_get_entry", Why: "Confirms protected attributes, tags, and expiration timestamp are persisted."},
		},
		Fallbacks:    []string{"keepass_store_key", "keepass_search"},
		WatchFor:     []string{"warnings", "missing expiry or mcp.rotation_days"},
		NextStep:     "Call keepass_upsert_entry with path='tokens/<provider>/<env>/<purpose>', kind='service_token', username='<token-id-or-prefix>', password='<secret-token>', expires_at=..., and fields={'mcp.scopes':..., 'mcp.env':...}.",
		RelatedTools: []string{"keepass_rotate_secret", "keepass_audit"},
		Notes: []string{
			"Put the non-secret key ID, client_id, or token prefix in UserName so operators can match it in the provider console without revealing the secret.",
			"Always set expires_at (when the token has a hard expiry) or fields['mcp.rotation_days'] (for non-expiring keys).",
		},
	},
	"manage_ssh_key": {
		Goal:    "manage_ssh_key",
		Summary: "Generate or import SSH/TLS/GPG/Age keys under keys/<type>/<scope>/<identity> and inspect public keys/fingerprints safely.",
		Recommended: []RecommendedStep{
			{Tool: "keepass_store_key", Why: "Generates Ed25519/RSA SSH keys or stores imported key material with protected private_key, public_key, fingerprint, and optional attachments."},
			{Tool: "keepass_inspect_key", Why: "Reads public key (authorized_keys format), SHA256 fingerprint, algorithm, or X.509 cert validity without exposing the private key."},
		},
		Fallbacks:    []string{"keepass_put_attachment", "keepass_get_secret"},
		WatchFor:     []string{"invalid PEM/OpenSSH key", "expired certificate"},
		NextStep:     "Run keepass_store_key(path='keys/ssh/<scope>/<identity>', key_type='ssh', generate=true) or keepass_inspect_key(target=...) for existing keys.",
		RelatedTools: []string{"keepass_get_attachment", "keepass_annotate_entry"},
		Notes: []string{
			"Use keepass_inspect_key whenever you only need the public key or fingerprint (e.g. adding to ~/.ssh/authorized_keys or GitHub deploy keys).",
		},
	},
	"annotate_or_note": {
		Goal:    "annotate_or_note",
		Summary: "Create structured Markdown secure notes or enrich entries with tags, section-scoped notes, and mcp.* custom metadata.",
		Recommended: []RecommendedStep{
			{Tool: "keepass_list_tags", Why: "Checks existing vault tags so you reuse canonical tag names instead of creating near-duplicates."},
			{Tool: "keepass_annotate_entry", Why: "Updates tags, mcp.* custom fields, or targeted Markdown ## Sections in Notes without clobbering human notes."},
		},
		Fallbacks:    []string{"keepass_upsert_entry", "keepass_put_attachment"},
		WatchFor:     []string{"unprotected secret-looking field"},
		NextStep:     "Inspect existing tags or entry metadata first, then call keepass_annotate_entry(target=..., notes_mode='set_section', section='Agent Notes', ...).",
		RelatedTools: []string{"keepass_get_entry", "keepass_audit"},
		Notes: []string{
			"Store high-entropy secrets (recovery_codes, seed_phrase, license_key) in protected custom fields rather than plain Markdown notes.",
		},
	},
	"rotate_credential": {
		Goal:    "rotate_credential",
		Summary: "Safely rotate a password or token while preserving prior secret versions in KeePass entry history.",
		Recommended: []RecommendedStep{
			{Tool: "keepass_get_entry", Why: "Reviews current metadata, mcp.issuer_url, scopes, and history count before rotation."},
			{Tool: "keepass_rotate_secret", Why: "Snapshots the previous entry into History, writes or generates the new secret, and stamps mcp.last_rotated_at."},
			{Tool: "keepass_get_entry", Why: "Confirms history_count incremented and modification/rotation timestamps updated."},
		},
		Fallbacks:    []string{"keepass_generate_secret", "keepass_get_secret"},
		WatchFor:     []string{"read-only vault", "history_index"},
		NextStep:     "Inspect the target with keepass_get_entry(target=..., include_history=true), then run keepass_rotate_secret(target=..., generate=true).",
		RelatedTools: []string{"keepass_annotate_entry", "keepass_audit"},
		Notes: []string{
			"If an upstream rotation fails mid-flight, the previous secret remains recoverable via keepass_get_secret(target=..., history_index=0).",
		},
	},
	"organize_and_audit": {
		Goal:    "organize_and_audit",
		Summary: "Audit the vault for expired secrets, weak/reused passwords, unprotected tokens, and namespace drift, then normalize cleanly.",
		Recommended: []RecommendedStep{
			{Tool: "keepass_audit", Why: "Finds expired/expiring items, reused/weak passwords, unprotected secret fields, overdue rotations, and root/namespace anomalies."},
			{Tool: "keepass_move_entry", Why: "Relocates misplaced entries into canonical namespaces (logins/, tokens/, infra/, keys/, notes/, agents/)."},
			{Tool: "keepass_annotate_entry", Why: "Backfills missing tags,保護 flags (protect_fields), mcp.kind, and rotation policies."},
		},
		Fallbacks:    []string{"keepass_list_groups", "keepass_manage_group"},
		WatchFor:     []string{"UNPROTECTED_SECRET_FIELD", "EXPIRED_ENTRY", "REUSED_PASSWORD", "ROOT_LEVEL_ENTRY"},
		NextStep:     "Run keepass_audit() to collect structured findings, rehearse moves/annotations with mode='dry_run', then apply fixes and re-run keepass_audit().",
		RelatedTools: []string{"keepass_vault_info", "keepass_delete_entry"},
		Notes: []string{
			"Prefer keepass_delete_entry(permanent=false) so retired items move to the Recycle Bin instead of permanent deletion.",
		},
	},
	"manage_attachments": {
		Goal:    "manage_attachments",
		Summary: "Attach, download, inspect, or remove binary files (.pem, .p12, keyfiles, recovery kits) on a KeePass entry.",
		Recommended: []RecommendedStep{
			{Tool: "keepass_list_attachments", Why: "Inspect existing attachment filenames, byte sizes, and SHA-256 digests without loading bytes."},
			{Tool: "keepass_upload_attachment", Why: "On MCP 2026-07-28 HTTP with io.modelcontextprotocol/files, attach binary files out-of-band without placing bytes in model context."},
			{Tool: "keepass_download_attachment", Why: "On MCP 2026-07-28 HTTP with io.modelcontextprotocol/files, materialize attachments out-of-band via _meta.downloads."},
			{Tool: "keepass_delete_attachment", Why: "Remove obsolete attachments while preserving previous state in KeePass Entry.Histories."},
		},
		Fallbacks:    []string{"keepass_put_attachment", "keepass_get_attachment"},
		WatchFor:     []string{"On MCP 2024-11-05..2025-11-25 or stdio, use keepass_put_attachment and keepass_get_attachment (Base64)."},
		NextStep:     "Call keepass_list_attachments(target=...) first to check existing filenames and digests.",
		RelatedTools: []string{"keepass_store_key", "keepass_get_entry"},
	},
}

var goalAliases = map[string]string{
	"lookup":            "find_credential",
	"search":            "find_credential",
	"login":             "find_credential",
	"read_password":     "find_credential",
	"get_password":      "find_credential",
	"otp":               "get_2fa_code",
	"totp":              "get_2fa_code",
	"2fa":               "get_2fa_code",
	"mfa":               "get_2fa_code",
	"save_password":     "store_login",
	"add_login":         "store_login",
	"create_login":      "store_login",
	"web_login":         "store_login",
	"api_key":           "store_service_token",
	"pat":               "store_service_token",
	"bearer_token":      "store_service_token",
	"oauth_secret":      "store_service_token",
	"save_token":        "store_service_token",
	"service_token":     "store_service_token",
	"ssh":               "manage_ssh_key",
	"ssh_key":           "manage_ssh_key",
	"keypair":           "manage_ssh_key",
	"deploy_key":        "manage_ssh_key",
	"tls_cert":          "manage_ssh_key",
	"store_key":         "manage_ssh_key",
	"secure_note":       "annotate_or_note",
	"tags":              "annotate_or_note",
	"metadata":          "annotate_or_note",
	"notes":             "annotate_or_note",
	"recovery_codes":    "annotate_or_note",
	"rotate":            "rotate_credential",
	"change_password":   "rotate_credential",
	"renew_token":       "rotate_credential",
	"roll_secret":       "rotate_credential",
	"audit":             "organize_and_audit",
	"hygiene":           "organize_and_audit",
	"cleanup":           "organize_and_audit",
	"namespace":         "organize_and_audit",
	"expired":           "organize_and_audit",
	"attachment":        "manage_attachments",
	"attachments":       "manage_attachments",
	"upload":            "manage_attachments",
	"download":          "manage_attachments",
	"file":              "manage_attachments",
	"files":             "manage_attachments",
}

var taskKeywords = []struct {
	goal  string
	words []string
}{
	{"get_2fa_code", []string{"otp", "totp", "2fa", "mfa", "authenticator", "six", "digit", "code"}},
	{"manage_attachments", []string{"attachment", "attachments", "upload", "download", "binary", "p12", "pfx", "keyfile"}},
	{"manage_ssh_key", []string{"ssh", "ed25519", "rsa", "public", "private", "authorized_keys", "fingerprint", "tls", "cert", "certificate", "pem", "gpg", "age"}},
	{"store_service_token", []string{"token", "api", "pat", "bearer", "oauth", "webhook", "scope", "scopes", "service"}},
	{"rotate_credential", []string{"rotate", "rotation", "roll", "renew", "replace", "change"}},
	{"organize_and_audit", []string{"audit", "organize", "clean", "hygiene", "weak", "reused", "expired", "namespace", "move", "lint"}},
	{"annotate_or_note", []string{"note", "notes", "tag", "tags", "annotate", "section", "recovery", "license", "markdown"}},
	{"store_login", []string{"create", "save", "store", "add", "signup", "register", "account", "login", "password"}},
	{"find_credential", []string{"find", "get", "fetch", "lookup", "search", "read", "retrieve", "username", "credentials"}},
}

var wordSplitRe = regexp.MustCompile(`[a-z0-9_]+`)

// SupportedGoals returns sorted canonical goal keys.
func SupportedGoals() []string {
	out := make([]string, 0, len(workflowTable))
	for k := range workflowTable {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// BuildHelpResponse resolves a goal or free-text task into a structured WorkflowPlan or catalogue overview.
func BuildHelpResponse(goal, task, format string) map[string]any {
	toolModel := map[string]any{
		"core_tools":        CoreTools,
		"specialized_tools": SpecializedToolClasses,
	}

	normGoal := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(goal, "-", "_")))
	if aliased, ok := goalAliases[normGoal]; ok {
		normGoal = aliased
	}

	if normGoal == "" && strings.TrimSpace(task) != "" {
		tokens := wordSplitRe.FindAllString(strings.ToLower(task), -1)
		bestGoal := ""
		bestScore := 0
		for _, entry := range taskKeywords {
			score := 0
			for _, tok := range tokens {
				if slices.Contains(entry.words, tok) {
					score++
				}
			}
			if score > bestScore {
				bestScore = score
				bestGoal = entry.goal
			}
		}
		if bestGoal != "" {
			normGoal = bestGoal
		} else {
			normGoal = "find_credential"
		}
	}

	if normGoal == "" {
		summaries := make([]map[string]string, 0, len(workflowTable))
		for _, g := range SupportedGoals() {
			summaries = append(summaries, map[string]string{
				"goal":    g,
				"summary": workflowTable[g].Summary,
			})
		}
		return map[string]any{
			"summary":            "KeePass MCP workflow catalogue and canonical vault namespacing model.",
			"common_goals":       summaries,
			"namespaces":         CanonicalNamespaces,
			"tool_model":         toolModel,
			"guideline_uris":     GuidelineURIs(),
			"next_step":          "Call keepass_help(goal='<goal>') for a step-by-step tool chain, or start with keepass_search / keepass_vault_info.",
			"next_tools":         []string{"keepass_help", "keepass_vault_info", "keepass_search"},
		}
	}

	plan, exists := workflowTable[normGoal]
	if !exists {
		return map[string]any{
			"status":          "unknown_goal",
			"requested_goal":  goal,
			"supported_goals": SupportedGoals(),
			"namespaces":      CanonicalNamespaces,
			"tool_model":      toolModel,
			"next_step":       "Retry keepass_help with one of supported_goals, or pass free-text task='...'.",
			"next_tools":      []string{"keepass_help"},
		}
	}

	res := map[string]any{
		"goal":          plan.Goal,
		"summary":       plan.Summary,
		"recommended":   plan.Recommended,
		"fallbacks":     plan.Fallbacks,
		"watch_for":     plan.WatchFor,
		"next_step":     plan.NextStep,
		"related_tools": plan.RelatedTools,
		"tool_model":    toolModel,
	}
	if strings.EqualFold(format, "detailed") {
		steps := make([]string, 0, len(plan.Recommended))
		for i, r := range plan.Recommended {
			steps = append(steps, fmt.Sprintf("%d. %s — %s", i+1, r.Tool, r.Why))
		}
		res["workflow_steps"] = steps
		res["notes"] = plan.Notes
		res["namespaces"] = CanonicalNamespaces
	} else if len(plan.Notes) > 0 {
		res["notes"] = plan.Notes[:1]
	}

	nextTools := make([]string, 0, len(plan.Recommended))
	for _, r := range plan.Recommended {
		nextTools = append(nextTools, r.Tool)
	}
	res["next_tools"] = nextTools
	return res
}

var validSegmentRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// ValidateEntryConventions checks an entry's path and metadata against the canonical vault guidelines,
// returning non-empty advisory strings when deviations are found.
func ValidateEntryConventions(groupPath, title, kind, username, urlStr string, hasExpiry bool, customFields map[string]string) []string {
	var warnings []string
	trimmedGroup := strings.Trim(groupPath, "/")
	if trimmedGroup == "" {
		warnings = append(warnings, "ROOT_LEVEL_ENTRY: Entry is placed in the root group; prefer a canonical namespace (logins/, tokens/, infra/, keys/, notes/, agents/).")
	} else {
		segments := strings.Split(trimmedGroup, "/")
		top := segments[0]
		knownTop := false
		for _, ns := range CanonicalNamespaces {
			if ns.Namespace == top {
				knownTop = true
				break
			}
		}
		if !knownTop {
			warnings = append(warnings, fmt.Sprintf("NON_STANDARD_NAMESPACE: Top-level group %q is outside standard namespaces (logins, tokens, infra, keys, notes, agents).", top))
		}
		if len(segments) < 2 {
			warnings = append(warnings, fmt.Sprintf("SHALLOW_PATH: Group path %q has only 1 segment; prefer at least 2 segments such as '<namespace>/<provider>'.", trimmedGroup))
		}
		for _, seg := range segments {
			if !validSegmentRe.MatchString(seg) {
				warnings = append(warnings, fmt.Sprintf("SEGMENT_STYLE: Group segment %q should use lowercase kebab-case or domain characters ([a-z0-9._-]).", seg))
				break
			}
		}
		lastSeg := strings.ToLower(segments[len(segments)-1])
		if lastSeg != "" && strings.Contains(strings.ToLower(title), lastSeg) && strings.ToLower(title) != lastSeg {
			warnings = append(warnings, fmt.Sprintf("REDUNDANT_TITLE: Title %q repeats group segment %q; prefer a concise role/account title (e.g. 'personal', 'ci-deploy').", title, segments[len(segments)-1]))
		}
	}

	effKind := strings.ToLower(strings.TrimSpace(kind))
	if effKind == "" && customFields != nil {
		effKind = strings.ToLower(strings.TrimSpace(customFields["mcp.kind"]))
	}

	switch effKind {
	case "login":
		if strings.TrimSpace(urlStr) == "" {
			warnings = append(warnings, "MISSING_URL: Login entry should set canonical URL (e.g. 'https://example.com/login') for domain matching.")
		}
		if strings.TrimSpace(username) == "" {
			warnings = append(warnings, "MISSING_USERNAME: Login entry has an empty UserName.")
		}
	case "service_token", "api_key":
		hasRotDays := customFields != nil && strings.TrimSpace(customFields["mcp.rotation_days"]) != ""
		if !hasExpiry && !hasRotDays {
			warnings = append(warnings, "MISSING_LIFECYCLE_POLICY: Service token/API key should set expires_at or custom field 'mcp.rotation_days'.")
		}
		if customFields == nil || strings.TrimSpace(customFields["mcp.scopes"]) == "" {
			warnings = append(warnings, "MISSING_SCOPES: Service token/API key should document granted permissions in custom field 'mcp.scopes'.")
		}
	case "ssh_key", "tls_cert", "gpg_key", "age_key":
		if customFields == nil || (strings.TrimSpace(customFields["public_key"]) == "" && strings.TrimSpace(customFields["certificate"]) == "") {
			warnings = append(warnings, "MISSING_PUBLIC_MATERIAL: Key entry should populate 'public_key' (or 'certificate') so agents can inspect identity without reading private key material.")
		}
	}
	return warnings
}

// ServerInstructions returns the concise, high-signal system guidance delivered on MCP initialize.
func ServerInstructions() string {
	return strings.TrimSpace(`
KeePass Vault MCP Server (unlocked per-request via MCP Bearer token).

Core workflow (discover -> inspect -> fetch/mutate -> verify):
1. Start with keepass_help(goal=...) when planning multi-step operations, or keepass_search(...) to locate items.
2. Prefer core read-only tools first: keepass_search, keepass_get_entry (secrets redacted by default), keepass_get_secret (targeted single-field fetch), keepass_get_otp (live 6-digit TOTP code without exposing seed), and keepass_inspect_key (SSH/TLS public key & fingerprint without exposing private key).
3. Secret hygiene: NEVER dump all passwords in bulk, NEVER invent passwords in LLM text (use generate_password=true on keepass_upsert_entry/keepass_rotate_secret or call keepass_generate_secret for CSPRNG entropy), and NEVER echo secret values in user-visible responses unless explicitly asked.
4. Canonical item namespacing (<namespace>/<provider>/[<env>/]<title>):
   - logins/<domain>/<account>               (web/app username+password, URL, optional OTP)
   - tokens/<provider>/<env>/<purpose>       (API keys, PATs, OAuth secrets; UserName=key-id/prefix, mcp.scopes, expires_at/mcp.rotation_days)
   - infra/<system>/<env>/<service-or-role>  (databases, brokers, cloud IAM, homelab endpoints)
   - keys/<ssh|tls|gpg|age>/<scope>/<id>     (private_key protected, public_key + fingerprint unprotected)
   - notes/<category>/<topic>                (structured Markdown ## Sections; raw recovery codes in protected fields)
   - agents/<agent>/<env>/<credential>       (scoped credentials dedicated to agents/MCP, isolated from human logins)
5. Read keepass://guidelines/* resources or invoke MCP prompts (store_login, store_service_token, store_ssh_key, rotate_credential, audit_and_organize_vault) for full templates.
`)
}

// GuidelineDoc describes a static Markdown guideline resource.
type GuidelineDoc struct {
	URI         string
	Name        string
	Title       string
	Description string
	Markdown    string
}

// GuidelineURIs returns the list of static guideline resource URIs.
func GuidelineURIs() []string {
	docs := AllGuidelineDocs()
	out := make([]string, len(docs))
	for i, d := range docs {
		out[i] = d.URI
	}
	return out
}

// AllGuidelineDocs returns all built-in Markdown guideline documents exposed as MCP resources.
func AllGuidelineDocs() []GuidelineDoc {
	return []GuidelineDoc{
		{
			URI:         "keepass://guidelines/overview",
			Name:        "guidelines_overview",
			Title:       "KeePass Vault Agent Playbook & Security Rules",
			Description: "Core safety rules, minimal-exposure secret retrieval patterns, and canonical tool chains for AI agents.",
			Markdown:    overviewMarkdown,
		},
		{
			URI:         "keepass://guidelines/namespacing",
			Name:        "guidelines_namespacing",
			Title:       "Canonical Group Hierarchy & Item Naming Taxonomy",
			Description: "Standard folder hierarchy, path naming rules, tag vocabulary, and mcp.* custom metadata conventions.",
			Markdown:    namespacingMarkdown,
		},
		{
			URI:         "keepass://guidelines/credentials",
			Name:        "guidelines_credentials",
			Title:       "Username & Password Login Guidelines",
			Description: "Conventions for interactive logins, CSPRNG password/passphrase generation, URL matching, and account aliases.",
			Markdown:    credentialsMarkdown,
		},
		{
			URI:         "keepass://guidelines/service-tokens",
			Name:        "guidelines_service_tokens",
			Title:       "Service Tokens, API Keys & OAuth Secrets Guidelines",
			Description: "Conventions for storing PATs, API keys, OAuth clients, webhook secrets, scopes, rotation cadences, and expiry.",
			Markdown:    serviceTokensMarkdown,
		},
		{
			URI:         "keepass://guidelines/keys-and-certs",
			Name:        "guidelines_keys_and_certs",
			Title:       "SSH Keys, GPG/Age Keys & TLS Certificates Guidelines",
			Description: "Conventions for keypair storage, public key & fingerprint inspection, passphrases, and binary attachments.",
			Markdown:    keysAndCertsMarkdown,
		},
		{
			URI:         "keepass://guidelines/otp-and-mfa",
			Name:        "guidelines_otp_and_mfa",
			Title:       "TOTP / OTP, Passkeys & Recovery Codes Guidelines",
			Description: "Conventions for otpauth:// URIs, live TOTP code generation, passkey metadata, and protected 2FA recovery codes.",
			Markdown:    otpMarkdown,
		},
		{
			URI:         "keepass://guidelines/notes-and-annotations",
			Name:        "guidelines_notes_and_annotations",
			Title:       "Secure Notes, Markdown Sections & Custom Annotations",
			Description: "Conventions for section-scoped Markdown notes, tag hygiene, and machine-readable mcp.* attributes.",
			Markdown:    notesMarkdown,
		},
	}
}

const overviewMarkdown = `# KeePass Vault Agent Playbook

## 1. Golden Rules for Agents

1. **Least-Context Secret Exposure**:
   - Search and inspect with ` + "`keepass_search`" + ` and ` + "`keepass_get_entry`" + ` (` + "`include_secrets=false`" + ` by default).
   - Fetch only the specific secret field needed at execution time via ` + "`keepass_get_secret(target, field)`" + `.
   - Use ` + "`keepass_get_otp(target)`" + ` to obtain a live 6-digit TOTP code without reading the raw ` + "`otpauth://`" + ` seed.
   - Use ` + "`keepass_inspect_key(target)`" + ` to obtain SSH public keys, fingerprints, or X.509 metadata without exposing private keys.
2. **Server-Side CSPRNG Only**:
   - Language models are deterministic/statistical text generators and **must never invent passwords, passphrases, or tokens**.
   - Always pass ` + "`generate_password=true`" + ` to ` + "`keepass_upsert_entry`" + ` / ` + "`keepass_rotate_secret`" + `, ` + "`generate=true`" + ` to ` + "`keepass_store_key`" + `, or call ` + "`keepass_generate_secret`" + `.
3. **Preserve History & Recycle Bin**:
   - Mutate existing entries in place (` + "`keepass_upsert_entry`" + `, ` + "`keepass_rotate_secret`" + `, ` + "`keepass_annotate_entry`" + `) rather than deleting and recreating them so KeePass ` + "`History`" + ` preserves prior versions and UUID stability.
   - When retiring entries, default to ` + "`keepass_delete_entry(target, permanent=false)`" + ` (moves to Recycle Bin).
4. **Separate Agent & Human Identities**:
   - Never reuse a human's personal interactive login for automated background tasks when a scoped token under ` + "`tokens/`" + ` or ` + "`agents/`" + ` can be issued.
`

const namespacingMarkdown = `# Canonical Item Namespacing & Taxonomy

## Path Structure

Every vault item lives at a deterministic slash-separated path of 2–4 group levels plus a concise entry title:

` + "```text" + `
<namespace>/<provider-or-system>/[<env>/]<subject-title>
` + "```" + `

### Formatting Rules
- **Group segments**: lowercase ` + "`kebab-case`" + ` or canonical DNS domain (` + "`github.com`" + `, ` + "`aws.amazon.com`" + `, ` + "`prod-k8s`" + `).
- **Avoid root clutter**: never place operational entries directly in the root group.
- **Non-redundant titles**: inside ` + "`logins/github.com/`" + `, name the entry ` + "`personal`" + ` or ` + "`work-sso`" + `, **not** ` + "`GitHub Personal Account`" + `.
- **Environment segment**: include ` + "`prod`" + `, ` + "`staging`" + `, ` + "`dev`" + `, ` + "`personal`" + `, or ` + "`homelab`" + ` for tokens, infrastructure, and agent credentials.

## Top-Level Namespaces

| Namespace | Path Pattern | Example |
|---|---|---|
| ` + "`logins/`" + ` | ` + "`logins/<domain>/<account>`" + ` | ` + "`logins/github.com/personal`" + ` |
| ` + "`tokens/`" + ` | ` + "`tokens/<provider>/<env>/<purpose>`" + ` | ` + "`tokens/github.com/prod/release-ci`" + ` |
| ` + "`infra/`" + ` | ` + "`infra/<system>/<env>/<role>`" + ` | ` + "`infra/aws/prod/rds-billing-app`" + ` |
| ` + "`keys/`" + ` | ` + "`keys/<ssh|tls|gpg|age>/<scope>/<id>`" + ` | ` + "`keys/ssh/prod-bastion/deploy`" + ` |
| ` + "`notes/`" + ` | ` + "`notes/<category>/<topic>`" + ` | ` + "`notes/recovery/apple-id`" + ` |
| ` + "`agents/`" + ` | ` + "`agents/<agent>/<env>/<credential>`" + ` | ` + "`agents/deploy-bot/prod/cloudflare-dns`" + ` |

## Controlled Tag Vocabulary
Reuse existing tags (` + "`keepass_list_tags`" + `) from these lowercase sets:
- **Environment**: ` + "`prod`" + `, ` + "`staging`" + `, ` + "`dev`" + `, ` + "`personal`" + `, ` + "`homelab`" + `
- **Class**: ` + "`login`" + `, ` + "`service-token`" + `, ` + "`api-key`" + `, ` + "`oauth`" + `, ` + "`ssh-key`" + `, ` + "`tls-cert`" + `, ` + "`gpg-key`" + `, ` + "`database`" + `, ` + "`secure-note`" + `, ` + "`otp`" + `
- **Lifecycle**: ` + "`ephemeral`" + `, ` + "`auto-rotated`" + `, ` + "`manual-rotation`" + `, ` + "`deprecated`" + `, ` + "`shared`" + `

## Machine-Readable ` + "`mcp.*`" + ` Custom Fields
| Key | Protected | Meaning |
|---|---|---|
| ` + "`mcp.kind`" + ` | No | ` + "`login`" + `, ` + "`service_token`" + `, ` + "`api_key`" + `, ` + "`ssh_key`" + `, ` + "`tls_cert`" + `, ` + "`gpg_key`" + `, ` + "`age_key`" + `, ` + "`database`" + `, ` + "`note`" + ` |
| ` + "`mcp.env`" + ` | No | ` + "`prod`" + `, ` + "`staging`" + `, ` + "`dev`" + `, ` + "`personal`" + `, ` + "`homelab`" + ` |
| ` + "`mcp.scopes`" + ` | No | Comma-separated granted scopes/permissions |
| ` + "`mcp.owner`" + ` | No | Owning team, human, or agent |
| ` + "`mcp.rotation_days`" + ` | No | Target rotation interval in days (e.g. ` + "`90`" + `) |
| ` + "`mcp.last_rotated_at`" + ` | No | RFC3339 timestamp of most recent secret rotation |
| ` + "`mcp.issuer_url`" + ` | No | Console URL where this credential is managed or revoked |
`

const credentialsMarkdown = `# Username & Password Login Guidelines

## Placement
` + "`logins/<canonical-domain>/<account-or-role>`" + ` (e.g. ` + "`logins/fastmail.com/personal`" + `).

## Field Mapping
- **Title**: Account identifier or role (` + "`personal`" + `, ` + "`admin`" + `, ` + "`billing`" + `).
- **UserName**: Exact login identifier typed into the login form (email or username). If a site has both an email and a handle, store the login identifier in ` + "`UserName`" + ` and the secondary identifier in unprotected custom field ` + "`handle`" + ` or ` + "`email`" + `.
- **Password**: Protected (` + "`Protected=true`" + `). Minimum 24 random characters (` + "`kind='password', length=24`" + `) or 6-word passphrase (` + "`kind='passphrase', words=6`" + `).
- **URL**: Primary HTTPS sign-in origin (` + "`https://app.fastmail.com/`" + `). Store additional valid domains in custom fields ` + "`KP2A_URL_1`" + `, ` + "`KP2A_URL_2`" + ` for multi-domain matching.
- **OTP**: Attach via ` + "`keepass_configure_otp`" + `; store backup codes in protected custom field ` + "`recovery_codes`" + `.
`

const serviceTokensMarkdown = `# Service Tokens, API Keys & OAuth Secrets Guidelines

## Placement
- General service/API tokens: ` + "`tokens/<provider>/<env>/<purpose>`" + `
- Agent-dedicated credentials: ` + "`agents/<agent-name>/<env>/<provider-purpose>`" + `

## Field Mapping
- **Title**: Specific workload or integration purpose (` + "`actions-release`" + `, ` + "`caddy-dns-acme`" + `, ` + "`billing-webhook`" + `).
- **UserName**: Non-secret identifier! Store the **Key ID**, **Client ID**, **IAM Access Key ID** (` + "`AKIA...`" + `), or **token prefix** (` + "`ghp_...8f2a`" + `) so humans and agents can match the token in the upstream dashboard without decrypting the secret.
- **Password**: Primary secret token, API key, or ` + "`client_secret`" + ` (` + "`Protected=true`" + `).
- **URL**: API base endpoint (` + "`https://api.github.com`" + `) while putting the management/revocation page in ` + "`mcp.issuer_url`" + `.
- **Expiry**: Always set ` + "`expires_at`" + ` when the upstream token expires. For non-expiring keys, set ` + "`mcp.rotation_days`" + ` (recommended ` + "`90`" + ` for prod).
- **Companion Secrets**: Store ` + "`refresh_token`" + `, ` + "`webhook_secret`" + `, or ` + "`signing_secret`" + ` as protected custom fields (` + "`Protected=true`" + `).
- **Required Annotations**: ` + "`mcp.kind='service_token'`" + `, ` + "`mcp.env`" + `, ` + "`mcp.scopes`" + `, ` + "`mcp.owner`" + `.
`

const keysAndCertsMarkdown = `# SSH Keys, GPG/Age Keys & TLS Certificates Guidelines

## Placement
` + "`keys/<ssh|tls|gpg|age>/<scope-or-host>/<identity>`" + ` (e.g. ` + "`keys/ssh/github.com/deploy-repo-x`" + `, ` + "`keys/ssh/prod-bastion/ops`" + `).

## Field Mapping (via ` + "`keepass_store_key`" + `)
- **UserName**: Principal or key identity (e.g. ` + "`deploy@bastion.example.com`" + `, ` + "`git@github.com`" + `, or key ID).
- **Password**: Key passphrase (` + "`Protected=true`" + `), or empty if unencrypted keypair.
- **Custom Field ` + "`private_key`" + `**: PEM / OpenSSH private key (` + "`Protected=true`" + `).
- **Custom Field ` + "`public_key`" + `**: OpenSSH ` + "`authorized_keys`" + ` line or PEM public key (` + "`Protected=false`" + ` so ` + "`keepass_inspect_key`" + ` and metadata reads never touch private material).
- **Custom Field ` + "`fingerprint`" + `**: ` + "`SHA256:...`" + ` key fingerprint (` + "`Protected=false`" + `).
- **Binary Attachments**: Optionally attach ` + "`id_ed25519`" + ` and ` + "`id_ed25519.pub`" + ` (compatible with KeePassXC SSH Agent integration). On MCP ` + "`2026-07-28`" + ` Streamable HTTP with ` + "`io.modelcontextprotocol/files`" + `, use ` + "`keepass_upload_attachment`" + ` / ` + "`keepass_download_attachment`" + ` to transfer ` + "`.p12`" + `/` + "`.pem`" + `/keyfiles out-of-band without placing bytes in LLM context, and ` + "`keepass_delete_attachment`" + ` to remove obsolete binaries.
`

const otpMarkdown = `# TOTP / OTP & MFA Recovery Guidelines

## Canonical Storage Format
KeePassXC, KeePassDX, Strongbox, and ` + "`keepass-mcp`" + ` share the standard ` + "`otp`" + ` protected custom string field holding an RFC-compliant ` + "`otpauth://`" + ` URI:

` + "```text" + `
otpauth://totp/<Issuer>:<Account>?secret=<BASE32>&issuer=<Issuer>&algorithm=SHA1&digits=6&period=30
` + "```" + `

` + "`keepass-mcp`" + ` also transparently reads legacy KeePass 2 ` + "`TimeOtp-Secret-Base32`" + ` / ` + "`TimeOtp-Secret-Hex`" + ` and ` + "`TOTP Seed`" + ` fields.

## Agent Rules for OTP
1. **Configure** with ` + "`keepass_configure_otp(target, secret=..., issuer=..., account=...)`" + ` — it normalizes Base32 or full ` + "`otpauth://`" + ` URIs, marks ` + "`otp`" + ` as ` + "`Protected=true`" + `, adds the ` + "`otp`" + ` tag, and verifies code generation.
2. **Consume** with ` + "`keepass_get_otp(target)`" + ` — returns ` + "`code`" + ` and ` + "`remaining_seconds`" + ` without exposing the Base32 seed. If ` + "`remaining_seconds < 4`" + `, wait for the next window before submitting.
3. **Recovery / Backup Codes**: Store one-time recovery codes in protected custom field ` + "`recovery_codes`" + ` (newline-separated) and note remaining count in ` + "`## MFA & Recovery`" + ` inside ` + "`Notes`" + `.
`

const notesMarkdown = `# Secure Notes & Structured Annotations Guidelines

## Placement
Pure standalone notes live under ` + "`notes/<category>/<topic>`" + ` (` + "`notes/recovery/...`" + `, ` + "`notes/licenses/...`" + `, ` + "`notes/network/...`" + `, ` + "`notes/runbooks/...`" + `).

## Markdown Section Convention
Format ` + "`Notes`" + ` with crisp level-2 Markdown headings so ` + "`keepass_annotate_entry(..., notes_mode='set_section', section='...')`" + ` can update one section idempotently without overwriting human prose:

` + "```markdown" + `
## Summary
Purpose and system context for this item.

## Usage & Endpoints
Non-secret connection or operational instructions.

## Rotation & Recovery
How to rotate, revoke, or recover access upstream.

## Agent Notes
Automated operational notes maintained by MCP agents.
` + "```" + `

## Never Put Raw Secrets in Unprotected Notes
In KeePass, ` + "`Notes`" + ` is ordinarily unprotected in memory/UI previews. Keep raw secrets (recovery codes, seed phrases, license keys, PINs, webhook secrets) in **protected custom fields** (` + "`Protected=true`" + `) and reference those field names from ` + "`Notes`" + `.
`
