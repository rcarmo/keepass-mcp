package guidelines

import (
	"strings"
	"testing"
)

func TestBuildHelpResponseAndConventionLint(t *testing.T) {
	// Catalogue call (no args)
	cat := BuildHelpResponse("", "", "summary")
	if cat["namespaces"] == nil || cat["common_goals"] == nil {
		t.Fatalf("expected catalogue overview, got %#v", cat)
	}

	// Alias resolution
	otpPlan := BuildHelpResponse("totp", "", "detailed")
	if otpPlan["goal"] != "get_2fa_code" {
		t.Fatalf("expected alias totp -> get_2fa_code, got %#v", otpPlan)
	}

	// Free-text task scoring
	sshPlan := BuildHelpResponse("", "generate an ed25519 ssh key and get authorized_keys fingerprint", "summary")
	if sshPlan["goal"] != "manage_ssh_key" {
		t.Fatalf("expected free-text match manage_ssh_key, got %#v", sshPlan)
	}

	// Unknown goal returns supported_goals instead of failing
	unk := BuildHelpResponse("nonexistent_workflow", "", "summary")
	if unk["status"] != "unknown_goal" || unk["supported_goals"] == nil {
		t.Fatalf("expected unknown_goal catalogue fallback, got %#v", unk)
	}

	// Lint checks
	warnings := ValidateEntryConventions("", "Root Secret", "service_token", "", "", false, nil)
	joined := strings.Join(warnings, "\n")
	if !strings.Contains(joined, "ROOT_LEVEL_ENTRY") ||
		!strings.Contains(joined, "MISSING_LIFECYCLE_POLICY") ||
		!strings.Contains(joined, "MISSING_SCOPES") {
		t.Fatalf("expected convention warnings, got: %v", warnings)
	}

	cleanWarnings := ValidateEntryConventions(
		"tokens/github.com/prod",
		"actions-release",
		"service_token",
		"ghp_prefix_123",
		"https://api.github.com",
		true,
		map[string]string{"mcp.scopes": "contents:read"},
	)
	if len(cleanWarnings) != 0 {
		t.Fatalf("expected zero warnings for compliant service token, got: %v", cleanWarnings)
	}
}
