package vault

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

func TestVaultLifecycleKDBX41RoundTripHistoryOTPSSHAndAudit(t *testing.T) {
	dir := t.TempDir()
	kdbxPath := filepath.Join(dir, "vault.kdbx")
	masterToken := "correct-horse-battery-staple-99"

	mgr, err := NewManager(Config{
		KDBXPath:        kdbxPath,
		CreateIfMissing: true,
		CacheTTL:        2 * time.Minute,
		DefaultDBName:   "Agent Test Vault",
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := WithToken(context.Background(), masterToken)

	// 1. Authenticate initializes KDBX 4.1 vault
	principal, err := mgr.Authenticate(ctx, masterToken)
	if err != nil {
		t.Fatalf("Authenticate failed: %v", err)
	}
	if !strings.HasPrefix(principal, "kdbx:") || strings.Contains(principal, masterToken) {
		t.Fatalf("principal leaked token or invalid format: %q", principal)
	}

	// Wrong token must fail with ErrUnauthorized
	if _, err := mgr.Authenticate(context.Background(), "wrong-token"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong token, got %v", err)
	}

	// 2. Create a login with server-generated CSPRNG password
	uName := "ada@example.com"
	loginURL := "https://github.com/login"
	upRes, err := mgr.UpsertEntry(ctx, UpsertEntryInput{
		Path:             "logins/github.com/personal",
		Kind:             "login",
		Username:         &uName,
		GeneratePassword: true,
		URL:              &loginURL,
		Tags:             []string{"personal", "login"},
		Fields: map[string]string{
			"mcp.owner":      "ada",
			"recovery_codes": "code-1\ncode-2",
		},
	})
	if err != nil {
		t.Fatalf("UpsertEntry failed: %v", err)
	}
	if !upRes.Created || upRes.Entry.Password != "[REDACTED]" {
		t.Fatalf("expected created entry with redacted password, got %#v", upRes)
	}

	firstPw, err := mgr.GetSecret(ctx, "logins/github.com/personal", "password", nil)
	if err != nil || len(firstPw.Value) != 24 || !firstPw.Protected {
		t.Fatalf("unexpected generated password: %#v (err=%v)", firstPw, err)
	}

	// Verify recovery_codes was auto-protected!
	recSecret, err := mgr.GetSecret(ctx, upRes.Entry.UUID, "recovery_codes", nil)
	if err != nil || !recSecret.Protected || recSecret.Value != "code-1\ncode-2" {
		t.Fatalf("expected protected recovery_codes, got %#v (err=%v)", recSecret, err)
	}

	// 3. Configure OTP and verify live code + otpauth URI
	otpCfgRes, err := mgr.ConfigureOTP(ctx, ConfigureOTPInput{
		Target:  "logins/github.com/personal",
		Secret:  "JBSWY3DPEHPK3PXP",
		Issuer:  "GitHub",
		Account: "ada@example.com",
	})
	if err != nil {
		t.Fatalf("ConfigureOTP failed: %v", err)
	}
	if len(otpCfgRes.Code) != 6 {
		t.Fatalf("expected 6-digit TOTP code, got %q", otpCfgRes.Code)
	}

	otpReadNoSeed, err := mgr.GetOTP(ctx, upRes.Entry.UUID, false, time.Unix(1700000000, 0))
	if err != nil || otpReadNoSeed.OTPAuthURI != "" {
		t.Fatalf("expected OTP without seed, got %#v (err=%v)", otpReadNoSeed, err)
	}
	otpReadWithSeed, err := mgr.GetOTP(ctx, upRes.Entry.UUID, true, time.Unix(1700000000, 0))
	if err != nil || !strings.HasPrefix(otpReadWithSeed.OTPAuthURI, "otpauth://totp/") {
		t.Fatalf("expected otpauth URI when includeSeed=true, got %#v (err=%v)", otpReadWithSeed, err)
	}

	// 4. Rotate secret and verify prior secret is preserved in History
	rotRes, err := mgr.RotateSecret(ctx, RotateSecretInput{
		Target:       "logins/github.com/personal",
		Generate:     true,
		RotationNote: "Quarterly rotation",
	})
	if err != nil {
		t.Fatalf("RotateSecret failed: %v", err)
	}
	if rotRes.HistoryCount < 2 {
		t.Fatalf("expected history >= 2 (ConfigureOTP + RotateSecret), got %d", rotRes.HistoryCount)
	}

	curPw, err := mgr.GetSecret(ctx, "logins/github.com/personal", "password", nil)
	if err != nil || curPw.Value == firstPw.Value {
		t.Fatalf("expected rotated password to differ from original")
	}
	histZero := 0
	prevPw, err := mgr.GetSecret(ctx, "logins/github.com/personal", "password", &histZero)
	if err != nil || prevPw.Value != firstPw.Value {
		t.Fatalf("expected history_index=0 password %q, got %#v (err=%v)", firstPw.Value, prevPw, err)
	}

	// 5. Cold reload with a brand-new Manager to prove on-disk KDBX stream-cipher & XML integrity!
	mgrCold, err := NewManager(Config{KDBXPath: kdbxPath})
	if err != nil {
		t.Fatal(err)
	}
	coldPw, err := mgrCold.GetSecret(ctx, "logins/github.com/personal", "password", nil)
	if err != nil || coldPw.Value != curPw.Value {
		t.Fatalf("cold reload password mismatch: got %#v want %q (err=%v)", coldPw, curPw.Value, err)
	}
	coldPrevPw, err := mgrCold.GetSecret(ctx, "logins/github.com/personal", "password", &histZero)
	if err != nil || coldPrevPw.Value != firstPw.Value {
		t.Fatalf("cold reload history password mismatch: got %#v want %q (err=%v)", coldPrevPw, firstPw.Value, err)
	}

	// 6. Generate and store SSH Ed25519 keypair with binary attachments, then inspect safely
	keyRes, err := mgrCold.StoreKey(ctx, StoreKeyInput{
		Path:              "keys/ssh/prod-bastion/deploy",
		KeyType:           "ssh",
		Generate:          true,
		Algorithm:         "ed25519",
		Principal:         "deploy@bastion.example.com",
		Environment:       "prod",
		StoreAsAttachment: true,
	})
	if err != nil {
		t.Fatalf("StoreKey failed: %v", err)
	}
	if !strings.HasPrefix(keyRes.Inspection.FingerprintSHA256, "SHA256:") || !strings.HasPrefix(keyRes.Inspection.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("unexpected SSH key inspection: %#v", keyRes.Inspection)
	}
	if len(keyRes.Entry.Attachments) != 2 {
		t.Fatalf("expected 2 SSH attachments (id_ed25519 & id_ed25519.pub), got %d", len(keyRes.Entry.Attachments))
	}

	inspected, err := mgrCold.InspectKey(ctx, "keys/ssh/prod-bastion/deploy")
	if err != nil || inspected.Inspection.FingerprintSHA256 != keyRes.Inspection.FingerprintSHA256 {
		t.Fatalf("InspectKey mismatch: %#v (err=%v)", inspected, err)
	}

	// 7. Dry-run mutation must NOT modify vault
	dryTitle := "should-not-persist"
	_, err = mgrCold.UpsertEntry(ctx, UpsertEntryInput{
		Path:  "notes/test/ephemeral",
		Title: &dryTitle,
		Mode:  "dry_run",
	})
	if err != nil {
		t.Fatalf("dry_run failed: %v", err)
	}
	if _, err := mgrCold.GetEntry(ctx, "notes/test/ephemeral", false, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected dry_run entry not to persist, got err=%v", err)
	}

	// 8. Section-scoped Markdown annotation
	secBody := "Managed by keepass-mcp test suite."
	annotated, err := mgrCold.AnnotateEntry(ctx, AnnotateEntryInput{
		Target:    "logins/github.com/personal",
		AddTags:   []string{"verified"},
		NotesMode: "set_section",
		Section:   "Agent Notes",
		Notes:     &secBody,
	})
	if err != nil {
		t.Fatalf("AnnotateEntry failed: %v", err)
	}
	if !strings.Contains(annotated.Notes, "## Agent Notes\nManaged by keepass-mcp test suite.") || ! strings.Contains(annotated.Notes, "## Rotation Log") {
		t.Fatalf("expected both Rotation Log and Agent Notes sections preserved, got:\n%s", annotated.Notes)
	}

	// 9. Search by domain and Audit check
	matches, err := mgrCold.Search(ctx, SearchQuery{URL: "https://api.github.com/repos"})
	if err != nil || len(matches) != 1 || matches[0].Path != "logins/github.com/personal" {
		t.Fatalf("domain search failed: %#v (err=%v)", matches, err)
	}

	// Create a deliberately weak root entry to trigger Audit findings
	weakPw := "short123"
	_, err = mgrCold.UpsertEntry(ctx, UpsertEntryInput{
		Path:     "bad-root-item",
		Password: &weakPw,
		Fields:   map[string]string{"raw_api_secret": "not-protected"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Unprotect raw_api_secret to verify UNPROTECTED_SECRET_FIELD detection
	_, err = mgrCold.AnnotateEntry(ctx, AnnotateEntryInput{
		Target:          "bad-root-item",
		UnprotectFields: []string{"raw_api_secret"},
	})
	if err != nil {
		t.Fatal(err)
	}

	auditRep, err := mgrCold.Audit(ctx, "", 30)
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}
	if auditRep.SummaryCounts["WEAK_SHORT_SECRET"] == 0 ||
		auditRep.SummaryCounts["UNPROTECTED_SECRET_FIELD"] == 0 ||
		auditRep.SummaryCounts["ROOT_LEVEL_ENTRY"] == 0 {
		t.Fatalf("expected audit findings for weak/unprotected/root entry, got %#v", auditRep.SummaryCounts)
	}

	// 10. Soft-delete to Recycle Bin, then permanent delete
	delRes, err := mgrCold.DeleteEntry(ctx, "bad-root-item", false, false)
	if err != nil || !delRes.MovedToRecycle {
		t.Fatalf("expected move to Recycle Bin, got %#v (err=%v)", delRes, err)
	}
	activeMatches, _ := mgrCold.Search(ctx, SearchQuery{Query: "bad-root-item"})
	if len(activeMatches) != 0 {
		t.Fatalf("expected deleted item hidden from active search, got %#v", activeMatches)
	}
	rbMatches, _ := mgrCold.Search(ctx, SearchQuery{Query: "bad-root-item", IncludeRecycleBin: true})
	if len(rbMatches) != 1 || !rbMatches[0].InRecycleBin {
		t.Fatalf("expected deleted item in Recycle Bin search, got %#v", rbMatches)
	}
}

func TestKDBX31Compatibility(t *testing.T) {
	dir := t.TempDir()
	kdbx3Path := filepath.Join(dir, "legacy31.kdbx")
	pw := "legacy-v31-pass"

	// Build a KDBX 3.1 file directly via gokeepasslib
	f, err := os.Create(kdbx3Path)
	if err != nil {
		t.Fatal(err)
	}
	root := gokeepasslib.NewGroup()
	root.Name = "Root"
	entry := gokeepasslib.NewEntry()
	entry.Values = append(entry.Values,
		gokeepasslib.ValueData{Key: "Title", Value: gokeepasslib.V{Content: "legacy-item"}},
		gokeepasslib.ValueData{Key: "Password", Value: gokeepasslib.V{Content: "old-secret-value-12345", Protected: w.NewBoolWrapper(true)}},
	)
	root.Entries = append(root.Entries, entry)
	db := gokeepasslib.NewDatabase(gokeepasslib.WithDatabaseKDBXVersion3())
	db.Credentials = gokeepasslib.NewPasswordCredentials(pw)
	db.Content.Root.Groups = []gokeepasslib.Group{root}
	_ = db.LockProtectedEntries()
	if err := gokeepasslib.NewEncoder(f).Encode(db); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	mgr, err := NewManager(Config{KDBXPath: kdbx3Path})
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithToken(context.Background(), pw)

	ov, err := mgr.Overview(ctx)
	if err != nil || ov.KDBXVersion != "3.1" {
		t.Fatalf("expected KDBX 3.1 overview, got %#v (err=%v)", ov, err)
	}

	// Move, attach binary, and annotate CustomData without breaking KDBX 3.1!
	moved, err := mgr.MoveEntry(ctx, "legacy-item", "logins/example.org/personal", false)
	if err != nil {
		t.Fatalf("MoveEntry on KDBX 3.1 failed: %v", err)
	}
	_, err = mgr.AnnotateEntry(ctx, AnnotateEntryInput{
		Target:     moved.UUID,
		CustomData: map[string]string{"mcp.owner": "ops"},
	})
	if err != nil {
		t.Fatalf("AnnotateEntry CustomData on KDBX 3.1 failed: %v", err)
	}
	_, err = mgr.PutAttachment(ctx, PutAttachmentInput{
		Target: moved.UUID,
		Name:   "note.txt",
		Text:   "hello v3.1 binary",
	})
	if err != nil {
		t.Fatalf("PutAttachment on KDBX 3.1 failed: %v", err)
	}

	// Cold reload verify
	mgr2, _ := NewManager(Config{KDBXPath: kdbx3Path})
	sec, err := mgr2.GetSecret(ctx, "logins/example.org/personal", "password", nil)
	if err != nil || sec.Value != "old-secret-value-12345" {
		t.Fatalf("KDBX 3.1 reload secret mismatch: %#v (err=%v)", sec, err)
	}
	att, err := mgr2.GetAttachment(ctx, "logins/example.org/personal", "note.txt", true)
	if err != nil || att.Text != "hello v3.1 binary" {
		t.Fatalf("KDBX 3.1 reload attachment mismatch: %#v (err=%v)", att, err)
	}
}

func TestRFC6238TOTPVector(t *testing.T) {
	// RFC 6238 Appendix B test seed: ASCII "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
	// At T = 59s, 8-digit SHA1 TOTP must be "94287082".
	_, cfg, err := BuildOTPAuthURI("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "RFC", "test", 8, 30, "SHA1")
	if err != nil {
		t.Fatal(err)
	}
	code, rem, _, _, err := ComputeTOTP(cfg, time.Unix(59, 0))
	if err != nil {
		t.Fatal(err)
	}
	if code != "94287082" || rem != 1 {
		t.Fatalf("RFC 6238 vector failed: got code=%q rem=%d, want 94287082 rem=1", code, rem)
	}
}
