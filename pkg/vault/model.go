package vault

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rcarmo/keepass-mcp/pkg/guidelines"
	"github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

var standardEntryKeys = map[string]bool{
	"Title":    true,
	"UserName": true,
	"Password": true,
	"URL":      true,
	"Notes":    true,
}

var autoProtectSubstrings = []string{
	"password", "passwd", "secret", "token", "api_key", "apikey",
	"private_key", "privatekey", "otp", "totp", "seed", "passphrase",
	"recovery_code", "backup_code", "connection_string", "signing_key",
	"license_key", "pin", "psk",
}

// ShouldProtectFieldKey reports whether a custom field key looks sensitive and should default to Protected=true.
func ShouldProtectFieldKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	// Non-secret metadata keys in mcp.* or public keys/fingerprints stay unprotected!
	if strings.HasPrefix(lower, "mcp.") ||
		lower == "public_key" ||
		lower == "fingerprint" ||
		lower == "certificate" ||
		lower == "handle" ||
		lower == "email" ||
		lower == "host" ||
		lower == "port" ||
		lower == "database" ||
		lower == "region" ||
		lower == "account_id" {
		return false
	}
	for _, sub := range autoProtectSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// UUIDToString formats a 16-byte KDBX UUID as canonical lowercase 8-4-4-4-12 hex.
func UUIDToString(u gokeepasslib.UUID) string {
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// ParseUUID parses a canonical hex UUID (with or without dashes or "uuid:" prefix) or base64 KDBX UUID.
func ParseUUID(s string) (gokeepasslib.UUID, bool) {
	var zero gokeepasslib.UUID
	trimmed := strings.TrimSpace(s)
	trimmed = strings.TrimPrefix(trimmed, "uuid:")
	trimmed = strings.TrimPrefix(trimmed, "UUID:")

	cleanHex := strings.ReplaceAll(trimmed, "-", "")
	if len(cleanHex) == 32 {
		if raw, err := hex.DecodeString(cleanHex); err == nil && len(raw) == 16 {
			var out gokeepasslib.UUID
			copy(out[:], raw)
			return out, true
		}
	}
	if len(trimmed) == 24 {
		if raw, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(raw) == 16 {
			var out gokeepasslib.UUID
			copy(out[:], raw)
			return out, true
		}
	}
	return zero, false
}

// NormalizePath cleans leading/trailing slashes and collapses duplicate slashes.
func NormalizePath(p string) string {
	parts := strings.Split(strings.TrimSpace(p), "/")
	var clean []string
	for _, seg := range parts {
		s := strings.TrimSpace(seg)
		if s != "" {
			clean = append(clean, s)
		}
	}
	return strings.Join(clean, "/")
}

// SplitEntryPath splits "logins/github.com/personal" into groupPath="logins/github.com" and title="personal".
func SplitEntryPath(fullPath string) (groupPath string, title string) {
	norm := NormalizePath(fullPath)
	if norm == "" {
		return "", ""
	}
	idx := strings.LastIndexByte(norm, '/')
	if idx < 0 {
		return "", norm
	}
	return norm[:idx], norm[idx+1:]
}

// ParseTags splits KeePass ';' or ',' separated Tags into normalized unique tokens.
func ParseTags(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ';' || r == ','
	})
	var out []string
	seen := make(map[string]bool)
	for _, f := range fields {
		tok := strings.TrimSpace(f)
		if tok == "" {
			continue
		}
		lower := strings.ToLower(tok)
		if !seen[lower] {
			seen[lower] = true
			out = append(out, lower)
		}
	}
	return out
}

// FormatTags formats tags back into KeePass semicolon/comma representation (KeePass 2.x / KeePassXC standard is ', ' or ';').
// Using ',' (without spaces) is universally parsed by KeePass 2.x, KeePassXC, Strongbox, and KeePassDX.
func FormatTags(tags []string) string {
	var clean []string
	seen := make(map[string]bool)
	for _, t := range tags {
		tok := strings.ToLower(strings.TrimSpace(t))
		if tok != "" && !seen[tok] {
			seen[tok] = true
			clean = append(clean, tok)
		}
	}
	return strings.Join(clean, ",")
}

// CustomFieldMeta describes a custom attribute in redacted/summary views.
type CustomFieldMeta struct {
	Key       string `json:"key"`
	Protected bool   `json:"protected"`
	Value     string `json:"value,omitempty"` // "[REDACTED]" when protected and includeSecrets=false
}

// AttachmentMeta describes an attached binary on an entry.
type AttachmentMeta struct {
	Name      string `json:"name"`
	ID        int    `json:"id"`
	SizeBytes int    `json:"size_bytes"`
	SHA256    string `json:"sha256,omitempty"`
	IsUTF8    bool   `json:"is_utf8"`
	MimeHint  string `json:"mime_hint,omitempty"`
}

// HistorySummary describes one historical snapshot of an entry.
type HistorySummary struct {
	Index      int    `json:"index"` // 0 = most recent prior revision
	Title      string `json:"title"`
	Username   string `json:"username,omitempty"`
	ModifiedAt string `json:"modified_at,omitempty"`
}

// EntrySummary is the redacted, safe-to-browse entry card returned by search and group listings.
type EntrySummary struct {
	UUID           string            `json:"uuid"`
	Path           string            `json:"path"`
	GroupPath      string            `json:"group_path"`
	Title          string            `json:"title"`
	Kind           string            `json:"kind"`
	Username       string            `json:"username,omitempty"`
	URL            string            `json:"url,omitempty"`
	Tags           []string          `json:"tags,omitempty"`
	HasPassword    bool              `json:"has_password"`
	HasOTP         bool              `json:"has_otp"`
	HasNotes       bool              `json:"has_notes"`
	AttachmentCnt  int               `json:"attachment_count,omitempty"`
	CustomKeys     []string          `json:"custom_keys,omitempty"`
	Annotations    map[string]string `json:"annotations,omitempty"` // unprotected mcp.* fields
	Expires        bool              `json:"expires"`
	ExpiresAt      string            `json:"expires_at,omitempty"`
	Expired        bool              `json:"expired"`
	InRecycleBin   bool              `json:"in_recycle_bin,omitempty"`
	CreatedAt      string            `json:"created_at,omitempty"`
	ModifiedAt     string            `json:"modified_at,omitempty"`
	Score          int               `json:"score,omitempty"`
}

// EntryDetail is the full entry representation returned by keepass_get_entry and the Web UI inspector.
type EntryDetail struct {
	UUID            string            `json:"uuid"`
	Path            string            `json:"path"`
	GroupUUID       string            `json:"group_uuid"`
	GroupPath       string            `json:"group_path"`
	Title           string            `json:"title"`
	Kind            string            `json:"kind"`
	Username        string            `json:"username"`
	Password        string            `json:"password"` // "[REDACTED]" unless includeSecrets=true
	HasPassword     bool              `json:"has_password"`
	URL             string            `json:"url"`
	Notes           string            `json:"notes"`
	Tags            []string          `json:"tags"`
	CustomFields    []CustomFieldMeta `json:"custom_fields"`
	CustomData      map[string]string `json:"custom_data,omitempty"`
	Attachments     []AttachmentMeta  `json:"attachments,omitempty"`
	HasOTP          bool              `json:"has_otp"`
	OTPIssuer       string            `json:"otp_issuer,omitempty"`
	OTPAccount      string            `json:"otp_account,omitempty"`
	ForegroundColor string            `json:"foreground_color,omitempty"`
	BackgroundColor string            `json:"background_color,omitempty"`
	Expires         bool              `json:"expires"`
	ExpiresAt       string            `json:"expires_at,omitempty"`
	Expired         bool              `json:"expired"`
	InRecycleBin    bool              `json:"in_recycle_bin,omitempty"`
	CreatedAt       string            `json:"created_at,omitempty"`
	ModifiedAt      string            `json:"modified_at,omitempty"`
	HistoryCount    int               `json:"history_count"`
	History         []HistorySummary  `json:"history,omitempty"`
	Warnings        []string          `json:"warnings,omitempty"`
}

// GroupNode represents a folder in the KeePass group hierarchy.
type GroupNode struct {
	UUID          string      `json:"uuid"`
	Name          string      `json:"name"`
	Path          string      `json:"path"`
	Notes         string      `json:"notes,omitempty"`
	IsRecycleBin  bool        `json:"is_recycle_bin,omitempty"`
	EntryCount    int         `json:"entry_count"`
	TotalEntries  int         `json:"total_entries"`
	SubgroupCount int         `json:"subgroup_count"`
	Children      []GroupNode `json:"children,omitempty"`
}

// VaultOverview summarizes vault format, health, counts, and namespaces.
type VaultOverview struct {
	DatabaseName        string         `json:"database_name"`
	DatabaseDescription string         `json:"database_description,omitempty"`
	KDBXVersion         string         `json:"kdbx_version"`
	Cipher              string         `json:"cipher"`
	ReadOnly            bool           `json:"read_only"`
	RecycleBinEnabled   bool           `json:"recycle_bin_enabled"`
	TotalGroups         int            `json:"total_groups"`
	TotalEntries        int            `json:"total_entries"`
	RecycleBinEntries   int            `json:"recycle_bin_entries"`
	OTPConfiguredCount  int            `json:"otp_configured_count"`
	ExpiredCount        int            `json:"expired_count"`
	TopNamespaces       map[string]int `json:"top_namespaces"`
	TagCounts           map[string]int `json:"tag_counts"`
}

// AuditFinding represents one vault hygiene/security finding.
type AuditFinding struct {
	Severity       string `json:"severity"` // high, medium, low
	Code           string `json:"code"`
	UUID           string `json:"uuid,omitempty"`
	Path           string `json:"path"`
	Message        string `json:"message"`
	Recommendation string `json:"recommendation"`
}

// AuditReport is the structured result of keepass_audit.
type AuditReport struct {
	CheckedEntries int            `json:"checked_entries"`
	SummaryCounts  map[string]int `json:"summary_counts"`
	Findings       []AuditFinding `json:"findings"`
}

type locatedEntry struct {
	db           *gokeepasslib.Database
	group        *gokeepasslib.Group
	entryIndex   int
	entry        *gokeepasslib.Entry
	groupPath    string
	fullPath     string
	inRecycleBin bool
}

type locatedGroup struct {
	group        *gokeepasslib.Group
	parent       *gokeepasslib.Group
	indexInPar   int
	path         string
	inRecycleBin bool
}

func isRecycleBin(db *gokeepasslib.Database, g *gokeepasslib.Group) bool {
	if g == nil || db == nil || db.Content == nil || db.Content.Meta == nil {
		return false
	}
	rbUUID := db.Content.Meta.RecycleBinUUID
	if !rbUUID.IsZero() && g.UUID.Compare(rbUUID) {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(g.Name))
	return lower == "recycle bin" || lower == "trash"
}

func walkEntries(db *gokeepasslib.Database, visit func(loc locatedEntry) bool) {
	if db == nil || db.Content == nil || db.Content.Root == nil || len(db.Content.Root.Groups) == 0 {
		return
	}
	for gi := range db.Content.Root.Groups {
		rootGrp := &db.Content.Root.Groups[gi]
		prefix := ""
		if gi > 0 {
			prefix = rootGrp.Name
		}
		if !walkGroupEntries(db, rootGrp, prefix, isRecycleBin(db, rootGrp), visit) {
			return
		}
	}
}

func walkGroupEntries(db *gokeepasslib.Database, g *gokeepasslib.Group, groupPath string, inRB bool, visit func(loc locatedEntry) bool) bool {
	for ei := range g.Entries {
		e := &g.Entries[ei]
		title := e.GetTitle()
		full := title
		if groupPath != "" {
			full = groupPath + "/" + title
		}
		loc := locatedEntry{
			db:           db,
			group:        g,
			entryIndex:   ei,
			entry:        e,
			groupPath:    groupPath,
			fullPath:     full,
			inRecycleBin: inRB,
		}
		if !visit(loc) {
			return false
		}
	}
	for ci := range g.Groups {
		child := &g.Groups[ci]
		childPath := child.Name
		if groupPath != "" {
			childPath = groupPath + "/" + child.Name
		}
		childRB := inRB || isRecycleBin(db, child)
		if !walkGroupEntries(db, child, childPath, childRB, visit) {
			return false
		}
	}
	return true
}

func resolveTargetEntry(db *gokeepasslib.Database, target string) (*locatedEntry, error) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty target", ErrNotFound)
	}
	if parsedUUID, ok := ParseUUID(trimmed); ok {
		var found *locatedEntry
		walkEntries(db, func(loc locatedEntry) bool {
			if loc.entry.UUID.Compare(parsedUUID) {
				copied := loc
				found = &copied
				return false
			}
			return true
		})
		if found != nil {
			return found, nil
		}
	}

	norm := NormalizePath(trimmed)
	var exactMatches []locatedEntry
	var ciMatches []locatedEntry
	walkEntries(db, func(loc locatedEntry) bool {
		if loc.fullPath == norm {
			exactMatches = append(exactMatches, loc)
		} else if strings.EqualFold(loc.fullPath, norm) {
			ciMatches = append(ciMatches, loc)
		}
		return true
	})

	matches := exactMatches
	if len(matches) == 0 {
		matches = ciMatches
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("%w: no entry at %q", ErrNotFound, target)
	}
	if len(matches) > 1 {
		// Prefer non-recycle-bin match if unique
		var active []locatedEntry
		for _, m := range matches {
			if !m.inRecycleBin {
				active = append(active, m)
			}
		}
		if len(active) == 1 {
			return &active[0], nil
		}
		uuids := make([]string, 0, len(matches))
		for _, m := range matches {
			uuids = append(uuids, UUIDToString(m.entry.UUID))
		}
		return nil, fmt.Errorf("%w: %q matches %d entries (%s)", ErrAmbiguousTarget, target, len(matches), strings.Join(uuids, ", "))
	}
	return &matches[0], nil
}

func findGroup(db *gokeepasslib.Database, target string) (*locatedGroup, error) {
	if db == nil || db.Content == nil || db.Content.Root == nil || len(db.Content.Root.Groups) == 0 {
		return nil, ErrNotFound
	}
	root := &db.Content.Root.Groups[0]
	trimmed := strings.TrimSpace(target)
	if trimmed == "" || trimmed == "/" {
		return &locatedGroup{group: root, path: ""}, nil
	}

	if parsedUUID, ok := ParseUUID(trimmed); ok {
		if root.UUID.Compare(parsedUUID) {
			return &locatedGroup{group: root, path: ""}, nil
		}
		var found *locatedGroup
		var walk func(parent *gokeepasslib.Group, parentPath string, inRB bool) bool
		walk = func(parent *gokeepasslib.Group, parentPath string, inRB bool) bool {
			for i := range parent.Groups {
				g := &parent.Groups[i]
				p := g.Name
				if parentPath != "" {
					p = parentPath + "/" + g.Name
				}
				rb := inRB || isRecycleBin(db, g)
				if g.UUID.Compare(parsedUUID) {
					found = &locatedGroup{group: g, parent: parent, indexInPar: i, path: p, inRecycleBin: rb}
					return false
				}
				if !walk(g, p, rb) {
					return false
				}
			}
			return true
		}
		walk(root, "", false)
		if found != nil {
			return found, nil
		}
	}

	norm := NormalizePath(trimmed)
	segments := strings.Split(norm, "/")
	cur := root
	var parent *gokeepasslib.Group
	var idxInPar int
	var curPath string
	inRB := false

	for _, seg := range segments {
		matchedIdx := -1
		for i := range cur.Groups {
			if cur.Groups[i].Name == seg {
				matchedIdx = i
				break
			}
		}
		if matchedIdx < 0 {
			for i := range cur.Groups {
				if strings.EqualFold(cur.Groups[i].Name, seg) {
					matchedIdx = i
					break
				}
			}
		}
		if matchedIdx < 0 {
			return nil, fmt.Errorf("%w: group %q not found", ErrNotFound, target)
		}
		parent = cur
		idxInPar = matchedIdx
		cur = &cur.Groups[matchedIdx]
		if curPath == "" {
			curPath = cur.Name
		} else {
			curPath = curPath + "/" + cur.Name
		}
		inRB = inRB || isRecycleBin(db, cur)
	}
	return &locatedGroup{
		group:        cur,
		parent:       parent,
		indexInPar:   idxInPar,
		path:         curPath,
		inRecycleBin: inRB,
	}, nil
}

func ensureGroupPath(db *gokeepasslib.Database, groupPath string) *gokeepasslib.Group {
	root := &db.Content.Root.Groups[0]
	norm := NormalizePath(groupPath)
	if norm == "" {
		return root
	}
	cur := root
	for _, seg := range strings.Split(norm, "/") {
		matchedIdx := -1
		for i := range cur.Groups {
			if cur.Groups[i].Name == seg {
				matchedIdx = i
				break
			}
		}
		if matchedIdx < 0 {
			for i := range cur.Groups {
				if strings.EqualFold(cur.Groups[i].Name, seg) {
					matchedIdx = i
					break
				}
			}
		}
		if matchedIdx >= 0 {
			cur = &cur.Groups[matchedIdx]
			continue
		}
		newGrp := gokeepasslib.NewGroup()
		newGrp.Name = seg
		newGrp.IsExpanded = w.NewBoolWrapper(true)
		cur.Groups = append(cur.Groups, newGrp)
		cur = &cur.Groups[len(cur.Groups)-1]
	}
	return cur
}

func ensureRecycleBinGroup(db *gokeepasslib.Database) *gokeepasslib.Group {
	root := &db.Content.Root.Groups[0]
	rbUUID := db.Content.Meta.RecycleBinUUID
	if !rbUUID.IsZero() {
		for i := range root.Groups {
			if root.Groups[i].UUID.Compare(rbUUID) {
				return &root.Groups[i]
			}
		}
	}
	for i := range root.Groups {
		if strings.EqualFold(root.Groups[i].Name, "Recycle Bin") {
			db.Content.Meta.RecycleBinUUID = root.Groups[i].UUID
			db.Content.Meta.RecycleBinEnabled = w.NewBoolWrapper(true)
			return &root.Groups[i]
		}
	}
	rb := gokeepasslib.NewGroup()
	rb.Name = "Recycle Bin"
	rb.IconID = 43 // KeePass Trash icon
	rb.EnableAutoType = w.NewNullableBoolWrapper(false)
	rb.EnableSearching = w.NewNullableBoolWrapper(false)
	root.Groups = append(root.Groups, rb)
	db.Content.Meta.RecycleBinUUID = rb.UUID
	db.Content.Meta.RecycleBinEnabled = w.NewBoolWrapper(true)
	return &root.Groups[len(root.Groups)-1]
}

// InferEntryKind derives a logical credential kind from mcp.kind, tags, custom fields, or canonical namespace.
func InferEntryKind(e *gokeepasslib.Entry, groupPath string) string {
	if e != nil {
		if k := strings.TrimSpace(e.GetContent("mcp.kind")); k != "" {
			return strings.ToLower(k)
		}
		for _, cd := range e.CustomData {
			if cd.Key == "mcp.kind" && strings.TrimSpace(cd.Value) != "" {
				return strings.ToLower(strings.TrimSpace(cd.Value))
			}
		}
		if e.GetContent("private_key") != "" {
			if strings.HasPrefix(groupPath, "keys/tls") {
				return "tls_cert"
			}
			if strings.HasPrefix(groupPath, "keys/gpg") {
				return "gpg_key"
			}
			if strings.HasPrefix(groupPath, "keys/age") {
				return "age_key"
			}
			return "ssh_key"
		}
		tags := ParseTags(e.Tags)
		for _, t := range tags {
			switch t {
			case "service-token":
				return "service_token"
			case "api-key":
				return "api_key"
			case "ssh-key":
				return "ssh_key"
			case "tls-cert":
				return "tls_cert"
			case "gpg-key":
				return "gpg_key"
			case "database":
				return "database"
			case "secure-note":
				return "note"
			}
		}
	}

	top, _, _ := strings.Cut(NormalizePath(groupPath), "/")
	switch top {
	case "logins":
		return "login"
	case "tokens", "agents":
		return "service_token"
	case "infra":
		return "database"
	case "keys":
		if strings.HasPrefix(groupPath, "keys/tls") {
			return "tls_cert"
		}
		if strings.HasPrefix(groupPath, "keys/gpg") {
			return "gpg_key"
		}
		if strings.HasPrefix(groupPath, "keys/age") {
			return "age_key"
		}
		return "ssh_key"
	case "notes":
		return "note"
	}

	if e != nil && e.GetPassword() == "" && e.GetContent("UserName") == "" && e.GetContent("Notes") != "" {
		return "note"
	}
	return "login"
}

func formatTimeWrapper(tw *w.TimeWrapper) string {
	if tw == nil || tw.Time.IsZero() {
		return ""
	}
	return tw.Time.UTC().Format(time.RFC3339)
}

func nowTimeWrapper() *w.TimeWrapper {
	t := w.Now()
	t.Time = time.Now().UTC().Truncate(time.Second)
	return &t
}

func cloneTimeWrapper(tw *w.TimeWrapper) *w.TimeWrapper {
	if tw == nil {
		return nil
	}
	c := *tw
	return &c
}

func cloneTimeData(td gokeepasslib.TimeData) gokeepasslib.TimeData {
	return gokeepasslib.TimeData{
		CreationTime:         cloneTimeWrapper(td.CreationTime),
		LastModificationTime: cloneTimeWrapper(td.LastModificationTime),
		LastAccessTime:       cloneTimeWrapper(td.LastAccessTime),
		ExpiryTime:           cloneTimeWrapper(td.ExpiryTime),
		Expires:              td.Expires,
		UsageCount:           td.UsageCount,
		LocationChanged:      cloneTimeWrapper(td.LocationChanged),
	}
}

// PushEntryHistory snapshots the current state of entry (retaining its UUID and stripping nested Histories)
// into entry.Histories[0].Entries, bounded by maxItems.
func PushEntryHistory(entry *gokeepasslib.Entry, maxItems int) {
	if maxItems <= 0 {
		maxItems = 10
	}
	snap := *entry
	snap.UUID = entry.UUID // Preserve entry UUID per KDBX specification!
	snap.Times = cloneTimeData(entry.Times)
	if entry.QualityCheck != nil {
		qc := *entry.QualityCheck
		snap.QualityCheck = &qc
	}
	if entry.PreviousParentGroup != nil {
		pp := *entry.PreviousParentGroup
		snap.PreviousParentGroup = &pp
	}
	snap.Values = slices.Clone(entry.Values)
	snap.Binaries = slices.Clone(entry.Binaries)
	snap.CustomData = slices.Clone(entry.CustomData)
	snap.AutoType.Associations = slices.Clone(entry.AutoType.Associations)
	snap.Histories = nil

	if len(entry.Histories) == 0 {
		entry.Histories = []gokeepasslib.History{{Entries: []gokeepasslib.Entry{snap}}}
		return
	}
	hist := append(entry.Histories[0].Entries, snap)
	if len(hist) > maxItems {
		hist = hist[len(hist)-maxItems:]
	}
	entry.Histories[0].Entries = hist
}

func setEntryValue(entry *gokeepasslib.Entry, key, val string, protected bool) {
	idx := entry.GetIndex(key)
	vd := gokeepasslib.ValueData{
		Key: key,
		Value: gokeepasslib.V{
			Content:   val,
			Protected: w.NewBoolWrapper(protected),
		},
	}
	if idx >= 0 {
		entry.Values[idx] = vd
	} else {
		entry.Values = append(entry.Values, vd)
	}
}

func deleteEntryValue(entry *gokeepasslib.Entry, key string) bool {
	if standardEntryKeys[key] {
		// Clear standard key instead of removing element
		setEntryValue(entry, key, "", key == "Password")
		return true
	}
	idx := entry.GetIndex(key)
	if idx < 0 {
		return false
	}
	entry.Values = append(entry.Values[:idx], entry.Values[idx+1:]...)
	return true
}

func entryToSummary(loc locatedEntry) EntrySummary {
	e := loc.entry
	var customKeys []string
	annotations := map[string]string{}
	for _, vd := range e.Values {
		if standardEntryKeys[vd.Key] {
			continue
		}
		customKeys = append(customKeys, vd.Key)
		if strings.HasPrefix(vd.Key, "mcp.") && !vd.Value.Protected.Bool && vd.Value.Content != "" {
			annotations[vd.Key] = vd.Value.Content
		}
	}
	for _, cd := range e.CustomData {
		if strings.HasPrefix(cd.Key, "mcp.") && cd.Value != "" {
			if _, exists := annotations[cd.Key]; !exists {
				annotations[cd.Key] = cd.Value
			}
		}
	}
	sort.Strings(customKeys)
	if len(annotations) == 0 {
		annotations = nil
	}

	expires := e.Times.Expires.Bool
	var expiresAt string
	expired := false
	if expires && e.Times.ExpiryTime != nil && !e.Times.ExpiryTime.Time.IsZero() {
		expiresAt = formatTimeWrapper(e.Times.ExpiryTime)
		expired = time.Now().UTC().After(e.Times.ExpiryTime.Time)
	}

	return EntrySummary{
		UUID:          UUIDToString(e.UUID),
		Path:          loc.fullPath,
		GroupPath:     loc.groupPath,
		Title:         e.GetTitle(),
		Kind:          InferEntryKind(e, loc.groupPath),
		Username:      e.GetContent("UserName"),
		URL:           e.GetContent("URL"),
		Tags:          ParseTags(e.Tags),
		HasPassword:   e.GetPassword() != "",
		HasOTP:        EntryHasOTP(e),
		HasNotes:      strings.TrimSpace(e.GetContent("Notes")) != "",
		AttachmentCnt: len(e.Binaries),
		CustomKeys:    customKeys,
		Annotations:   annotations,
		Expires:       expires,
		ExpiresAt:     expiresAt,
		Expired:       expired,
		InRecycleBin:  loc.inRecycleBin,
		CreatedAt:     formatTimeWrapper(e.Times.CreationTime),
		ModifiedAt:    formatTimeWrapper(e.Times.LastModificationTime),
	}
}

func entryToDetail(loc locatedEntry, includeSecrets bool, includeHistory bool) EntryDetail {
	e := loc.entry
	rawPw := e.GetPassword()
	pwOut := rawPw
	if !includeSecrets && rawPw != "" {
		pwOut = "[REDACTED]"
	}

	var customFields []CustomFieldMeta
	customMapForLint := map[string]string{}
	for _, vd := range e.Values {
		if standardEntryKeys[vd.Key] {
			continue
		}
		customMapForLint[vd.Key] = vd.Value.Content
		val := vd.Value.Content
		if vd.Value.Protected.Bool && !includeSecrets && val != "" {
			val = "[REDACTED]"
		}
		customFields = append(customFields, CustomFieldMeta{
			Key:       vd.Key,
			Protected: vd.Value.Protected.Bool,
			Value:     val,
		})
	}
	sort.Slice(customFields, func(i, j int) bool {
		return customFields[i].Key < customFields[j].Key
	})
	if customFields == nil {
		customFields = []CustomFieldMeta{}
	}

	var customData map[string]string
	if len(e.CustomData) > 0 {
		customData = make(map[string]string, len(e.CustomData))
		for _, cd := range e.CustomData {
			customData[cd.Key] = cd.Value
			if _, ok := customMapForLint[cd.Key]; !ok {
				customMapForLint[cd.Key] = cd.Value
			}
		}
	}

	var attachments []AttachmentMeta
	for _, br := range e.Binaries {
		am := AttachmentMeta{
			Name:     br.Name,
			ID:       br.Value.ID,
			MimeHint: guessMimeFromFilename(br.Name),
		}
		if bin := loc.db.FindBinary(br.Value.ID); bin != nil {
			if raw, err := bin.GetContentBytes(); err == nil {
				am.SizeBytes = len(raw)
				sum := sha256.Sum256(raw)
				am.SHA256 = hex.EncodeToString(sum[:])
				am.IsUTF8 = utf8.Valid(raw)
			}
		}
		attachments = append(attachments, am)
	}

	hasOTP := EntryHasOTP(e)
	var otpIssuer, otpAccount string
	if hasOTP {
		if cfg, err := ExtractOTPConfig(e); err == nil && cfg != nil {
			otpIssuer = cfg.Issuer
			otpAccount = cfg.Account
		}
	}

	expires := e.Times.Expires.Bool
	var expiresAt string
	expired := false
	if expires && e.Times.ExpiryTime != nil && !e.Times.ExpiryTime.Time.IsZero() {
		expiresAt = formatTimeWrapper(e.Times.ExpiryTime)
		expired = time.Now().UTC().After(e.Times.ExpiryTime.Time)
	}

	var rawHist []gokeepasslib.Entry
	for _, h := range e.Histories {
		rawHist = append(rawHist, h.Entries...)
	}
	histCount := len(rawHist)
	var histOut []HistorySummary
	if includeHistory && histCount > 0 {
		// Index 0 = most recent snapshot (reverse chronological)
		for i := histCount - 1; i >= 0; i-- {
			he := rawHist[i]
			histOut = append(histOut, HistorySummary{
				Index:      histCount - 1 - i,
				Title:      he.GetTitle(),
				Username:   he.GetContent("UserName"),
				ModifiedAt: formatTimeWrapper(he.Times.LastModificationTime),
			})
		}
	}

	kind := InferEntryKind(e, loc.groupPath)
	tags := ParseTags(e.Tags)
	if tags == nil {
		tags = []string{}
	}

	var warnings []string
	if !loc.inRecycleBin {
		warnings = guidelines.ValidateEntryConventions(
			loc.groupPath,
			e.GetTitle(),
			kind,
			e.GetContent("UserName"),
			e.GetContent("URL"),
			expires,
			customMapForLint,
		)
	}

	return EntryDetail{
		UUID:            UUIDToString(e.UUID),
		Path:            loc.fullPath,
		GroupUUID:       UUIDToString(loc.group.UUID),
		GroupPath:       loc.groupPath,
		Title:           e.GetTitle(),
		Kind:            kind,
		Username:        e.GetContent("UserName"),
		Password:        pwOut,
		HasPassword:     rawPw != "",
		URL:             e.GetContent("URL"),
		Notes:           e.GetContent("Notes"),
		Tags:            tags,
		CustomFields:    customFields,
		CustomData:      customData,
		Attachments:     attachments,
		HasOTP:          hasOTP,
		OTPIssuer:       otpIssuer,
		OTPAccount:      otpAccount,
		ForegroundColor: e.ForegroundColor,
		BackgroundColor: e.BackgroundColor,
		Expires:         expires,
		ExpiresAt:       expiresAt,
		Expired:         expired,
		InRecycleBin:    loc.inRecycleBin,
		CreatedAt:       formatTimeWrapper(e.Times.CreationTime),
		ModifiedAt:      formatTimeWrapper(e.Times.LastModificationTime),
		HistoryCount:    histCount,
		History:         histOut,
		Warnings:        warnings,
	}
}

func guessMimeFromFilename(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".pem"), strings.HasSuffix(lower, ".crt"), strings.HasSuffix(lower, ".key"):
		return "application/x-pem-file"
	case strings.HasSuffix(lower, ".pub"), strings.HasSuffix(lower, ".txt"), strings.HasSuffix(lower, ".md"), strings.HasSuffix(lower, ".conf"), strings.HasSuffix(lower, ".env"):
		return "text/plain"
	case strings.HasSuffix(lower, ".json"):
		return "application/json"
	case strings.HasSuffix(lower, ".pdf"):
		return "application/pdf"
	default:
		return "application/octet-stream"
	}
}

func extractDomainHost(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "https://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return strings.ToLower(rawURL)
	}
	return strings.ToLower(strings.TrimPrefix(u.Hostname(), "www."))
}

// UpsertMarkdownSection updates or appends a "## <section>" block inside markdown notes cleanly.
func UpsertMarkdownSection(existingNotes, sectionTitle, sectionBody string) string {
	cleanTitle := strings.TrimSpace(strings.TrimLeft(sectionTitle, "#"))
	headerLine := "## " + cleanTitle
	trimmedBody := strings.TrimSpace(sectionBody)
	replacementBlock := headerLine + "\n" + trimmedBody

	if strings.TrimSpace(existingNotes) == "" {
		return replacementBlock
	}

	lines := strings.Split(strings.ReplaceAll(existingNotes, "\r\n", "\n"), "\n")
	startIdx := -1
	endIdx := len(lines)
	for i, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if startIdx < 0 {
			if strings.EqualFold(trimmed, headerLine) {
				startIdx = i
			}
		} else if strings.HasPrefix(trimmed, "## ") {
			endIdx = i
			break
		}
	}

	if startIdx < 0 {
		return strings.TrimRight(existingNotes, "\n") + "\n\n" + replacementBlock
	}

	var out []string
	out = append(out, lines[:startIdx]...)
	out = append(out, replacementBlock)
	if endIdx < len(lines) {
		out = append(out, "")
		out = append(out, lines[endIdx:]...)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}
