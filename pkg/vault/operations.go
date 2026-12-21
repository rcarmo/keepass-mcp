package vault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rcarmo/keepass-mcp/pkg/guidelines"
	"github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

// Overview returns high-level non-sensitive statistics and metadata for the vault.
func (m *Manager) Overview(ctx context.Context) (*VaultOverview, error) {
	var out VaultOverview
	err := m.Read(ctx, func(db *gokeepasslib.Database) error {
		out.DatabaseName = db.Content.Meta.DatabaseName
		out.DatabaseDescription = db.Content.Meta.DatabaseDescription
		out.ReadOnly = m.cfg.ReadOnly
		out.RecycleBinEnabled = db.Content.Meta.RecycleBinEnabled.Bool
		out.KDBXVersion = detectKDBXVersion(db)
		out.Cipher = detectCipherName(db)
		out.TopNamespaces = make(map[string]int)
		out.TagCounts = make(map[string]int)

		var countGroups func(g *gokeepasslib.Group) int
		countGroups = func(g *gokeepasslib.Group) int {
			total := len(g.Groups)
			for i := range g.Groups {
				total += countGroups(&g.Groups[i])
			}
			return total
		}
		if len(db.Content.Root.Groups) > 0 {
			out.TotalGroups = countGroups(&db.Content.Root.Groups[0])
		}

		walkEntries(db, func(loc locatedEntry) bool {
			if loc.inRecycleBin {
				out.RecycleBinEntries++
				return true
			}
			out.TotalEntries++
			if EntryHasOTP(loc.entry) {
				out.OTPConfiguredCount++
			}
			if loc.entry.Times.Expires.Bool && loc.entry.Times.ExpiryTime != nil && time.Now().UTC().After(loc.entry.Times.ExpiryTime.Time) {
				out.ExpiredCount++
			}
			top, _, _ := strings.Cut(loc.groupPath, "/")
			if top == "" {
				top = "(root)"
			}
			out.TopNamespaces[top]++
			for _, t := range ParseTags(loc.entry.Tags) {
				out.TagCounts[t]++
			}
			return true
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func detectKDBXVersion(db *gokeepasslib.Database) string {
	if db.Header == nil {
		return "unknown"
	}
	if db.Header.IsKdbx41() {
		return "4.1"
	}
	if db.Header.IsKdbx4() {
		return "4.0"
	}
	return "3.1"
}

func detectCipherName(db *gokeepasslib.Database) string {
	if db.Header == nil || db.Header.FileHeaders == nil {
		return "unknown"
	}
	cid := db.Header.FileHeaders.CipherID
	switch {
	case bytes.Equal(cid, gokeepasslib.CipherChaCha20):
		return "ChaCha20"
	case bytes.Equal(cid, gokeepasslib.CipherTwoFish):
		return "Twofish"
	case bytes.Equal(cid, gokeepasslib.CipherAES):
		return "AES-256"
	default:
		return "unknown"
	}
}

// ListGroups returns the hierarchical folder tree starting at pathPrefix.
func (m *Manager) ListGroups(ctx context.Context, pathPrefix string, maxDepth int, includeRecycleBin bool) ([]GroupNode, error) {
	var out []GroupNode
	err := m.Read(ctx, func(db *gokeepasslib.Database) error {
		loc, err := findGroup(db, pathPrefix)
		if err != nil {
			return err
		}

		var buildNode func(g *gokeepasslib.Group, path string, depth int) (GroupNode, int)
		buildNode = func(g *gokeepasslib.Group, path string, depth int) (GroupNode, int) {
			rb := isRecycleBin(db, g)
			total := len(g.Entries)
			var children []GroupNode
			for i := range g.Groups {
				child := &g.Groups[i]
				if !includeRecycleBin && isRecycleBin(db, child) {
					continue
				}
				cPath := child.Name
				if path != "" {
					cPath = path + "/" + child.Name
				}
				cNode, cTotal := buildNode(child, cPath, depth+1)
				total += cTotal
				if maxDepth <= 0 || depth < maxDepth {
					children = append(children, cNode)
				}
			}
			return GroupNode{
				UUID:          UUIDToString(g.UUID),
				Name:          g.Name,
				Path:          path,
				Notes:         g.Notes,
				IsRecycleBin:  rb,
				EntryCount:    len(g.Entries),
				TotalEntries:  total,
				SubgroupCount: len(g.Groups),
				Children:      children,
			}, total
		}

		if loc.path == "" {
			for i := range loc.group.Groups {
				child := &loc.group.Groups[i]
				if !includeRecycleBin && isRecycleBin(db, child) {
					continue
				}
				node, _ := buildNode(child, child.Name, 1)
				out = append(out, node)
			}
		} else {
			node, _ := buildNode(loc.group, loc.path, 1)
			out = append(out, node)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = []GroupNode{}
	}
	return out, nil
}

// ManageGroupInput specifies a folder create/rename/move/annotate/delete operation.
type ManageGroupInput struct {
	Operation string `json:"operation"` // ensure, update, move, delete
	Path      string `json:"path"`
	NewPath   string `json:"new_path,omitempty"`
	Notes     *string `json:"notes,omitempty"`
	Permanent bool   `json:"permanent,omitempty"`
	DryRun    bool   `json:"dry_run,omitempty"`
}

// ManageGroup creates, updates, moves, or deletes a KeePass group.
func (m *Manager) ManageGroup(ctx context.Context, in ManageGroupInput) (*GroupNode, error) {
	op := strings.ToLower(strings.TrimSpace(in.Operation))
	if op == "" {
		op = "ensure"
	}
	normPath := NormalizePath(in.Path)
	if normPath == "" {
		return nil, fmt.Errorf("%w: group path is required", ErrNotFound)
	}

	var result GroupNode
	err := m.Write(ctx, in.DryRun, func(db *gokeepasslib.Database) error {
		switch op {
		case "ensure", "create":
			g := ensureGroupPath(db, normPath)
			if in.Notes != nil {
				g.Notes = *in.Notes
			}
			g.Times.LastModificationTime = nowTimeWrapper()
			result = GroupNode{
				UUID:          UUIDToString(g.UUID),
				Name:          g.Name,
				Path:          normPath,
				Notes:         g.Notes,
				EntryCount:    len(g.Entries),
				SubgroupCount: len(g.Groups),
			}
			return nil

		case "update":
			loc, err := findGroup(db, normPath)
			if err != nil {
				return err
			}
			if in.Notes != nil {
				loc.group.Notes = *in.Notes
			}
			if strings.TrimSpace(in.NewPath) != "" {
				parentPath, newName := SplitEntryPath(in.NewPath)
				if newName != "" {
					if parentPath == SplitGroupParent(loc.path) {
						loc.group.Name = newName
						loc.path = NormalizePath(in.NewPath)
					} else {
						if err := relocateGroup(db, loc, in.NewPath); err != nil {
							return err
						}
						loc.path = NormalizePath(in.NewPath)
					}
				}
			}
			loc.group.Times.LastModificationTime = nowTimeWrapper()
			result = GroupNode{
				UUID:          UUIDToString(loc.group.UUID),
				Name:          loc.group.Name,
				Path:          loc.path,
				Notes:         loc.group.Notes,
				EntryCount:    len(loc.group.Entries),
				SubgroupCount: len(loc.group.Groups),
			}
			return nil

		case "move":
			if strings.TrimSpace(in.NewPath) == "" {
				return errors.New("new_path is required for move operation")
			}
			loc, err := findGroup(db, normPath)
			if err != nil {
				return err
			}
			if err := relocateGroup(db, loc, in.NewPath); err != nil {
				return err
			}
			reLoc, err := findGroup(db, in.NewPath)
			if err != nil {
				return err
			}
			result = GroupNode{
				UUID:          UUIDToString(reLoc.group.UUID),
				Name:          reLoc.group.Name,
				Path:          reLoc.path,
				Notes:         reLoc.group.Notes,
				EntryCount:    len(reLoc.group.Entries),
				SubgroupCount: len(reLoc.group.Groups),
			}
			return nil

		case "delete":
			loc, err := findGroup(db, normPath)
			if err != nil {
				return err
			}
			if loc.parent == nil {
				return errors.New("cannot delete root group")
			}
			removed := *loc.group
			loc.parent.Groups = append(loc.parent.Groups[:loc.indexInPar], loc.parent.Groups[loc.indexInPar+1:]...)
			if !in.Permanent && !loc.inRecycleBin {
				rb := ensureRecycleBinGroup(db)
				removed.Times.LocationChanged = nowTimeWrapper()
				rb.Groups = append(rb.Groups, removed)
			}
			result = GroupNode{
				UUID: UUIDToString(removed.UUID),
				Name: removed.Name,
				Path: loc.path,
			}
			return nil

		default:
			return fmt.Errorf("unsupported group operation %q (expected ensure, update, move, or delete)", in.Operation)
		}
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

// SplitGroupParent returns the parent path of a normalized group path.
func SplitGroupParent(p string) string {
	parent, _ := SplitEntryPath(p)
	return parent
}

func relocateGroup(db *gokeepasslib.Database, loc *locatedGroup, newPath string) error {
	if loc.parent == nil {
		return errors.New("cannot move root group")
	}
	normDest := NormalizePath(newPath)
	if normDest == loc.path || strings.HasPrefix(normDest, loc.path+"/") {
		return errors.New("cannot move a group into itself")
	}
	parentPath, newName := SplitEntryPath(normDest)
	moving := *loc.group
	// Remove from old parent first, then resolve destination parent (slice pointers may shift!).
	loc.parent.Groups = append(loc.parent.Groups[:loc.indexInPar], loc.parent.Groups[loc.indexInPar+1:]...)
	destParent := ensureGroupPath(db, parentPath)
	moving.Name = newName
	moving.Times.LocationChanged = nowTimeWrapper()
	destParent.Groups = append(destParent.Groups, moving)
	return nil
}

// TagSummary describes a tag and sample paths using it.
type TagSummary struct {
	Tag          string   `json:"tag"`
	Count        int      `json:"count"`
	SamplePaths  []string `json:"sample_paths"`
}

// ListTags returns all tags used in active entries sorted by frequency then name.
func (m *Manager) ListTags(ctx context.Context) ([]TagSummary, error) {
	var out []TagSummary
	err := m.Read(ctx, func(db *gokeepasslib.Database) error {
		byTag := map[string]*TagSummary{}
		walkEntries(db, func(loc locatedEntry) bool {
			if loc.inRecycleBin {
				return true
			}
			for _, t := range ParseTags(loc.entry.Tags) {
				ts := byTag[t]
				if ts == nil {
					ts = &TagSummary{Tag: t}
					byTag[t] = ts
				}
				ts.Count++
				if len(ts.SamplePaths) < 3 {
					ts.SamplePaths = append(ts.SamplePaths, loc.fullPath)
				}
			}
			return true
		})
		for _, ts := range byTag {
			out = append(out, *ts)
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Count != out[j].Count {
				return out[i].Count > out[j].Count
			}
			return out[i].Tag < out[j].Tag
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = []TagSummary{}
	}
	return out, nil
}

// SearchQuery defines multi-criteria entry search filters.
type SearchQuery struct {
	Query             string   `json:"query,omitempty"`
	PathPrefix        string   `json:"path_prefix,omitempty"`
	Tags              []string `json:"tags,omitempty"`
	Kind              string   `json:"kind,omitempty"`
	URL               string   `json:"url,omitempty"`
	Username          string   `json:"username,omitempty"`
	HasOTP            *bool    `json:"has_otp,omitempty"`
	HasAttachments    *bool    `json:"has_attachments,omitempty"`
	Expired           string   `json:"expired,omitempty"` // exclude, include, only
	SearchNotes       bool     `json:"search_notes,omitempty"`
	IncludeRecycleBin bool     `json:"include_recycle_bin,omitempty"`
	Limit             int      `json:"limit,omitempty"`
}

// Search executes a ranked multi-criteria search without exposing secret field values.
func (m *Manager) Search(ctx context.Context, q SearchQuery) ([]EntrySummary, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	prefix := NormalizePath(q.PathPrefix)
	queryTokens := strings.Fields(strings.ToLower(strings.TrimSpace(q.Query)))
	targetDomain := extractDomainHost(q.URL)
	kindFilter := strings.ToLower(strings.TrimSpace(q.Kind))
	if kindFilter == "any" || kindFilter == "all" {
		kindFilter = ""
	}
	expiredMode := strings.ToLower(strings.TrimSpace(q.Expired))
	if expiredMode == "" {
		expiredMode = "include"
	}

	var wantedTags []string
	for _, t := range q.Tags {
		cleaned := strings.ToLower(strings.TrimSpace(t))
		if cleaned != "" {
			wantedTags = append(wantedTags, cleaned)
		}
	}

	var matches []EntrySummary
	err := m.Read(ctx, func(db *gokeepasslib.Database) error {
		walkEntries(db, func(loc locatedEntry) bool {
			if !q.IncludeRecycleBin && loc.inRecycleBin {
				return true
			}
			if prefix != "" && loc.groupPath != prefix && !strings.HasPrefix(loc.groupPath, prefix+"/") && loc.fullPath != prefix && !strings.HasPrefix(loc.fullPath, prefix+"/") {
				return true
			}

			sum := entryToSummary(loc)
			if kindFilter != "" && sum.Kind != kindFilter {
				return true
			}
			if q.HasOTP != nil && sum.HasOTP != *q.HasOTP {
				return true
			}
			if q.HasAttachments != nil && (sum.AttachmentCnt > 0) != *q.HasAttachments {
				return true
			}
			switch expiredMode {
			case "exclude":
				if sum.Expired {
					return true
				}
			case "only":
				if !sum.Expired {
					return true
				}
			}

			if len(wantedTags) > 0 {
				for _, wt := range wantedTags {
					if !slices.Contains(sum.Tags, wt) {
						return true
					}
				}
			}

			if q.Username != "" && !strings.Contains(strings.ToLower(sum.Username), strings.ToLower(strings.TrimSpace(q.Username))) {
				return true
			}

			score := 10
			if targetDomain != "" {
				entryDom := extractDomainHost(sum.URL)
				pathLower := strings.ToLower(sum.Path)
				if entryDom == targetDomain {
					score += 50
				} else if entryDom != "" && (strings.HasSuffix(entryDom, "."+targetDomain) || strings.HasSuffix(targetDomain, "."+entryDom)) {
					score += 35
				} else if strings.Contains(pathLower, targetDomain) {
					score += 30
				} else {
					return true
				}
			}

			if len(queryTokens) > 0 {
				titleLower := strings.ToLower(sum.Title)
				pathLower := strings.ToLower(sum.Path)
				userLower := strings.ToLower(sum.Username)
				urlLower := strings.ToLower(sum.URL)
				tagsJoined := strings.Join(sum.Tags, " ")
				customJoined := strings.ToLower(strings.Join(sum.CustomKeys, " "))
				var notesLower string
				if q.SearchNotes {
					notesLower = strings.ToLower(loc.entry.GetContent("Notes"))
				}

				for _, tok := range queryTokens {
					tokScore := 0
					if titleLower == tok || pathLower == tok {
						tokScore += 60
					} else if strings.Contains(titleLower, tok) {
						tokScore += 35
					}
					if strings.Contains(pathLower, tok) {
						tokScore += 25
					}
					if strings.Contains(userLower, tok) {
						tokScore += 20
					}
					if strings.Contains(urlLower, tok) {
						tokScore += 20
					}
					if strings.Contains(tagsJoined, tok) {
						tokScore += 15
					}
					if strings.Contains(customJoined, tok) {
						tokScore += 10
					}
					if q.SearchNotes && strings.Contains(notesLower, tok) {
						tokScore += 8
					}
					if tokScore == 0 {
						return true
					}
					score += tokScore
				}
			}

			sum.Score = score
			matches = append(matches, sum)
			return true
		})
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(matches, func(i, j int) bool {
		if matches[i].Score != matches[j].Score {
			return matches[i].Score > matches[j].Score
		}
		return matches[i].Path < matches[j].Path
	})
	if len(matches) > limit {
		matches = matches[:limit]
	}
	if matches == nil {
		matches = []EntrySummary{}
	}
	return matches, nil
}

// GetEntry returns full entry details (with secrets redacted unless includeSecrets is true).
func (m *Manager) GetEntry(ctx context.Context, target string, includeSecrets, includeHistory bool) (*EntryDetail, error) {
	var out EntryDetail
	err := m.Read(ctx, func(db *gokeepasslib.Database) error {
		loc, err := resolveTargetEntry(db, target)
		if err != nil {
			return err
		}
		out = entryToDetail(*loc, includeSecrets, includeHistory)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// SecretValueResult holds a targeted single-field retrieval result.
type SecretValueResult struct {
	UUID         string `json:"uuid"`
	Path         string `json:"path"`
	Field        string `json:"field"`
	Value        string `json:"value"`
	Protected    bool   `json:"protected"`
	HistoryIndex *int   `json:"history_index,omitempty"`
}

// GetSecret retrieves a single field from an entry (or from one of its historical snapshots).
func (m *Manager) GetSecret(ctx context.Context, target, field string, historyIndex *int) (*SecretValueResult, error) {
	reqField := strings.TrimSpace(field)
	if reqField == "" {
		reqField = "Password"
	}

	var out SecretValueResult
	err := m.Read(ctx, func(db *gokeepasslib.Database) error {
		loc, err := resolveTargetEntry(db, target)
		if err != nil {
			return err
		}

		e := loc.entry
		if historyIndex != nil {
			var allHist []gokeepasslib.Entry
			for _, h := range e.Histories {
				allHist = append(allHist, h.Entries...)
			}
			idx := *historyIndex
			if idx < 0 || idx >= len(allHist) {
				return fmt.Errorf("%w: history_index %d out of range (entry has %d history snapshots)", ErrNotFound, idx, len(allHist))
			}
			// Index 0 = most recent snapshot
			picked := allHist[len(allHist)-1-idx]
			e = &picked
		}

		canonicalKey := resolveEntryFieldName(e, reqField)
		if canonicalKey == "" {
			return fmt.Errorf("%w: field %q does not exist on entry %q", ErrNotFound, field, loc.fullPath)
		}
		vd := e.Get(canonicalKey)
		val := ""
		prot := false
		if vd != nil {
			val = vd.Value.Content
			prot = vd.Value.Protected.Bool
		}
		out = SecretValueResult{
			UUID:         UUIDToString(loc.entry.UUID),
			Path:         loc.fullPath,
			Field:        canonicalKey,
			Value:        val,
			Protected:    prot,
			HistoryIndex: historyIndex,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func resolveEntryFieldName(e *gokeepasslib.Entry, requested string) string {
	// Exact match first
	if e.Get(requested) != nil {
		return requested
	}
	// Standard aliases
	switch strings.ToLower(requested) {
	case "password", "pass", "secret":
		if e.Get("Password") != nil {
			return "Password"
		}
	case "username", "user", "login":
		if e.Get("UserName") != nil {
			return "UserName"
		}
	case "url", "uri":
		if e.Get("URL") != nil {
			return "URL"
		}
	case "notes", "note":
		if e.Get("Notes") != nil {
			return "Notes"
		}
	case "title":
		if e.Get("Title") != nil {
			return "Title"
		}
	case "token", "api_key", "bearer":
		// For service tokens stored in Password, allow 'token' alias if no custom 'token' field exists!
		for _, k := range []string{"token", "api_key", "Password"} {
			if e.Get(k) != nil && e.GetContent(k) != "" {
				return k
			}
		}
	}
	// Case-insensitive custom field lookup
	for _, vd := range e.Values {
		if strings.EqualFold(vd.Key, requested) {
			return vd.Key
		}
	}
	return ""
}

// GetOTP computes the live TOTP code for target at now.
func (m *Manager) GetOTP(ctx context.Context, target string, includeSeed bool, now time.Time) (*OTPCodeResult, error) {
	var out OTPCodeResult
	err := m.Read(ctx, func(db *gokeepasslib.Database) error {
		loc, err := resolveTargetEntry(db, target)
		if err != nil {
			return err
		}
		cfg, err := ExtractOTPConfig(loc.entry)
		if err != nil {
			return err
		}
		if cfg == nil {
			return fmt.Errorf("%w: entry %q does not have OTP/TOTP configured", ErrNotFound, loc.fullPath)
		}

		issuer := cfg.Issuer
		if issuer == "" {
			issuer = extractDomainHost(loc.entry.GetContent("URL"))
			if issuer == "" {
				issuer = loc.entry.GetTitle()
			}
		}
		account := cfg.Account
		if account == "" {
			account = loc.entry.GetContent("UserName")
			if account == "" {
				account = loc.entry.GetTitle()
			}
		}

		code, rem, issuedAt, expiresAt, err := ComputeTOTP(cfg, now)
		if err != nil {
			return err
		}

		out = OTPCodeResult{
			UUID:             UUIDToString(loc.entry.UUID),
			Path:             loc.fullPath,
			Code:             code,
			Digits:           cfg.Digits,
			Period:           cfg.Period,
			RemainingSeconds: rem,
			Algorithm:        cfg.Algorithm,
			Issuer:           issuer,
			Account:          account,
			IssuedAt:         issuedAt.Format(time.RFC3339),
			ExpiresAt:        expiresAt.Format(time.RFC3339),
		}
		if includeSeed {
			uri := cfg.RawURI
			if uri == "" {
				built, _, bErr := BuildOTPAuthURI(cfg.SecretB32, issuer, account, cfg.Digits, cfg.Period, cfg.Algorithm)
				if bErr == nil {
					uri = built
				}
			}
			out.OTPAuthURI = uri
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ConfigureOTPInput specifies parameters for attaching or removing TOTP on an entry.
type ConfigureOTPInput struct {
	Target        string `json:"target"`
	Secret        string `json:"secret,omitempty"` // Base32 seed or otpauth://totp/... URI
	Issuer        string `json:"issuer,omitempty"`
	Account       string `json:"account,omitempty"`
	Digits        int    `json:"digits,omitempty"`
	Period        int    `json:"period,omitempty"`
	Algorithm     string `json:"algorithm,omitempty"`
	Remove        bool   `json:"remove,omitempty"`
	RecoveryCodes string `json:"recovery_codes,omitempty"`
	DryRun        bool   `json:"dry_run,omitempty"`
}

// ConfigureOTP sets, updates, or removes TOTP configuration on an entry and verifies live code generation.
func (m *Manager) ConfigureOTP(ctx context.Context, in ConfigureOTPInput) (*OTPCodeResult, error) {
	var res OTPCodeResult
	err := m.Write(ctx, in.DryRun, func(db *gokeepasslib.Database) error {
		loc, err := resolveTargetEntry(db, in.Target)
		if err != nil {
			return err
		}
		maxHist := int(db.Content.Meta.HistoryMaxItems)
		PushEntryHistory(loc.entry, maxHist)

		if in.Remove {
			for _, k := range []string{
				"otp", "OTP", "totp", "TOTP",
				"TimeOtp-Secret-Base32", "TimeOtp-Secret-Hex", "TimeOtp-Secret-UTF8",
				"TimeOtp-Length", "TimeOtp-Period", "TimeOtp-Algorithm",
				"TOTP Seed", "TOTP Settings",
			} {
				deleteEntryValue(loc.entry, k)
			}
			tags := slices.DeleteFunc(ParseTags(loc.entry.Tags), func(t string) bool { return t == "otp" })
			loc.entry.Tags = FormatTags(tags)
			loc.entry.Times.LastModificationTime = nowTimeWrapper()
			res = OTPCodeResult{
				UUID: UUIDToString(loc.entry.UUID),
				Path: loc.fullPath,
			}
			return nil
		}

		issuer := strings.TrimSpace(in.Issuer)
		if issuer == "" {
			issuer = extractDomainHost(loc.entry.GetContent("URL"))
			if issuer == "" {
				issuer = loc.entry.GetTitle()
			}
		}
		account := strings.TrimSpace(in.Account)
		if account == "" {
			account = loc.entry.GetContent("UserName")
			if account == "" {
				account = loc.entry.GetTitle()
			}
		}

		uri, cfg, err := BuildOTPAuthURI(in.Secret, issuer, account, in.Digits, in.Period, in.Algorithm)
		if err != nil {
			return err
		}

		code, rem, issuedAt, expiresAt, err := ComputeTOTP(cfg, time.Now())
		if err != nil {
			return err
		}

		setEntryValue(loc.entry, "otp", uri, true)
		if strings.TrimSpace(in.RecoveryCodes) != "" {
			setEntryValue(loc.entry, "recovery_codes", strings.TrimSpace(in.RecoveryCodes), true)
		}
		tags := ParseTags(loc.entry.Tags)
		if !slices.Contains(tags, "otp") {
			tags = append(tags, "otp")
			loc.entry.Tags = FormatTags(tags)
		}
		loc.entry.Times.LastModificationTime = nowTimeWrapper()

		res = OTPCodeResult{
			UUID:             UUIDToString(loc.entry.UUID),
			Path:             loc.fullPath,
			Code:             code,
			Digits:           cfg.Digits,
			Period:           cfg.Period,
			RemainingSeconds: rem,
			Algorithm:        cfg.Algorithm,
			Issuer:           cfg.Issuer,
			Account:          cfg.Account,
			IssuedAt:         issuedAt.Format(time.RFC3339),
			ExpiresAt:        expiresAt.Format(time.RFC3339),
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &res, nil
}

// UpsertEntryInput defines fields for creating or updating an entry.
type UpsertEntryInput struct {
	UUID             string            `json:"uuid,omitempty"`
	Path             string            `json:"path,omitempty"`
	Title            *string           `json:"title,omitempty"`
	Kind             string            `json:"kind,omitempty"`
	Username         *string           `json:"username,omitempty"`
	Password         *string           `json:"password,omitempty"`
	GeneratePassword bool              `json:"generate_password,omitempty"`
	Generator        *GenerateOptions  `json:"generator,omitempty"`
	URL              *string           `json:"url,omitempty"`
	Notes            *string           `json:"notes,omitempty"`
	Tags             []string          `json:"tags,omitempty"`
	ReplaceTags      bool              `json:"replace_tags,omitempty"`
	ExpiresAt        *string           `json:"expires_at,omitempty"` // RFC3339, YYYY-MM-DD, or "never"/""
	OTPSecret        *string           `json:"otp_secret,omitempty"` // Base32 or otpauth:// (empty string removes OTP)
	Fields           map[string]string `json:"fields,omitempty"`
	ProtectedFields  []string          `json:"protected_fields,omitempty"`
	DeleteFields     []string          `json:"delete_fields,omitempty"`
	Mode             string            `json:"mode,omitempty"` // upsert, create_only, update_only, strict, dry_run
	CreateGroups     *bool             `json:"create_groups,omitempty"`
}

// UpsertEntryResult summarizes a create or update operation.
type UpsertEntryResult struct {
	Created  bool        `json:"created"`
	DryRun   bool        `json:"dry_run,omitempty"`
	Entry    EntryDetail `json:"entry"`
	Warnings []string    `json:"warnings,omitempty"`
}

// UpsertEntry creates or updates an entry with automatic history snapshotting, CSPRNG secret generation,
// protected field heuristics, and namespace convention validation.
func (m *Manager) UpsertEntry(ctx context.Context, in UpsertEntryInput) (*UpsertEntryResult, error) {
	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	if mode == "" {
		mode = "upsert"
	}
	switch mode {
	case "upsert", "create_only", "update_only", "strict", "dry_run":
	default:
		return nil, fmt.Errorf("invalid mode %q (expected upsert, create_only, update_only, strict, or dry_run)", in.Mode)
	}
	dryRun := mode == "dry_run"
	createGroups := in.CreateGroups == nil || *in.CreateGroups

	var out UpsertEntryResult
	err := m.Write(ctx, dryRun, func(db *gokeepasslib.Database) error {
		var existing *locatedEntry
		if strings.TrimSpace(in.UUID) != "" {
			loc, err := resolveTargetEntry(db, in.UUID)
			if err != nil {
				if mode == "update_only" || !errors.Is(err, ErrNotFound) {
					return err
				}
			} else {
				existing = loc
			}
		}
		if existing == nil && strings.TrimSpace(in.Path) != "" {
			loc, err := resolveTargetEntry(db, in.Path)
			if err == nil {
				existing = loc
			} else if !errors.Is(err, ErrNotFound) {
				return err
			}
		}

		if existing != nil && mode == "create_only" {
			return fmt.Errorf("%w: entry already exists at %q (uuid %s)", ErrConflict, existing.fullPath, UUIDToString(existing.entry.UUID))
		}
		if existing == nil && mode == "update_only" {
			return fmt.Errorf("%w: target entry does not exist", ErrNotFound)
		}

		var generatedPw *string
		if in.GeneratePassword {
			genOpts := GenerateOptions{Kind: "password", Length: 24}
			if in.Generator != nil {
				genOpts = *in.Generator
			}
			gen, err := GenerateSecret(genOpts)
			if err != nil {
				return err
			}
			generatedPw = &gen.Value
		}

		var targetEntry *gokeepasslib.Entry
		var targetGroup *gokeepasslib.Group
		var groupPath string
		created := false

		if existing != nil {
			maxHist := int(db.Content.Meta.HistoryMaxItems)
			PushEntryHistory(existing.entry, maxHist)
			targetEntry = existing.entry
			targetGroup = existing.group
			groupPath = existing.groupPath

			// Handle path/group move if Path was supplied and differs from existing.fullPath!
			if strings.TrimSpace(in.Path) != "" && NormalizePath(in.Path) != existing.fullPath {
				newGrpPath, newTitle := SplitEntryPath(in.Path)
				if newTitle != "" && in.Title == nil {
					in.Title = &newTitle
				}
				if newGrpPath != existing.groupPath {
					if !createGroups {
						if _, err := findGroup(db, newGrpPath); err != nil {
							return err
						}
					}
					movedCopy := *existing.entry
					existing.group.Entries = append(existing.group.Entries[:existing.entryIndex], existing.group.Entries[existing.entryIndex+1:]...)
					destGrp := ensureGroupPath(db, newGrpPath)
					movedCopy.Times.LocationChanged = nowTimeWrapper()
					destGrp.Entries = append(destGrp.Entries, movedCopy)
					targetGroup = destGrp
					targetEntry = &destGrp.Entries[len(destGrp.Entries)-1]
					groupPath = newGrpPath
				}
			}
		} else {
			created = true
			grpPath, derivedTitle := SplitEntryPath(in.Path)
			if in.Title != nil && strings.TrimSpace(*in.Title) != "" {
				derivedTitle = strings.TrimSpace(*in.Title)
			}
			if derivedTitle == "" {
				return errors.New("path or title is required when creating a new entry")
			}
			if !createGroups && grpPath != "" {
				locG, err := findGroup(db, grpPath)
				if err != nil {
					return err
				}
				targetGroup = locG.group
			} else {
				targetGroup = ensureGroupPath(db, grpPath)
			}
			groupPath = grpPath

			ne := gokeepasslib.NewEntry()
			nowTW := nowTimeWrapper()
			ne.Times.CreationTime = nowTW
			ne.Times.LastModificationTime = nowTW
			ne.Times.LastAccessTime = nowTW
			setEntryValue(&ne, "Title", derivedTitle, false)
			setEntryValue(&ne, "UserName", "", false)
			setEntryValue(&ne, "Password", "", true)
			setEntryValue(&ne, "URL", "", false)
			setEntryValue(&ne, "Notes", "", false)

			targetGroup.Entries = append(targetGroup.Entries, ne)
			targetEntry = &targetGroup.Entries[len(targetGroup.Entries)-1]
		}

		if in.Title != nil && strings.TrimSpace(*in.Title) != "" {
			setEntryValue(targetEntry, "Title", strings.TrimSpace(*in.Title), false)
		}
		if in.Username != nil {
			setEntryValue(targetEntry, "UserName", *in.Username, false)
		}
		if generatedPw != nil {
			setEntryValue(targetEntry, "Password", *generatedPw, true)
		} else if in.Password != nil {
			setEntryValue(targetEntry, "Password", *in.Password, true)
		}
		if in.URL != nil {
			setEntryValue(targetEntry, "URL", strings.TrimSpace(*in.URL), false)
		}
		if in.Notes != nil {
			setEntryValue(targetEntry, "Notes", *in.Notes, false)
		}

		if strings.TrimSpace(in.Kind) != "" {
			setEntryValue(targetEntry, "mcp.kind", strings.ToLower(strings.TrimSpace(in.Kind)), false)
		}

		if in.ExpiresAt != nil {
			expRaw := strings.TrimSpace(*in.ExpiresAt)
			if expRaw == "" || strings.EqualFold(expRaw, "never") || strings.EqualFold(expRaw, "none") {
				targetEntry.Times.Expires = w.NewBoolWrapper(false)
			} else {
				parsedTime, err := parseFlexibleTime(expRaw)
				if err != nil {
					return fmt.Errorf("invalid expires_at %q (expected RFC3339, YYYY-MM-DD, or 'never'): %w", expRaw, err)
				}
				tw := w.Now()
				tw.Time = parsedTime.UTC()
				targetEntry.Times.Expires = w.NewBoolWrapper(true)
				targetEntry.Times.ExpiryTime = &tw
			}
		}

		for _, delK := range in.DeleteFields {
			deleteEntryValue(targetEntry, delK)
		}

		explicitProt := make(map[string]bool, len(in.ProtectedFields))
		for _, pk := range in.ProtectedFields {
			explicitProt[pk] = true
		}
		for k, v := range in.Fields {
			trimmedK := strings.TrimSpace(k)
			if trimmedK == "" || standardEntryKeys[trimmedK] {
				continue
			}
			prot := explicitProt[trimmedK] || ShouldProtectFieldKey(trimmedK)
			if existingVD := targetEntry.Get(trimmedK); existingVD != nil && existingVD.Value.Protected.Bool && !strings.HasPrefix(strings.ToLower(trimmedK), "mcp.") {
				prot = true
			}
			setEntryValue(targetEntry, trimmedK, v, prot)
		}
		for _, pk := range in.ProtectedFields {
			if vd := targetEntry.Get(pk); vd != nil {
				vd.Value.Protected = w.NewBoolWrapper(true)
			}
		}

		if in.OTPSecret != nil {
			otpVal := strings.TrimSpace(*in.OTPSecret)
			if otpVal == "" {
				deleteEntryValue(targetEntry, "otp")
			} else {
				issuer := extractDomainHost(targetEntry.GetContent("URL"))
				if issuer == "" {
					issuer = targetEntry.GetTitle()
				}
				acct := targetEntry.GetContent("UserName")
				if acct == "" {
					acct = targetEntry.GetTitle()
				}
				uri, _, err := BuildOTPAuthURI(otpVal, issuer, acct, 6, 30, "SHA1")
				if err != nil {
					return err
				}
				setEntryValue(targetEntry, "otp", uri, true)
				in.Tags = append(in.Tags, "otp")
			}
		}

		if in.ReplaceTags {
			targetEntry.Tags = FormatTags(in.Tags)
		} else if len(in.Tags) > 0 {
			merged := append(ParseTags(targetEntry.Tags), in.Tags...)
			targetEntry.Tags = FormatTags(merged)
		}

		targetEntry.Times.LastModificationTime = nowTimeWrapper()

		title := targetEntry.GetTitle()
		fullPath := title
		if groupPath != "" {
			fullPath = groupPath + "/" + title
		}
		locOut := locatedEntry{
			db:           db,
			group:        targetGroup,
			entry:        targetEntry,
			groupPath:    groupPath,
			fullPath:     fullPath,
			inRecycleBin: isRecycleBin(db, targetGroup),
		}
		detail := entryToDetail(locOut, false, false)

		if mode == "strict" && len(detail.Warnings) > 0 {
			return fmt.Errorf("strict convention check failed: %s", strings.Join(detail.Warnings, "; "))
		}

		out = UpsertEntryResult{
			Created:  created,
			DryRun:   dryRun,
			Entry:    detail,
			Warnings: detail.Warnings,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// RotateSecretInput configures targeted secret rotation with history preservation.
type RotateSecretInput struct {
	Target       string           `json:"target"`
	Field        string           `json:"field,omitempty"` // default "Password"
	NewValue     *string          `json:"new_value,omitempty"`
	Generate     bool             `json:"generate,omitempty"`
	Generator    *GenerateOptions `json:"generator,omitempty"`
	ExpiresAt    *string          `json:"expires_at,omitempty"`
	RotationNote string           `json:"rotation_note,omitempty"`
	DryRun       bool             `json:"dry_run,omitempty"`
}

// RotateSecretResult summarizes a credential rotation without echoing the secret unless asked separately.
type RotateSecretResult struct {
	UUID          string   `json:"uuid"`
	Path          string   `json:"path"`
	RotatedField  string   `json:"rotated_field"`
	LastRotatedAt string   `json:"last_rotated_at"`
	HistoryCount  int      `json:"history_count"`
	DryRun        bool     `json:"dry_run,omitempty"`
	EntropyBits   float64  `json:"entropy_bits,omitempty"`
	Warnings      []string `json:"warnings,omitempty"`
}

// RotateSecret snapshots the entry into KeePass History, updates or generates the rotated secret,
// and records mcp.last_rotated_at.
func (m *Manager) RotateSecret(ctx context.Context, in RotateSecretInput) (*RotateSecretResult, error) {
	field := strings.TrimSpace(in.Field)
	if field == "" {
		field = "Password"
	}
	if !in.Generate && in.NewValue == nil {
		return nil, errors.New("either generate=true or new_value must be supplied to rotate a secret")
	}

	var out RotateSecretResult
	err := m.Write(ctx, in.DryRun, func(db *gokeepasslib.Database) error {
		loc, err := resolveTargetEntry(db, in.Target)
		if err != nil {
			return err
		}

		var nextSecret string
		var entropy float64
		if in.Generate {
			opts := GenerateOptions{Kind: "password", Length: 24}
			if in.Generator != nil {
				opts = *in.Generator
			}
			gen, err := GenerateSecret(opts)
			if err != nil {
				return err
			}
			nextSecret = gen.Value
			entropy = gen.EntropyBits
		} else {
			nextSecret = *in.NewValue
		}

		maxHist := int(db.Content.Meta.HistoryMaxItems)
		PushEntryHistory(loc.entry, maxHist)

		resolvedField := resolveEntryFieldName(loc.entry, field)
		if resolvedField == "" {
			resolvedField = field
		}
		setEntryValue(loc.entry, resolvedField, nextSecret, true)

		rotatedAt := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
		setEntryValue(loc.entry, "mcp.last_rotated_at", rotatedAt, false)

		if in.ExpiresAt != nil && strings.TrimSpace(*in.ExpiresAt) != "" {
			if strings.EqualFold(strings.TrimSpace(*in.ExpiresAt), "never") {
				loc.entry.Times.Expires = w.NewBoolWrapper(false)
			} else {
				pt, err := parseFlexibleTime(*in.ExpiresAt)
				if err != nil {
					return fmt.Errorf("invalid expires_at: %w", err)
				}
				tw := w.Now()
				tw.Time = pt.UTC()
				loc.entry.Times.Expires = w.NewBoolWrapper(true)
				loc.entry.Times.ExpiryTime = &tw
			}
		}

		if strings.TrimSpace(in.RotationNote) != "" {
			existingNotes := loc.entry.GetContent("Notes")
			stamp := fmt.Sprintf("- %s: Rotated `%s` — %s", rotatedAt, resolvedField, strings.TrimSpace(in.RotationNote))
			// Append under ## Rotation Log
			updated := appendBulletToSection(existingNotes, "Rotation Log", stamp)
			setEntryValue(loc.entry, "Notes", updated, false)
		}

		loc.entry.Times.LastModificationTime = nowTimeWrapper()
		detail := entryToDetail(*loc, false, false)

		out = RotateSecretResult{
			UUID:          detail.UUID,
			Path:          detail.Path,
			RotatedField:  resolvedField,
			LastRotatedAt: rotatedAt,
			HistoryCount:  detail.HistoryCount,
			DryRun:        in.DryRun,
			EntropyBits:   entropy,
			Warnings:      detail.Warnings,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func appendBulletToSection(notes, sectionTitle, bullet string) string {
	cleanHeader := "## " + strings.TrimSpace(sectionTitle)
	lines := strings.Split(strings.ReplaceAll(notes, "\r\n", "\n"), "\n")
	startIdx := -1
	endIdx := len(lines)
	for i, ln := range lines {
		t := strings.TrimSpace(ln)
		if startIdx < 0 {
			if strings.EqualFold(t, cleanHeader) {
				startIdx = i
			}
		} else if strings.HasPrefix(t, "## ") {
			endIdx = i
			break
		}
	}
	if startIdx < 0 {
		return UpsertMarkdownSection(notes, sectionTitle, bullet)
	}
	existingBody := strings.TrimSpace(strings.Join(lines[startIdx+1:endIdx], "\n"))
	if existingBody == "" {
		existingBody = bullet
	} else {
		existingBody = existingBody + "\n" + bullet
	}
	return UpsertMarkdownSection(notes, sectionTitle, existingBody)
}

// StoreKeyInput configures storing or generating SSH, TLS, GPG, Age, or API keys.
type StoreKeyInput struct {
	Path              string   `json:"path"`
	KeyType           string   `json:"key_type"` // ssh, tls, gpg, age, api_key, service_token
	Generate          bool     `json:"generate,omitempty"`
	Algorithm         string   `json:"algorithm,omitempty"` // ed25519 (default), rsa
	Bits              int      `json:"bits,omitempty"`      // 4096 for rsa
	Principal         string   `json:"principal,omitempty"` // UserName / key comment / client_id
	PrivateKey        string   `json:"private_key,omitempty"`
	PublicKey         string   `json:"public_key,omitempty"`
	Certificate       string   `json:"certificate,omitempty"`
	Passphrase        string   `json:"passphrase,omitempty"`
	Scopes            string   `json:"scopes,omitempty"`
	Environment       string   `json:"environment,omitempty"`
	Owner             string   `json:"owner,omitempty"`
	ExpiresAt         string   `json:"expires_at,omitempty"`
	Notes             string   `json:"notes,omitempty"`
	Tags              []string `json:"tags,omitempty"`
	StoreAsAttachment bool     `json:"store_as_attachment,omitempty"`
	DryRun            bool     `json:"dry_run,omitempty"`
}

// StoreKeyResult returns the saved key entry details and safe public identity metadata.
type StoreKeyResult struct {
	Created    bool          `json:"created"`
	DryRun     bool          `json:"dry_run,omitempty"`
	Entry      EntryDetail   `json:"entry"`
	Inspection KeyInspection `json:"inspection"`
}

// StoreKey creates or updates a structured cryptographic key or service token entry.
func (m *Manager) StoreKey(ctx context.Context, in StoreKeyInput) (*StoreKeyResult, error) {
	kt := strings.ToLower(strings.TrimSpace(in.KeyType))
	if kt == "" {
		kt = "ssh"
	}

	priv := strings.TrimSpace(in.PrivateKey)
	pub := strings.TrimSpace(in.PublicKey)
	cert := strings.TrimSpace(in.Certificate)
	principal := strings.TrimSpace(in.Principal)

	if in.Generate {
		switch kt {
		case "ssh", "ssh_key":
			comment := principal
			if comment == "" {
				_, comment = SplitEntryPath(in.Path)
			}
			kp, err := GenerateSSHKeyPair(in.Algorithm, in.Bits, comment, in.Passphrase)
			if err != nil {
				return nil, err
			}
			priv = kp.PrivateKeyPEM
			pub = kp.PublicKey
		case "api_key", "service_token":
			gen, err := GenerateSecret(GenerateOptions{Kind: "token", Bytes: 32})
			if err != nil {
				return nil, err
			}
			priv = gen.Value
		default:
			return nil, fmt.Errorf("automatic keypair generation is supported for 'ssh', 'api_key', and 'service_token' (got %q)", in.KeyType)
		}
	}

	if priv == "" && pub == "" && cert == "" {
		return nil, errors.New("at least one of private_key, public_key, certificate, or generate=true is required")
	}

	inspection := InspectKeyMaterial(priv, pub, cert, in.Passphrase)
	if pub == "" && inspection.PublicKey != "" {
		pub = inspection.PublicKey
	}

	var canonicalKind string
	var defaultTag string
	switch kt {
	case "ssh", "ssh_key":
		canonicalKind = "ssh_key"
		defaultTag = "ssh-key"
	case "tls", "tls_cert":
		canonicalKind = "tls_cert"
		defaultTag = "tls-cert"
	case "gpg", "gpg_key":
		canonicalKind = "gpg_key"
		defaultTag = "gpg-key"
	case "age", "age_key":
		canonicalKind = "age_key"
		defaultTag = "age-key"
	case "api_key":
		canonicalKind = "api_key"
		defaultTag = "api-key"
	default:
		canonicalKind = "service_token"
		defaultTag = "service-token"
	}

	fields := map[string]string{
		"mcp.kind": canonicalKind,
	}
	var protFields []string
	if in.Environment != "" {
		fields["mcp.env"] = strings.ToLower(strings.TrimSpace(in.Environment))
	}
	if in.Scopes != "" {
		fields["mcp.scopes"] = strings.TrimSpace(in.Scopes)
	}
	if in.Owner != "" {
		fields["mcp.owner"] = strings.TrimSpace(in.Owner)
	}

	var pwField string
	if canonicalKind == "api_key" || canonicalKind == "service_token" {
		pwField = priv
	} else {
		pwField = in.Passphrase
		if priv != "" {
			fields["private_key"] = priv
			protFields = append(protFields, "private_key")
		}
	}
	if pub != "" {
		fields["public_key"] = pub
	}
	if inspection.FingerprintSHA256 != "" {
		fields["fingerprint"] = inspection.FingerprintSHA256
	}
	if cert != "" {
		fields["certificate"] = cert
	}

	tags := append([]string{defaultTag}, in.Tags...)
	if in.Environment != "" {
		tags = append(tags, strings.ToLower(strings.TrimSpace(in.Environment)))
	}

	mode := "upsert"
	if in.DryRun {
		mode = "dry_run"
	}
	upIn := UpsertEntryInput{
		Path:            in.Path,
		Kind:            canonicalKind,
		Username:        &principal,
		Password:        &pwField,
		Fields:          fields,
		ProtectedFields: protFields,
		Tags:            tags,
		Mode:            mode,
	}
	if in.Notes != "" {
		upIn.Notes = &in.Notes
	}
	exp := strings.TrimSpace(in.ExpiresAt)
	if exp == "" && inspection.CertNotAfter != "" {
		exp = inspection.CertNotAfter
	}
	if exp != "" {
		upIn.ExpiresAt = &exp
	}

	upRes, err := m.UpsertEntry(ctx, upIn)
	if err != nil {
		return nil, err
	}

	if in.StoreAsAttachment && !in.DryRun && (priv != "" || pub != "") {
		attachBase := "id_key"
		if strings.Contains(inspection.KeyAlgorithm, "ed25519") {
			attachBase = "id_ed25519"
		} else if strings.Contains(inspection.KeyAlgorithm, "rsa") {
			attachBase = "id_rsa"
		} else if canonicalKind == "tls_cert" {
			attachBase = "tls"
		}
		if priv != "" && canonicalKind != "api_key" && canonicalKind != "service_token" {
			_, _ = m.PutAttachment(ctx, PutAttachmentInput{
				Target:    upRes.Entry.UUID,
				Name:      attachBase,
				Text:      priv,
				Overwrite: true,
			})
		}
		if pub != "" {
			_, _ = m.PutAttachment(ctx, PutAttachmentInput{
				Target:    upRes.Entry.UUID,
				Name:      attachBase + ".pub",
				Text:      pub + "\n",
				Overwrite: true,
			})
		}
		if cert != "" {
			_, _ = m.PutAttachment(ctx, PutAttachmentInput{
				Target:    upRes.Entry.UUID,
				Name:      attachBase + ".crt",
				Text:      cert,
				Overwrite: true,
			})
		}
		refreshed, rErr := m.GetEntry(ctx, upRes.Entry.UUID, false, false)
		if rErr == nil {
			upRes.Entry = *refreshed
		}
	}

	return &StoreKeyResult{
		Created:    upRes.Created,
		DryRun:     in.DryRun,
		Entry:      upRes.Entry,
		Inspection: inspection,
	}, nil
}

// InspectKeyResult holds safe identity details of a stored key entry without exposing private keys.
type InspectKeyResult struct {
	UUID        string            `json:"uuid"`
	Path        string            `json:"path"`
	Title       string            `json:"title"`
	Kind        string            `json:"kind"`
	Principal   string            `json:"principal,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Attachments []AttachmentMeta  `json:"attachments,omitempty"`
	Inspection  KeyInspection     `json:"inspection"`
}

// InspectKey analyzes an entry's stored SSH/TLS/key fields and attachments without returning private keys.
func (m *Manager) InspectKey(ctx context.Context, target string) (*InspectKeyResult, error) {
	var out InspectKeyResult
	err := m.Read(ctx, func(db *gokeepasslib.Database) error {
		loc, err := resolveTargetEntry(db, target)
		if err != nil {
			return err
		}
		e := loc.entry
		priv := e.GetContent("private_key")
		pub := e.GetContent("public_key")
		cert := e.GetContent("certificate")
		passphrase := e.GetPassword()

		// Also check binary attachments if fields were stored as id_ed25519 / .pub / .pem / .crt!
		for _, br := range e.Binaries {
			bin := db.FindBinary(br.Value.ID)
			if bin == nil {
				continue
			}
			raw, bErr := bin.GetContentBytes()
			if bErr != nil || !utf8.Valid(raw) {
				continue
			}
			txt := string(raw)
			lowerName := strings.ToLower(br.Name)
			switch {
			case pub == "" && strings.HasSuffix(lowerName, ".pub"):
				pub = strings.TrimSpace(txt)
			case cert == "" && (strings.HasSuffix(lowerName, ".crt") || strings.Contains(txt, "BEGIN CERTIFICATE")):
				cert = txt
			case priv == "" && strings.Contains(txt, "PRIVATE KEY"):
				priv = txt
			}
		}

		sum := entryToSummary(*loc)
		detail := entryToDetail(*loc, false, false)
		insp := InspectKeyMaterial(priv, pub, cert, passphrase)
		if insp.FingerprintSHA256 == "" {
			insp.FingerprintSHA256 = e.GetContent("fingerprint")
		}

		out = InspectKeyResult{
			UUID:        sum.UUID,
			Path:        sum.Path,
			Title:       sum.Title,
			Kind:        sum.Kind,
			Principal:   sum.Username,
			Tags:        sum.Tags,
			Annotations: sum.Annotations,
			Attachments: detail.Attachments,
			Inspection:  insp,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// AnnotateEntryInput configures non-destructive tagging, custom field, CustomData, and section-scoped note edits.
type AnnotateEntryInput struct {
	Target          string            `json:"target"`
	AddTags         []string          `json:"add_tags,omitempty"`
	RemoveTags      []string          `json:"remove_tags,omitempty"`
	SetTags         []string          `json:"set_tags,omitempty"`
	SetFields       map[string]string `json:"set_fields,omitempty"`
	ProtectFields   []string          `json:"protect_fields,omitempty"`
	UnprotectFields []string          `json:"unprotect_fields,omitempty"`
	DeleteFields    []string          `json:"delete_fields,omitempty"`
	CustomData      map[string]string `json:"custom_data,omitempty"`
	NotesMode       string            `json:"notes_mode,omitempty"` // replace, append, prepend, set_section
	Section         string            `json:"section,omitempty"`
	Notes           *string           `json:"notes,omitempty"`
	ExpiresAt       *string           `json:"expires_at,omitempty"`
	ForegroundColor *string           `json:"foreground_color,omitempty"`
	BackgroundColor *string           `json:"background_color,omitempty"`
	DryRun          bool              `json:"dry_run,omitempty"`
}

// AnnotateEntry updates tags, custom attributes, KDBX CustomData, colors, expiry, or Markdown note sections.
func (m *Manager) AnnotateEntry(ctx context.Context, in AnnotateEntryInput) (*EntryDetail, error) {
	var out EntryDetail
	err := m.Write(ctx, in.DryRun, func(db *gokeepasslib.Database) error {
		loc, err := resolveTargetEntry(db, in.Target)
		if err != nil {
			return err
		}
		maxHist := int(db.Content.Meta.HistoryMaxItems)
		PushEntryHistory(loc.entry, maxHist)

		e := loc.entry

		// Tags
		if in.SetTags != nil {
			e.Tags = FormatTags(in.SetTags)
		} else if len(in.AddTags) > 0 || len(in.RemoveTags) > 0 {
			cur := ParseTags(e.Tags)
			cur = append(cur, in.AddTags...)
			if len(in.RemoveTags) > 0 {
				rmSet := make(map[string]bool, len(in.RemoveTags))
				for _, rt := range in.RemoveTags {
					rmSet[strings.ToLower(strings.TrimSpace(rt))] = true
				}
				cur = slices.DeleteFunc(cur, func(t string) bool { return rmSet[t] })
			}
			e.Tags = FormatTags(cur)
		}

		// Delete fields
		for _, dk := range in.DeleteFields {
			deleteEntryValue(e, dk)
		}

		// Set custom fields
		protSet := make(map[string]bool, len(in.ProtectFields))
		for _, pk := range in.ProtectFields {
			protSet[pk] = true
		}
		for k, v := range in.SetFields {
			tk := strings.TrimSpace(k)
			if tk == "" || standardEntryKeys[tk] {
				continue
			}
			prot := protSet[tk] || ShouldProtectFieldKey(tk)
			if existing := e.Get(tk); existing != nil && existing.Value.Protected.Bool {
				prot = true
			}
			setEntryValue(e, tk, v, prot)
		}
		for _, pk := range in.ProtectFields {
			if vd := e.Get(pk); vd != nil {
				vd.Value.Protected = w.NewBoolWrapper(true)
			}
		}
		for _, uk := range in.UnprotectFields {
			if vd := e.Get(uk); vd != nil && uk != "Password" {
				vd.Value.Protected = w.NewBoolWrapper(false)
			}
		}

		// KDBX CustomData (Note: do not set LastModificationTime on KDBX 3.1 to avoid ErrKdbxVersionUpgradeRequired!)
		for k, v := range in.CustomData {
			tk := strings.TrimSpace(k)
			if tk == "" {
				continue
			}
			if v == "" {
				e.CustomData = slices.DeleteFunc(e.CustomData, func(cd gokeepasslib.CustomData) bool {
					return cd.Key == tk
				})
				continue
			}
			replaced := false
			for i := range e.CustomData {
				if e.CustomData[i].Key == tk {
					e.CustomData[i].Value = v
					replaced = true
					break
				}
			}
			if !replaced {
				e.CustomData = append(e.CustomData, gokeepasslib.CustomData{Key: tk, Value: v})
			}
		}

		// Notes
		if in.Notes != nil {
			existingNotes := e.GetContent("Notes")
			nm := strings.ToLower(strings.TrimSpace(in.NotesMode))
			if nm == "" {
				if strings.TrimSpace(in.Section) != "" {
					nm = "set_section"
				} else {
					nm = "replace"
				}
			}
			var nextNotes string
			switch nm {
			case "replace":
				nextNotes = *in.Notes
			case "append":
				if strings.TrimSpace(existingNotes) == "" {
					nextNotes = *in.Notes
				} else {
					nextNotes = strings.TrimRight(existingNotes, "\n") + "\n\n" + strings.TrimSpace(*in.Notes)
				}
			case "prepend":
				if strings.TrimSpace(existingNotes) == "" {
					nextNotes = *in.Notes
				} else {
					nextNotes = strings.TrimSpace(*in.Notes) + "\n\n" + strings.TrimLeft(existingNotes, "\n")
				}
			case "set_section":
				if strings.TrimSpace(in.Section) == "" {
					return errors.New("section name is required when notes_mode='set_section'")
				}
				nextNotes = UpsertMarkdownSection(existingNotes, in.Section, *in.Notes)
			default:
				return fmt.Errorf("invalid notes_mode %q (expected replace, append, prepend, or set_section)", in.NotesMode)
			}
			setEntryValue(e, "Notes", nextNotes, false)
		}

		if in.ExpiresAt != nil {
			rawExp := strings.TrimSpace(*in.ExpiresAt)
			if rawExp == "" || strings.EqualFold(rawExp, "never") {
				e.Times.Expires = w.NewBoolWrapper(false)
			} else {
				pt, err := parseFlexibleTime(rawExp)
				if err != nil {
					return fmt.Errorf("invalid expires_at: %w", err)
				}
				tw := w.Now()
				tw.Time = pt.UTC()
				e.Times.Expires = w.NewBoolWrapper(true)
				e.Times.ExpiryTime = &tw
			}
		}
		if in.ForegroundColor != nil {
			e.ForegroundColor = strings.TrimSpace(*in.ForegroundColor)
		}
		if in.BackgroundColor != nil {
			e.BackgroundColor = strings.TrimSpace(*in.BackgroundColor)
		}

		e.Times.LastModificationTime = nowTimeWrapper()
		out = entryToDetail(*loc, false, false)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// MoveEntry relocates and/or renames an entry to destPath, creating parent folders if needed.
func (m *Manager) MoveEntry(ctx context.Context, target, destPath string, dryRun bool) (*EntryDetail, error) {
	newGroupPath, newTitle := SplitEntryPath(destPath)
	if newTitle == "" {
		return nil, errors.New("destination path must include entry title (e.g. 'logins/github.com/personal')")
	}

	var out EntryDetail
	err := m.Write(ctx, dryRun, func(db *gokeepasslib.Database) error {
		loc, err := resolveTargetEntry(db, target)
		if err != nil {
			return err
		}

		// Ensure no collision at destination (unless moving onto itself)
		normDest := NormalizePath(destPath)
		if existingDest, dErr := resolveTargetEntry(db, normDest); dErr == nil && !existingDest.entry.UUID.Compare(loc.entry.UUID) {
			return fmt.Errorf("%w: destination %q already has an entry (%s)", ErrConflict, normDest, UUIDToString(existingDest.entry.UUID))
		}

		oldGroupUUID := loc.group.UUID
		moving := *loc.entry
		setEntryValue(&moving, "Title", newTitle, false)
		moving.Times.LastModificationTime = nowTimeWrapper()
		moving.Times.LocationChanged = nowTimeWrapper()
		if db.Header != nil && db.Header.IsKdbx41() {
			prev := oldGroupUUID
			moving.PreviousParentGroup = &prev
		}

		// Remove from current group first
		loc.group.Entries = append(loc.group.Entries[:loc.entryIndex], loc.group.Entries[loc.entryIndex+1:]...)

		destGroup := ensureGroupPath(db, newGroupPath)
		destGroup.Entries = append(destGroup.Entries, moving)
		placed := &destGroup.Entries[len(destGroup.Entries)-1]

		out = entryToDetail(locatedEntry{
			db:           db,
			group:        destGroup,
			entryIndex:   len(destGroup.Entries) - 1,
			entry:        placed,
			groupPath:    newGroupPath,
			fullPath:     normDest,
			inRecycleBin: isRecycleBin(db, destGroup),
		}, false, false)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteEntryResult summarizes an entry deletion or Recycle Bin move.
type DeleteEntryResult struct {
	UUID             string `json:"uuid"`
	PreviousPath     string `json:"previous_path"`
	MovedToRecycle   bool   `json:"moved_to_recycle_bin"`
	PermanentlyPurged bool  `json:"permanently_purged"`
	DryRun           bool   `json:"dry_run,omitempty"`
}

// DeleteEntry moves an entry to the KeePass Recycle Bin (default) or permanently deletes it.
func (m *Manager) DeleteEntry(ctx context.Context, target string, permanent, dryRun bool) (*DeleteEntryResult, error) {
	var out DeleteEntryResult
	err := m.Write(ctx, dryRun, func(db *gokeepasslib.Database) error {
		loc, err := resolveTargetEntry(db, target)
		if err != nil {
			return err
		}
		removed := *loc.entry
		oldGroupUUID := loc.group.UUID
		loc.group.Entries = append(loc.group.Entries[:loc.entryIndex], loc.group.Entries[loc.entryIndex+1:]...)

		if permanent || loc.inRecycleBin {
			// Record DeletedObject per KDBX spec
			delTime := nowTimeWrapper()
			db.Content.Root.DeletedObjects = append(db.Content.Root.DeletedObjects, gokeepasslib.DeletedObjectData{
				UUID:         removed.UUID,
				DeletionTime: delTime,
			})
			out = DeleteEntryResult{
				UUID:              UUIDToString(removed.UUID),
				PreviousPath:      loc.fullPath,
				PermanentlyPurged: true,
				DryRun:            dryRun,
			}
			return nil
		}

		rb := ensureRecycleBinGroup(db)
		removed.Times.LocationChanged = nowTimeWrapper()
		if db.Header != nil && db.Header.IsKdbx41() {
			prev := oldGroupUUID
			removed.PreviousParentGroup = &prev
		}
		rb.Entries = append(rb.Entries, removed)
		db.Content.Meta.RecycleBinChanged = nowTimeWrapper()

		out = DeleteEntryResult{
			UUID:           UUIDToString(removed.UUID),
			PreviousPath:   loc.fullPath,
			MovedToRecycle: true,
			DryRun:         dryRun,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ==== Binary Attachments ====

// ListAttachments returns metadata for all binary attachments on target.
func (m *Manager) ListAttachments(ctx context.Context, target string) ([]AttachmentMeta, error) {
	detail, err := m.GetEntry(ctx, target, false, false)
	if err != nil {
		return nil, err
	}
	if detail.Attachments == nil {
		return []AttachmentMeta{}, nil
	}
	return detail.Attachments, nil
}

// AttachmentContent holds the decoded payload of an entry attachment.
type AttachmentContent struct {
	UUID      string `json:"uuid"`
	Path      string `json:"path"`
	Name      string `json:"name"`
	SizeBytes int    `json:"size_bytes"`
	SHA256    string `json:"sha256"`
	MimeHint  string `json:"mime_hint"`
	IsUTF8    bool   `json:"is_utf8"`
	Text      string `json:"text,omitempty"`
	Base64    string `json:"base64"`
}

// GetAttachment reads a named binary attachment from an entry.
func (m *Manager) GetAttachment(ctx context.Context, target, name string, includeText bool) (*AttachmentContent, error) {
	var out AttachmentContent
	err := m.Read(ctx, func(db *gokeepasslib.Database) error {
		loc, err := resolveTargetEntry(db, target)
		if err != nil {
			return err
		}
		var matchedRef *gokeepasslib.BinaryReference
		for i := range loc.entry.Binaries {
			if loc.entry.Binaries[i].Name == name || strings.EqualFold(loc.entry.Binaries[i].Name, name) {
				matchedRef = &loc.entry.Binaries[i]
				break
			}
		}
		if matchedRef == nil {
			return fmt.Errorf("%w: attachment %q not found on %q", ErrNotFound, name, loc.fullPath)
		}
		bin := db.FindBinary(matchedRef.Value.ID)
		if bin == nil {
			return fmt.Errorf("%w: binary ID %d missing in database", ErrNotFound, matchedRef.Value.ID)
		}
		raw, err := bin.GetContentBytes()
		if err != nil {
			return fmt.Errorf("decode binary attachment: %w", err)
		}
		sum := sha256.Sum256(raw)
		isText := utf8.Valid(raw)
		out = AttachmentContent{
			UUID:      UUIDToString(loc.entry.UUID),
			Path:      loc.fullPath,
			Name:      matchedRef.Name,
			SizeBytes: len(raw),
			SHA256:    hex.EncodeToString(sum[:]),
			MimeHint:  guessMimeFromFilename(matchedRef.Name),
			IsUTF8:    isText,
			Base64:    base64.StdEncoding.EncodeToString(raw),
		}
		if isText && includeText {
			out.Text = string(raw)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// PutAttachmentInput configures adding or replacing a binary attachment on an entry.
type PutAttachmentInput struct {
	Target    string `json:"target"`
	Name      string `json:"name"`
	Text      string `json:"text,omitempty"`
	Base64    string `json:"base64,omitempty"`
	Overwrite bool   `json:"overwrite,omitempty"`
	DryRun    bool   `json:"dry_run,omitempty"`
}

// PutAttachment attaches UTF-8 text or base64-decoded bytes to an entry.
func (m *Manager) PutAttachment(ctx context.Context, in PutAttachmentInput) (*AttachmentMeta, error) {
	attName := strings.TrimSpace(in.Name)
	if attName == "" {
		return nil, errors.New("attachment name is required")
	}
	var payload []byte
	if in.Base64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.Base64))
		if err != nil {
			return nil, fmt.Errorf("invalid base64 attachment content: %w", err)
		}
		payload = decoded
	} else {
		payload = []byte(in.Text)
	}

	var out AttachmentMeta
	err := m.Write(ctx, in.DryRun, func(db *gokeepasslib.Database) error {
		loc, err := resolveTargetEntry(db, in.Target)
		if err != nil {
			return err
		}
		existingIdx := -1
		for i, br := range loc.entry.Binaries {
			if br.Name == attName {
				existingIdx = i
				break
			}
		}
		if existingIdx >= 0 && !in.Overwrite {
			return fmt.Errorf("%w: attachment %q already exists on %q (pass overwrite=true to replace)", ErrConflict, attName, loc.fullPath)
		}

		maxHist := int(db.Content.Meta.HistoryMaxItems)
		PushEntryHistory(loc.entry, maxHist)

		bin := db.AddBinary(payload)
		ref := bin.CreateReference(attName)
		if existingIdx >= 0 {
			loc.entry.Binaries[existingIdx] = ref
		} else {
			loc.entry.Binaries = append(loc.entry.Binaries, ref)
		}
		loc.entry.Times.LastModificationTime = nowTimeWrapper()

		sum := sha256.Sum256(payload)
		out = AttachmentMeta{
			Name:      attName,
			ID:        ref.Value.ID,
			SizeBytes: len(payload),
			SHA256:    hex.EncodeToString(sum[:]),
			IsUTF8:    utf8.Valid(payload),
			MimeHint:  guessMimeFromFilename(attName),
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteAttachment removes a named binary attachment from an entry.
func (m *Manager) DeleteAttachment(ctx context.Context, target, name string, dryRun bool) error {
	return m.Write(ctx, dryRun, func(db *gokeepasslib.Database) error {
		loc, err := resolveTargetEntry(db, target)
		if err != nil {
			return err
		}
		idx := -1
		for i, br := range loc.entry.Binaries {
			if br.Name == name || strings.EqualFold(br.Name, name) {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("%w: attachment %q not found on %q", ErrNotFound, name, loc.fullPath)
		}
		maxHist := int(db.Content.Meta.HistoryMaxItems)
		PushEntryHistory(loc.entry, maxHist)
		loc.entry.Binaries = append(loc.entry.Binaries[:idx], loc.entry.Binaries[idx+1:]...)
		loc.entry.Times.LastModificationTime = nowTimeWrapper()
		return nil
	})
}

// ==== Vault Audit ====

// Audit inspects active entries for expiry, weak/reused secrets, unprotected secret fields,
// overdue rotations, and namespace convention drift without exposing secret values.
func (m *Manager) Audit(ctx context.Context, pathPrefix string, expiringWithinDays int) (*AuditReport, error) {
	if expiringWithinDays <= 0 {
		expiringWithinDays = 30
	}
	prefix := NormalizePath(pathPrefix)
	now := time.Now().UTC()
	soonCutoff := now.Add(time.Duration(expiringWithinDays) * 24 * time.Hour)

	var report AuditReport
	report.SummaryCounts = map[string]int{}

	err := m.Read(ctx, func(db *gokeepasslib.Database) error {
		pwHashes := map[string][]locatedEntry{}

		walkEntries(db, func(loc locatedEntry) bool {
			if loc.inRecycleBin {
				return true
			}
			if prefix != "" && loc.groupPath != prefix && !strings.HasPrefix(loc.groupPath, prefix+"/") {
				return true
			}
			report.CheckedEntries++

			e := loc.entry
			uuidStr := UUIDToString(e.UUID)
			kind := InferEntryKind(e, loc.groupPath)

			// 1. Expiry checks
			if e.Times.Expires.Bool && e.Times.ExpiryTime != nil && !e.Times.ExpiryTime.Time.IsZero() {
				expT := e.Times.ExpiryTime.Time.UTC()
				if now.After(expT) {
					addFinding(&report, AuditFinding{
						Severity:       "high",
						Code:           "EXPIRED_ENTRY",
						UUID:           uuidStr,
						Path:           loc.fullPath,
						Message:        fmt.Sprintf("Entry expired on %s.", expT.Format("2006-01-02")),
						Recommendation: "Rotate the credential with keepass_rotate_secret or retire it via keepass_delete_entry.",
					})
				} else if soonCutoff.After(expT) {
					addFinding(&report, AuditFinding{
						Severity:       "medium",
						Code:           "EXPIRING_SOON",
						UUID:           uuidStr,
						Path:           loc.fullPath,
						Message:        fmt.Sprintf("Entry expires within %d days (%s).", expiringWithinDays, expT.Format("2006-01-02")),
						Recommendation: "Schedule rotation with keepass_rotate_secret and update expires_at.",
					})
				}
			}

			// 2. Password strength & reuse tracking (hash in memory, never store plaintext)
			pw := e.GetPassword()
			if pw != "" {
				sum := sha256.Sum256([]byte(pw))
				h := hex.EncodeToString(sum[:])
				pwHashes[h] = append(pwHashes[h], loc)

				if (kind == "login" || kind == "database" || kind == "service_token") && len(pw) < 14 {
					addFinding(&report, AuditFinding{
						Severity:       "high",
						Code:           "WEAK_SHORT_SECRET",
						UUID:           uuidStr,
						Path:           loc.fullPath,
						Message:        fmt.Sprintf("Password/secret is only %d characters long (< 14).", len(pw)),
						Recommendation: "Rotate with keepass_rotate_secret(target=..., generate=true) to a >=24-char CSPRNG secret.",
					})
				}
			}

			// 3. Unprotected secret-looking custom fields
			customMap := map[string]string{}
			for _, vd := range e.Values {
				if standardEntryKeys[vd.Key] {
					continue
				}
				customMap[vd.Key] = vd.Value.Content
				if vd.Value.Content != "" && !vd.Value.Protected.Bool && ShouldProtectFieldKey(vd.Key) {
					addFinding(&report, AuditFinding{
						Severity:       "high",
						Code:           "UNPROTECTED_SECRET_FIELD",
						UUID:           uuidStr,
						Path:           loc.fullPath,
						Message:        fmt.Sprintf("Custom field %q looks like a secret but has Protected=false.", vd.Key),
						Recommendation: fmt.Sprintf("Run keepass_annotate_entry(target=%q, protect_fields=[%q]).", uuidStr, vd.Key),
					})
				}
			}

			// 4. Rotation policy check (mcp.rotation_days)
			if rotDaysStr := strings.TrimSpace(customMap["mcp.rotation_days"]); rotDaysStr != "" {
				if rotDays, convErr := strconv.Atoi(rotDaysStr); convErr == nil && rotDays > 0 {
					var baseline time.Time
					if lr := strings.TrimSpace(customMap["mcp.last_rotated_at"]); lr != "" {
						if pt, pErr := parseFlexibleTime(lr); pErr == nil {
							baseline = pt
						}
					}
					if baseline.IsZero() && e.Times.LastModificationTime != nil {
						baseline = e.Times.LastModificationTime.Time
					}
					if !baseline.IsZero() && now.Sub(baseline) > time.Duration(rotDays)*24*time.Hour {
						addFinding(&report, AuditFinding{
							Severity:       "medium",
							Code:           "ROTATION_OVERDUE",
							UUID:           uuidStr,
							Path:           loc.fullPath,
							Message:        fmt.Sprintf("Secret age exceeds mcp.rotation_days=%d (last updated %s).", rotDays, baseline.UTC().Format("2006-01-02")),
							Recommendation: "Rotate upstream and commit with keepass_rotate_secret.",
						})
					}
				}
			}

			// 5. Namespace & taxonomy conventions
			convWarnings := guidelines.ValidateEntryConventions(
				loc.groupPath,
				e.GetTitle(),
				kind,
				e.GetContent("UserName"),
				e.GetContent("URL"),
				e.Times.Expires.Bool,
				customMap,
			)
			for _, cw := range convWarnings {
				code, msg, hasColon := strings.Cut(cw, ":")
				if !hasColon {
					code = "CONVENTION_WARNING"
					msg = cw
				}
				addFinding(&report, AuditFinding{
					Severity:       "low",
					Code:           strings.TrimSpace(code),
					UUID:           uuidStr,
					Path:           loc.fullPath,
					Message:        strings.TrimSpace(msg),
					Recommendation: "Move with keepass_move_entry or enrich metadata with keepass_annotate_entry.",
				})
			}

			return true
		})

		// Emit REUSED_PASSWORD findings
		for _, locs := range pwHashes {
			if len(locs) < 2 {
				continue
			}
			paths := make([]string, len(locs))
			for i, l := range locs {
				paths[i] = l.fullPath
			}
			for _, l := range locs {
				addFinding(&report, AuditFinding{
					Severity:       "high",
					Code:           "REUSED_PASSWORD",
					UUID:           UUIDToString(l.entry.UUID),
					Path:           l.fullPath,
					Message:        fmt.Sprintf("Password is reused across %d entries (%s).", len(locs), strings.Join(paths, ", ")),
					Recommendation: "Generate unique credentials per entry using keepass_rotate_secret(generate=true).",
				})
			}
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	severityRank := map[string]int{"high": 0, "medium": 1, "low": 2}
	sort.Slice(report.Findings, func(i, j int) bool {
		ri, rj := severityRank[report.Findings[i].Severity], severityRank[report.Findings[j].Severity]
		if ri != rj {
			return ri < rj
		}
		if report.Findings[i].Path != report.Findings[j].Path {
			return report.Findings[i].Path < report.Findings[j].Path
		}
		return report.Findings[i].Code < report.Findings[j].Code
	})
	if report.Findings == nil {
		report.Findings = []AuditFinding{}
	}
	return &report, nil
}

func addFinding(rep *AuditReport, f AuditFinding) {
	rep.Findings = append(rep.Findings, f)
	rep.SummaryCounts[f.Code]++
	rep.SummaryCounts["severity:"+f.Severity]++
}

func parseFlexibleTime(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	for _, layout := range []string{
		time.RFC3339,
		time.RFC3339Nano,
		"2006-01-02T15:04:05",
		"2006-01-02T15:04",
		"2006-01-02",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized timestamp %q", raw)
}

// AllPathsForCompletion returns sorted group or entry paths matching prefix for MCP completion/complete.
func (m *Manager) AllPathsForCompletion(ctx context.Context, kind string, prefix string) ([]string, error) {
	var out []string
	err := m.Read(ctx, func(db *gokeepasslib.Database) error {
		if kind == "group" {
			var walkG func(g *gokeepasslib.Group, p string)
			walkG = func(g *gokeepasslib.Group, p string) {
				for i := range g.Groups {
					c := &g.Groups[i]
					if isRecycleBin(db, c) {
						continue
					}
					cp := c.Name
					if p != "" {
						cp = p + "/" + c.Name
					}
					if prefix == "" || strings.HasPrefix(cp, prefix) {
						out = append(out, cp)
					}
					walkG(c, cp)
				}
			}
			if len(db.Content.Root.Groups) > 0 {
				walkG(&db.Content.Root.Groups[0], "")
			}
			return nil
		}

		walkEntries(db, func(loc locatedEntry) bool {
			if loc.inRecycleBin {
				return true
			}
			if prefix == "" || strings.HasPrefix(loc.fullPath, prefix) {
				out = append(out, loc.fullPath)
			}
			return true
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}
