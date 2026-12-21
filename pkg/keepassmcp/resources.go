package keepassmcp

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/rcarmo/keepass-mcp/pkg/guidelines"
	"github.com/rcarmo/keepass-mcp/pkg/umcp"
	"github.com/rcarmo/keepass-mcp/pkg/vault"
)

func registerResourcesAndCompletions(srv *umcp.Server, mgr *vault.Manager) error {
	// 1. Static Markdown Guideline Resources (keepass://guidelines/*)
	for _, doc := range guidelines.AllGuidelineDocs() {
		d := doc
		srv.RegisterResource(
			d.URI,
			d.Name,
			d.Title,
			d.Description,
			"text/markdown",
			func(_ context.Context, uri string) ([]umcp.ResourceContent, error) {
				return []umcp.ResourceContent{
					{
						URI:      uri,
						MimeType: "text/markdown",
						Text:     d.Markdown,
					},
				}, nil
			},
		)
	}

	// 2. Live Non-Sensitive Vault Summary Resource
	srv.RegisterResource(
		"keepass://vault/summary",
		"vault_summary",
		"Vault Summary & Namespace Counts",
		"Live non-sensitive JSON overview of the unlocked KeePass database (counts, namespaces, tags, KDBX version).",
		"application/json",
		func(ctx context.Context, uri string) ([]umcp.ResourceContent, error) {
			ov, err := mgr.Overview(ctx)
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			encoded, err := json.MarshalIndent(ov, "", "  ")
			if err != nil {
				return nil, err
			}
			return []umcp.ResourceContent{
				{URI: uri, MimeType: "application/json", Text: string(encoded)},
			}, nil
		},
	)

	// 3. Templated Group View (non-sensitive summary list)
	const groupTemplateURI = "keepass://vault/group/{path+}"
	if err := srv.RegisterResourceTemplate(
		groupTemplateURI,
		"vault_group",
		"Vault Group Listing",
		"Non-sensitive JSON listing of subgroups and redacted entries under a folder path.",
		"application/json",
		func(ctx context.Context, uri string, params map[string]string) ([]umcp.ResourceContent, error) {
			p := params["path"]
			groups, err := mgr.ListGroups(ctx, p, 2, false)
			if err != nil {
				if errors.Is(err, vault.ErrNotFound) {
					return nil, umcp.ErrResourceUnknown
				}
				return nil, wrapVaultErr(err)
			}
			entries, err := mgr.Search(ctx, vault.SearchQuery{PathPrefix: p, Limit: 200})
			if err != nil {
				return nil, wrapVaultErr(err)
			}
			encoded, err := json.MarshalIndent(map[string]any{
				"path":    p,
				"groups":  groups,
				"entries": entries,
			}, "", "  ")
			if err != nil {
				return nil, err
			}
			return []umcp.ResourceContent{
				{URI: uri, MimeType: "application/json", Text: string(encoded)},
			}, nil
		},
	); err != nil {
		return err
	}

	// 4. Templated Redacted Entry Card
	const entryTemplateURI = "keepass://vault/entry/{target+}"
	if err := srv.RegisterResourceTemplate(
		entryTemplateURI,
		"vault_entry",
		"Redacted Vault Entry Metadata",
		"Non-sensitive JSON metadata card for an entry by UUID or slash path (secrets are always redacted).",
		"application/json",
		func(ctx context.Context, uri string, params map[string]string) ([]umcp.ResourceContent, error) {
			detail, err := mgr.GetEntry(ctx, params["target"], false, true)
			if err != nil {
				if errors.Is(err, vault.ErrNotFound) {
					return nil, umcp.ErrResourceUnknown
				}
				return nil, wrapVaultErr(err)
			}
			encoded, err := json.MarshalIndent(detail, "", "  ")
			if err != nil {
				return nil, err
			}
			return []umcp.ResourceContent{
				{URI: uri, MimeType: "application/json", Text: string(encoded)},
			}, nil
		},
	); err != nil {
		return err
	}

	// 5. Dynamic MCP Completions (group paths, entry targets, canonical namespaces)
	srv.RegisterCompletionProvider("ref/resource", groupTemplateURI, "path", func(ctx context.Context, prefix string, _ map[string]string) (umcp.CompletionResult, error) {
		vals, err := mgr.AllPathsForCompletion(ctx, "group", prefix)
		if err != nil {
			return umcp.CompletionResult{}, nil
		}
		return umcp.CompletionResult{Values: vals}, nil
	})

	srv.RegisterCompletionProvider("ref/resource", entryTemplateURI, "target", func(ctx context.Context, prefix string, _ map[string]string) (umcp.CompletionResult, error) {
		vals, err := mgr.AllPathsForCompletion(ctx, "entry", prefix)
		if err != nil {
			return umcp.CompletionResult{}, nil
		}
		return umcp.CompletionResult{Values: vals}, nil
	})

	for _, promptName := range []string{"setup_otp", "rotate_credential"} {
		srv.RegisterCompletionProvider("ref/prompt", promptName, "target", func(ctx context.Context, prefix string, _ map[string]string) (umcp.CompletionResult, error) {
			vals, err := mgr.AllPathsForCompletion(ctx, "entry", prefix)
			if err != nil {
				return umcp.CompletionResult{}, nil
			}
			return umcp.CompletionResult{Values: vals}, nil
		})
	}

	srv.RegisterCompletionProvider("ref/prompt", "audit_and_organize_vault", "path_prefix", func(ctx context.Context, prefix string, _ map[string]string) (umcp.CompletionResult, error) {
		vals, err := mgr.AllPathsForCompletion(ctx, "group", prefix)
		if err != nil {
			return umcp.CompletionResult{}, nil
		}
		return umcp.CompletionResult{Values: vals}, nil
	})

	return nil
}
