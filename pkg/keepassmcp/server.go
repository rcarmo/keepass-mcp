package keepassmcp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/rcarmo/keepass-mcp/pkg/guidelines"
	"github.com/rcarmo/keepass-mcp/pkg/umcp"
	"github.com/rcarmo/keepass-mcp/pkg/vault"
	"github.com/rcarmo/keepass-mcp/pkg/webui"
)

// Version is the semantic version of keepass-mcp.
const Version = "0.1.0"

// Options configures the KeePass MCP server instance.
type Options struct {
	Vault         *vault.Manager
	StdioToken    string
	EnableWebUI   bool
	TrustProxy    bool
	WebSessionTTL time.Duration
}

// New constructs a fully wired umcp.Server exposing KeePass tools, prompts, resources,
// completions, Bearer-token KDBX authentication, and (optionally) the embedded Fluent Preact Web UI.
func New(opts Options) (*umcp.Server, error) {
	if opts.Vault == nil {
		return nil, errors.New("Options.Vault is required")
	}

	srv := umcp.NewServer("keepass-mcp", Version)
	srv.Title = "KeePass Vault MCP Server"
	srv.Description = "MCP server providing structured, Bearer-token-unlocked access to a KeePass .kdbx vault."
	srv.TrustProxyHeaders = opts.TrustProxy

	srv.InstructionsFunc = func(_ context.Context) string {
		return guidelines.ServerInstructions()
	}

	srv.AuthenticateFunc = func(ctx context.Context, method, _ string, headers map[string]string, _ string) (*umcp.Principal, context.Context, error) {
		if method == "STDIO" {
			tok := opts.StdioToken
			if tok == "" {
				return nil, ctx, nil
			}
			pID, err := opts.Vault.Authenticate(ctx, tok)
			if err != nil {
				return nil, ctx, nil
			}
			return &umcp.Principal{Name: pID, Roles: []string{"vault"}}, vault.WithToken(ctx, tok), nil
		}

		authHeader := headers["authorization"]
		if !strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
			return nil, ctx, nil
		}
		tok := strings.TrimSpace(authHeader[7:])
		if tok == "" {
			return nil, ctx, nil
		}

		pID, err := opts.Vault.Authenticate(ctx, tok)
		if err != nil {
			if errors.Is(err, vault.ErrUnauthorized) || errors.Is(err, vault.ErrMissingToken) {
				return nil, ctx, nil
			}
			if errors.Is(err, vault.ErrDatabaseNotFound) {
				return nil, ctx, err
			}
			return nil, ctx, err
		}

		roles := []string{"vault"}
		if opts.Vault.Config().ReadOnly {
			roles = append(roles, "readonly")
		} else {
			roles = append(roles, "readwrite")
		}
		return &umcp.Principal{
			Name:  pID,
			Roles: roles,
		}, vault.WithToken(ctx, tok), nil
	}

	notifyMutation := func(entryUUID string) {
		srv.NotifyResourceUpdated("keepass://vault/summary")
		if entryUUID != "" {
			srv.NotifyResourceUpdated("keepass://vault/entry/" + entryUUID)
		}
	}

	if opts.EnableWebUI {
		uiHandler, err := webui.NewHandler(opts.Vault, webui.Options{
			SessionTTL:    opts.WebSessionTTL,
			TrustProxy:    opts.TrustProxy,
			OnVaultMutate: notifyMutation,
		})
		if err != nil {
			return nil, fmt.Errorf("init embedded webui: %w", err)
		}
		srv.FallbackHTTPHandler = uiHandler
	} else {
		srv.HTTPRouteFunc = func(_ context.Context, method, path string, _ map[string]string, _ []byte, _ string) (*umcp.HTTPResponse, error) {
			if method == http.MethodGet && path == "/healthz" {
				return &umcp.HTTPResponse{
					Status:      http.StatusOK,
					ContentType: "application/json",
					Body:        []byte(`{"status":"ok","service":"keepass-mcp","webui":false}`),
				}, nil
			}
			return nil, nil
		}
	}

	registerTools(srv, opts.Vault, notifyMutation)
	registerFileTransferExtension(srv, opts.Vault, notifyMutation)
	registerPrompts(srv)
	if err := registerResourcesAndCompletions(srv, opts.Vault); err != nil {
		return nil, err
	}

	return srv, nil
}

func wrapVaultErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, vault.ErrMissingToken) {
		return umcp.NewToolError("Vault authentication missing: supply Authorization: Bearer <token> (or KEEPASS_PASSWORD in stdio mode).")
	}
	if errors.Is(err, vault.ErrUnauthorized) {
		return umcp.NewToolError("Invalid Bearer token: failed to unlock KeePass .kdbx database.")
	}
	if errors.Is(err, vault.ErrReadOnly) {
		return umcp.NewToolError("Vault is running in read-only mode (--read-only); mutating operations are disabled (mode='dry_run' is still allowed).")
	}
	if errors.Is(err, vault.ErrDatabaseNotFound) {
		return umcp.NewToolError("KeePass .kdbx file does not exist on disk (start server with --create-if-missing or run 'keepass-mcp init' first).")
	}
	// Domain validation / not-found / conflict / ambiguous errors are safe and actionable for the agent!
	return umcp.NewToolError("%s", err.Error())
}
