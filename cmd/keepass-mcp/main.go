package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rcarmo/keepass-mcp/pkg/keepassmcp"
	"github.com/rcarmo/keepass-mcp/pkg/umcp"
	"github.com/rcarmo/keepass-mcp/pkg/vault"
)

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(val string) error {
	*m = append(*m, val)
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "keepass-mcp: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "version" {
		fmt.Fprintf(stdout, "keepass-mcp %s\n", keepassmcp.Version)
		return nil
	}
	if len(args) > 0 && args[0] == "init" {
		return runInit(args[1:], stdin, stdout, stderr)
	}

	fs := flag.NewFlagSet("keepass-mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		kdbxPath        = fs.String("kdbx", envOr("KEEPASS_KDBX", ""), "Path to KeePass .kdbx database file (or $KEEPASS_KDBX)")
		kbdxAlias       = fs.String("kbdx", "", "Alias for --kdbx")
		keyFilePath     = fs.String("key-file", envOr("KEEPASS_KEY_FILE", ""), "Optional server-side key file combined with Bearer token (or $KEEPASS_KEY_FILE)")
		readOnly        = fs.Bool("read-only", envBool("KEEPASS_READ_ONLY"), "Disallow all vault writes (or $KEEPASS_READ_ONLY=true)")
		createIfMissing = fs.Bool("create-if-missing", envBool("KEEPASS_CREATE_IF_MISSING"), "Initialize a new KDBX 4.1 file on first valid Bearer unlock if missing")
		cacheTTL        = fs.Duration("cache-ttl", envDuration("KEEPASS_CACHE_TTL", 5*time.Minute), "In-memory unlocked vault cache TTL (0 to re-run KDF on every request)")
		dbName          = fs.String("db-name", envOr("KEEPASS_DB_NAME", "KeePass Vault"), "Default database title when creating a new KDBX file")

		// Transport flags modeled after rcarmo/umcp
		host            = fs.String("host", envOr("MCP_HOST", "127.0.0.1"), "Bind address for HTTP/SSE listener")
		port            = fs.Int("port", envInt("MCP_PORT", 0), "TCP port for network transports")
		shortPort       = fs.Int("p", 0, "Alias for --port")
		useHTTP         = fs.Bool("http", false, "Serve Streamable HTTP transport (plus embedded Web UI unless --no-webui)")
		useSSE          = fs.Bool("sse", false, "Serve legacy HTTP+SSE transport")
		transportFlag   = fs.String("transport", envOr("MCP_TRANSPORT", ""), "Explicit transport: stdio, streamable-http, or sse")
		endpoint        = fs.String("endpoint", envOr("MCP_ENDPOINT", "/mcp"), "Streamable HTTP endpoint path")
		maxRequestBytes = fs.Int64("max-request-bytes", 4*1024*1024, "Maximum HTTP JSON-RPC request body size in bytes")
		trustProxy      = fs.Bool("trust-proxy", envBool("KEEPASS_TRUST_PROXY"), "Trust X-Forwarded-Proto/Host/For headers from Caddy reverse proxy")
		noWebUI         = fs.Bool("no-webui", envBool("KEEPASS_NO_WEBUI"), "Disable embedded Preact Web UI (/login, /, /api/*) on HTTP listener")
		webSessionTTL   = fs.Duration("web-session-ttl", 8*time.Hour, "Idle TTL for Web UI /login browser sessions")
		logLevel        = fs.String("log-level", envOr("KEEPASS_LOG_LEVEL", "info"), "Log level: debug, info, warn, error")
		showVersion     = fs.Bool("version", false, "Print version and exit")
	)
	var allowedOrigins multiStringFlag
	fs.Var(&allowedOrigins, "allowed-origin", "Repeatable allowed CORS Origin (e.g. https://vault.example.com)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Fprintf(stdout, "keepass-mcp %s\n", keepassmcp.Version)
		return nil
	}

	resolvedKDBX := strings.TrimSpace(*kdbxPath)
	if resolvedKDBX == "" {
		resolvedKDBX = strings.TrimSpace(*kbdxAlias)
	}
	if resolvedKDBX == "" {
		return errors.New("missing required --kdbx <path/to/vault.kdbx> (or $KEEPASS_KDBX)")
	}

	resolvedPort := *port
	if resolvedPort == 0 && *shortPort != 0 {
		resolvedPort = *shortPort
	}

	transport, err := resolveTransport(*transportFlag, *useHTTP, *useSSE, resolvedPort)
	if err != nil {
		return err
	}

	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: parseSlogLevel(*logLevel)}))

	mgr, err := vault.NewManager(vault.Config{
		KDBXPath:        resolvedKDBX,
		KeyFilePath:     *keyFilePath,
		ReadOnly:        *readOnly,
		CreateIfMissing: *createIfMissing,
		CacheTTL:        *cacheTTL,
		DefaultDBName:   *dbName,
	})
	if err != nil {
		return err
	}

	stdioToken := envOr("KEEPASS_PASSWORD", envOr("KEEPASS_BEARER_TOKEN", ""))
	srv, err := keepassmcp.New(keepassmcp.Options{
		Vault:         mgr,
		StdioToken:    stdioToken,
		EnableWebUI:   !*noWebUI,
		TrustProxy:    *trustProxy,
		WebSessionTTL: *webSessionTTL,
	})
	if err != nil {
		return err
	}
	srv.Logger = logger

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	httpCfg := umcp.HTTPConfig{
		Host:            *host,
		Port:            resolvedPort,
		Endpoint:        *endpoint,
		AllowedOrigins:  allowedOrigins,
		MaxRequestBytes: *maxRequestBytes,
		TrustProxy:      *trustProxy,
	}

	switch transport {
	case "streamable-http":
		return srv.RunStreamableHTTP(ctx, httpCfg)
	case "sse":
		return srv.RunSSE(ctx, httpCfg)
	case "stdio":
		return srv.RunStdio(ctx, stdin, stdout)
	default:
		return fmt.Errorf("unsupported transport %q", transport)
	}
}

func runInit(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keepass-mcp init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	kdbxPath := fs.String("kdbx", envOr("KEEPASS_KDBX", ""), "Path to new .kdbx file")
	kbdxAlias := fs.String("kbdx", "", "Alias for --kdbx")
	keyFilePath := fs.String("key-file", envOr("KEEPASS_KEY_FILE", ""), "Optional key file")
	dbName := fs.String("db-name", "KeePass Vault", "Database display name")
	if err := fs.Parse(args); err != nil {
		return err
	}

	path := strings.TrimSpace(*kdbxPath)
	if path == "" {
		path = strings.TrimSpace(*kbdxAlias)
	}
	if path == "" {
		return errors.New("init requires --kdbx <path/to/vault.kdbx>")
	}
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("refusing to overwrite existing file %q", path)
	}

	token := envOr("KEEPASS_PASSWORD", envOr("KEEPASS_BEARER_TOKEN", ""))
	if token == "" {
		scanner := bufio.NewScanner(stdin)
		if scanner.Scan() {
			token = strings.TrimRight(scanner.Text(), "\r\n")
		}
	}
	if strings.TrimSpace(token) == "" {
		return errors.New("provide initial Bearer token / master password on stdin or via $KEEPASS_PASSWORD")
	}

	mgr, err := vault.NewManager(vault.Config{
		KDBXPath:        path,
		KeyFilePath:     *keyFilePath,
		CreateIfMissing: true,
		DefaultDBName:   *dbName,
	})
	if err != nil {
		return err
	}
	if _, err := mgr.Authenticate(context.Background(), token); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Initialized KDBX 4.1 vault at %s\n", mgr.Config().KDBXPath)
	return nil
}

func resolveTransport(explicit string, httpFlag, sseFlag bool, port int) (string, error) {
	var chosen string
	if explicit != "" {
		chosen = strings.ToLower(strings.TrimSpace(explicit))
	}
	if httpFlag {
		if chosen != "" && chosen != "streamable-http" {
			return "", errors.New("conflicting transport flags")
		}
		chosen = "streamable-http"
	}
	if sseFlag {
		if chosen != "" && chosen != "sse" {
			return "", errors.New("conflicting transport flags")
		}
		chosen = "sse"
	}
	if chosen == "" {
		if port > 0 {
			chosen = "streamable-http"
		} else {
			chosen = "stdio"
		}
	}
	switch chosen {
	case "stdio":
		if port > 0 {
			return "", errors.New("stdio transport cannot use --port")
		}
	case "streamable-http", "sse":
		if port <= 0 {
			return "", fmt.Errorf("%s transport requires --port", chosen)
		}
	default:
		return "", fmt.Errorf("unsupported transport %q (expected stdio, streamable-http, or sse)", chosen)
	}
	return chosen, nil
}

func parseSlogLevel(s string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func envOr(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok && strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

func envBool(key string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	return v == "1" || v == "true" || v == "yes"
}

func envInt(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return fallback
}
