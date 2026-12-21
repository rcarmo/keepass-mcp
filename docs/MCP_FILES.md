# Experimental MCP File Transfer (`io.modelcontextprotocol/files`)

`keepass-mcp` implements the experimental **`io.modelcontextprotocol/files`** extension over stateless Streamable HTTP (`MCP-Protocol-Version: 2026-07-28`), modeled after the implementation in [`rcarmo/memento`](https://github.com/rcarmo/memento).

With `io.modelcontextprotocol/files`, **raw binary bytes never enter LLM context**—the model passes file descriptors (`id`, `name`, `mimeType`, `size`, `sha-256` digest) over JSON-RPC while the MCP client host streams raw bytes out-of-band over HTTP.

---

## 1. Transport & Negotiation Rules

The extension is negotiated **per request** on the Streamable HTTP endpoint (`POST /mcp` by default; configurable via `--endpoint`).

Every `2026-07-28` request must include:

- **HTTP headers**:
  - `Authorization: Bearer <vault-token>`
  - `Content-Type: application/json`
  - `Mcp-Protocol-Version: 2026-07-28`
  - `Mcp-Method: <jsonrpc-method>` (for example `server/discover`, `tools/list`, or `tools/call`)
  - `Mcp-Name: <tool-name>` on `tools/call` (raw visible ASCII or `=?base64?<rawurl>?=`)
- **JSON-RPC `params._meta`**:
  ```json
  {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {
      "extensions": {
        "io.modelcontextprotocol/files": {
          "upload": {},
          "download": {}
        }
      }
    }
  }
  ```

### Backwards Compatibility

- Legacy protocol revisions (`2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`) and `stdio` sessions remain completely unchanged.
- `keepass_upload_attachment` and `keepass_download_attachment` are **only** advertised in `tools/list` on `2026-07-28` HTTP requests that declare `upload` / `download` under `io.modelcontextprotocol/files` (and `keepass_upload_attachment` is omitted when `--read-only` is active).
- On older revisions or `stdio`, agents use `keepass_put_attachment`, `keepass_get_attachment`, `keepass_list_attachments`, and `keepass_delete_attachment`.

---

## 2. Discovery (`server/discover`)

`server/discover` returns `resultType: "complete"`, `cacheScope: "private"`, `ttlMs: 0`, and advertises `io.modelcontextprotocol/files` with `maxInlineBytes: 0` (forcing out-of-band HTTP transfer rather than inline Base64 data):

```json
{
  "resultType": "complete",
  "ttlMs": 0,
  "cacheScope": "private",
  "capabilities": {
    "tools": {},
    "prompts": {},
    "resources": {},
    "extensions": {
      "io.modelcontextprotocol/files": {
        "maxInlineBytes": 0,
        "upload": {},
        "download": {}
      }
    }
  }
}
```

---

## 3. Adding an Attachment (`keepass_upload_attachment`)

`keepass_upload_attachment` marks its `file` input schema with `"x-mcp-file": { "accept": ["*/*"], "maxSize": 16777216 }` (16 MiB per KDBX attachment) and runs as a 3-step flow:

### Step 1 — Initiate (`tools/call`)

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "_meta": {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientCapabilities": {
        "extensions": {
          "io.modelcontextprotocol/files": { "upload": {} }
        }
      }
    },
    "name": "keepass_upload_attachment",
    "arguments": {
      "target": "keys/tls/ingress/wildcard",
      "overwrite": true,
      "idempotency_key": "upload-op-001",
      "file": {
        "id": "file-1",
        "name": "fullchain.pem",
        "mimeType": "application/x-pem-file",
        "size": 3842,
        "digest": {
          "algorithm": "sha-256",
          "value": "<unpadded-base64url-sha256>"
        }
      }
    }
  }
}
```

`keepass-mcp` verifies that the target entry exists, checks `overwrite` policy, binds a one-hour cryptographic token to `(principal, tool, canonicalArgs, capabilities, size, sha256)`, and returns **`resultType: "upload_required"`**:

```json
{
  "resultType": "upload_required",
  "requestState": "<opaque-token>",
  "uploads": [
    {
      "fileId": "file-1",
      "path": "/mcp/files/upload",
      "method": "POST",
      "credentials": "include",
      "expiresAt": "2026-04-12T23:00:00Z",
      "headers": {
        "Content-Type": "application/x-pem-file",
        "X-Keepass-File-Token": "<opaque-token>"
      }
    }
  ]
}
```

### Step 2 — Out-of-Band Binary Upload (`POST /mcp/files/upload`)

The MCP client host sends the raw file bytes to `<endpoint>/files/upload` with `Authorization: Bearer <vault-token>`, `Content-Type`, `Content-Length`, and `X-Keepass-File-Token`.

`keepass-mcp` re-authenticates the Bearer token against `vault.Manager`, confirms principal binding, enforces exact `Content-Type` and `Content-Length`, reads bounded bytes, and verifies the `SHA-256` digest before staging.

### Step 3 — Confirm (`tools/call` with `requestState`)

The client host retries the exact `tools/call` adding `"requestState": "<opaque-token>"`. `keepass-mcp`:
1. Verifies `(principal, tool, canonicalArgs, capabilities)` match the staged token.
2. Snapshots the previous entry state into KeePass `Entry.Histories`.
3. Persists the binary into `.kdbx` atomically (`temp -> fsync -> rename`).
4. Clears the staged byte slice from memory immediately and caches the serialized completion result for idempotent retries.
5. Returns `resultType: "complete"` with attachment metadata (`name`, `size_bytes`, `sha256`).

---

## 4. Downloading an Attachment (`keepass_download_attachment`)

1. The agent calls `keepass_download_attachment` with `{ "target": "<uuid-or-path>", "name": "<filename>" }`.
2. Model-visible `content` and `structuredContent` contain **only metadata** (`uuid`, `path`, `name`, `size_bytes`, `sha256`, `mime_type`).
3. `_meta["io.modelcontextprotocol/files"].downloads` provides an authenticated `<endpoint>/files/download` descriptor with `X-Keepass-File-Token`, `expiresAt`, and `sha-256` digest.
4. On `GET <endpoint>/files/download`, `keepass-mcp` re-authenticates `Authorization: Bearer <vault-token>`, verifies principal binding + exact size + `SHA-256` digest before sending headers, and streams the binary with `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and sanitized `Content-Disposition`.

---

## 5. Removing an Attachment (`keepass_delete_attachment`)

Deleting an attachment requires no out-of-band file transfer—call **`keepass_delete_attachment`**:

```json
{
  "name": "keepass_delete_attachment",
  "arguments": {
    "target": "keys/tls/ingress/wildcard",
    "name": "fullchain.pem"
  }
}
```

Before removing the attachment, `keepass-mcp` snapshots the entry into `Entry.Histories` so deleted binaries remain recoverable from revision history, and prompts via MCP form elicitation when supported by the client.

---

## 6. Quotas, Security & Reverse-Proxy Routing

- **Quotas**: 16 MiB max attachment size (`maxAttachmentBytes`), 64 live transfer records (`maxLiveTransfers`), 4 pending uploads per principal, 64 MiB max unconfirmed upload budget, 1-hour token TTL, and a single-slot transfer concurrency gate (`429 Too Many Requests` when saturated).
- **Token secrecy**: State tokens use 256 bits of `crypto/rand` entropy (`base64url` without padding); only `SHA-256(token)` is indexed in server memory.
- **JSON-RPC error codes**:
  - `-32020`: Header / `_meta` mismatch (`Mcp-Method`, `Mcp-Name`, or protocol version mismatch)
  - `-32021`: Missing required client capability (`requiredCapabilities` returned in `error.data`)
  - `-32022`: Unsupported modern protocol version
  - `-32602`: Invalid or mismatched `requestState` binding
- **Reverse proxies (Caddy)**: Route both `/mcp` and `/mcp/*` (`@mcp path /mcp /mcp/*` in [`deploy/Caddyfile`](../deploy/Caddyfile)) to the same `keepass-mcp` upstream.
