package umcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
)

// RunStdio serves newline-delimited JSON-RPC 2.0 messages over r and w until EOF or ctx cancellation,
// supporting concurrent server-to-client elicitation/create round-trips, ping, and cancellation.
func (s *Server) RunStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	writeMu := &s.stdioOutMu

	writeLine := func(line []byte) {
		trimmed := append(bytes.TrimRight(line, "\r\n"), '\n')
		writeMu.Lock()
		_, _ = w.Write(trimmed)
		writeMu.Unlock()
	}

	writeMu.Lock()
	s.stdioSink = writeLine
	writeMu.Unlock()

	var wg sync.WaitGroup
	defer func() {
		// Unblock any pending stdio elicitation waiters on EOF/exit before waiting on tool goroutines.
		s.cancelAllSessionElicitations("")
		wg.Wait()
		writeMu.Lock()
		s.stdioSink = nil
		writeMu.Unlock()
	}()

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var negMu sync.RWMutex
	var negotiated string

	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		line := bytes.Clone(bytes.TrimSpace(scanner.Bytes()))
		if len(line) == 0 {
			continue
		}

		// Peek JSON object to detect client elicitation replies or initialize vs async dispatch.
		var peek map[string]any
		dec := json.NewDecoder(strings.NewReader(string(line)))
		dec.UseNumber()
		if err := dec.Decode(&peek); err == nil && peek != nil {
			_, hasMethod := peek["method"]
			_, hasID := peek["id"]
			if !hasMethod && hasID && isValidJSONRPCResponse(peek) {
				s.resolveElicitation("", peek)
				continue
			}
		}

		reqCtx := ctx
		principalName := "stdio"
		if s.AuthenticateFunc != nil {
			p, enriched, err := s.AuthenticateFunc(ctx, "STDIO", "", map[string]string{}, "stdio")
			if err == nil && p != nil {
				principalName = p.Name
				if enriched != nil {
					reqCtx = enriched
				}
			}
		}

		negMu.RLock()
		curNeg := negotiated
		negMu.RUnlock()

		rc := RequestContext{
			Transport:       "stdio",
			ProtocolVersion: curNeg,
			Principal:       principalName,
			Peer:            "stdio",
		}

		methodName, _ := peek["method"].(string)
		if methodName == "initialize" || methodName == "notifications/initialized" || methodName == "notifications/cancelled" {
			resp := s.ProcessRequest(reqCtx, line, rc)
			if resp == nil {
				continue
			}
			if resMap, ok := resp["result"].(map[string]any); ok {
				if _, hasSrv := resMap["serverInfo"]; hasSrv {
					if ver, ok := resMap["protocolVersion"].(string); ok && IsSupportedProtocolVersion(ver) {
						negMu.Lock()
						negotiated = ver
						negMu.Unlock()
					}
				}
			}
			if encoded, err := json.Marshal(resp); err == nil {
				writeLine(encoded)
			}
			continue
		}

		wg.Add(1)
		go func(reqLine []byte, rCtx context.Context, rMeta RequestContext) {
			defer wg.Done()
			resp := s.ProcessRequest(rCtx, reqLine, rMeta)
			if resp == nil {
				return
			}
			if encoded, err := json.Marshal(resp); err == nil {
				writeLine(encoded)
			}
		}(line, reqCtx, rc)
	}
	return scanner.Err()
}
