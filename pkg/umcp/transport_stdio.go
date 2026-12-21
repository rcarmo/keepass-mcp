package umcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
)

// RunStdio serves newline-delimited JSON-RPC 2.0 messages over r and w until EOF or ctx cancellation.
func (s *Server) RunStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	var writeMu = &s.stdioOutMu

	writeLine := func(line []byte) {
		writeMu.Lock()
		defer writeMu.Unlock()
		_, _ = w.Write(append(bytes.TrimRight(line, "\r\n"), '\n'))
	}

	writeMu.Lock()
	s.stdioSink = func(line []byte) {
		_, _ = w.Write(append(bytes.TrimRight(line, "\r\n"), '\n'))
	}
	writeMu.Unlock()
	defer func() {
		writeMu.Lock()
		s.stdioSink = nil
		writeMu.Unlock()
	}()

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var negotiated string
	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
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

		rc := RequestContext{
			Transport:       "stdio",
			ProtocolVersion: negotiated,
			Principal:       principalName,
			Peer:            "stdio",
		}
		resp := s.ProcessRequest(reqCtx, line, rc)
		if resp == nil {
			continue
		}
		if resMap, ok := resp["result"].(map[string]any); ok {
			if _, hasSrv := resMap["serverInfo"]; hasSrv {
				if ver, ok := resMap["protocolVersion"].(string); ok && IsSupportedProtocolVersion(ver) {
					negotiated = ver
				}
			}
		}
		encoded, err := json.Marshal(resp)
		if err != nil {
			continue
		}
		writeLine(encoded)
	}
	return scanner.Err()
}
