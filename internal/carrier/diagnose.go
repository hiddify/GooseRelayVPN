package carrier

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/kianmhz/GooseRelayVPN/internal/frame"
	"github.com/kianmhz/GooseRelayVPN/internal/protocol"
)

// Diagnose performs a one-shot end-to-end health check against the first
// configured relay endpoint and returns nil if everything is wired up
// correctly. On failure it returns an error whose text describes the most
// likely root cause in user-actionable language.
//
// The two probes:
//
//  1. GET <scriptURL>/exec — Apps Script's doGet returns "GooseRelay
//     forwarder OK". If we get HTML or 404 the deployment is wrong or
//     not public.
//  2. POST an encrypted probe batch — server should round-trip a valid
//     encrypted reply with version info. 204 No Content means our key did not decrypt
//     (key mismatch); HTTP 5xx with HTML means Apps Script could not
//     reach the VPS.
func (c *Client) Diagnose(ctx context.Context) error {
	if len(c.endpoints) == 0 {
		return fmt.Errorf("no relay endpoints configured")
	}
	scriptURL := c.endpoints[0].url

	// --- Probe 1: GET the deployment to confirm it is live and public. ---
	getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, scriptURL, nil)
	if err != nil {
		return fmt.Errorf("building GET request: %w", err)
	}
	getResp, err := c.pickHTTPClient().Do(getReq)
	if err != nil {
		return fmt.Errorf("cannot reach Apps Script (network or fronting issue): %v\n  Hints: confirm the machine has internet access; try a different google_host (any 216.239.x.120 served by Google works)", err)
	}
	getBody, _ := io.ReadAll(io.LimitReader(getResp.Body, 4096))
	_ = getResp.Body.Close()

	if getResp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("deployment %s returned HTTP 404 — the Deployment ID in script_keys is wrong, the deployment was deleted, or the Web App was never published. Re-deploy with Deploy → New deployment, then update script_keys", ShortScriptKey(scriptURL))
	}
	if bytes.Contains(bytes.ToLower(getBody), []byte("<html")) {
		return fmt.Errorf("deployment %s is not public (Apps Script returned HTML instead of the forwarder).\n  Fix: Deploy → Manage deployments → edit → set 'Who has access' to 'Anyone' and re-deploy", ShortScriptKey(scriptURL))
	}
	trimmed := bytes.TrimSpace(getBody)
	var stats scriptStatsResponse
	if len(trimmed) > 0 && trimmed[0] == '{' && json.Unmarshal(trimmed, &stats) == nil && stats.OK {
		// An old Code.gs has no version, or answers the plain text below: it
		// forwards the body unread like the new one, so it works.
		if stats.Protocol != 0 && stats.Protocol != protocol.ProtocolVersion {
			return fmt.Errorf("apps script protocol mismatch: script=%d client=%d.\n  Fix: redeploy apps_script/Code.gs", stats.Protocol, protocol.ProtocolVersion)
		}
	} else if !bytes.Contains(getBody, []byte("GooseRelay")) {
		return fmt.Errorf("unexpected response from apps script %s (HTTP %d): %s", ShortScriptKey(scriptURL), getResp.StatusCode, snippet(getBody))
	}

	// --- Probe 2: POST an encrypted probe frame to verify VPS reachability and AES key. ---
	// We send a non-SYN frame for a random session ID. The server has no state
	// for that ID and immediately queues an RST in response, which we receive
	// in the same HTTP body. This avoids the server's 8s long-poll wait that
	// an empty batch would trigger, cutting pre-flight latency from ~10s to <1s.
	var probeID [frame.SessionIDLen]byte
	if _, rerr := rand.Read(probeID[:]); rerr != nil {
		return fmt.Errorf("internal: cannot generate probe session id: %w", rerr)
	}
	probePayload := protocol.EncodeProbePayload(c.clientVersion)
	probeFrame := &frame.Frame{
		SessionID: probeID,
		Flags:     frame.FlagACK,
		Payload:   probePayload,
	}
	// A server refuses a batch in a format it does not know the same way as one
	// with the wrong key, so try the older formats before blaming the key.
	for _, format := range frame.WireFormats {
		var refused bool
		refused, err = c.probeServer(ctx, scriptURL, format, probeFrame)
		if err == nil {
			c.SetWireFormat(format)
			return nil
		}
		if !refused || ctx.Err() != nil {
			return err
		}
	}
	return err
}

// WireFormat is the batch format the client sends and reads.
func (c *Client) WireFormat() frame.WireFormat {
	return frame.WireFormat(c.wireFormat.Load())
}

// SetWireFormat sets the batch format, found by the Diagnose of another client
// of the same server. Diagnose sets it by itself.
func (c *Client) SetWireFormat(format frame.WireFormat) {
	c.wireFormat.Store(uint32(format))
}

// probeServer sends the probe in one format. refused means that the server
// answered but could not read the probe, or this client its answer.
func (c *Client) probeServer(ctx context.Context, scriptURL string, format frame.WireFormat, probeFrame *frame.Frame) (refused bool, err error) {
	body, err := frame.EncodeBatchAs(format, c.aead, c.clientID, []*frame.Frame{probeFrame})
	if err != nil {
		return false, fmt.Errorf("internal: cannot encode probe batch: %w", err)
	}
	postReq, err := http.NewRequestWithContext(ctx, http.MethodPost, scriptURL, bytes.NewReader(body))
	if err != nil {
		return false, fmt.Errorf("building POST request: %w", err)
	}
	postReq.Header.Set("Content-Type", "text/plain")
	postResp, err := c.pickHTTPClient().Do(postReq)
	if err != nil {
		return false, fmt.Errorf("probe POST failed: %w", err)
	}
	respBody, _ := io.ReadAll(io.LimitReader(postResp.Body, 64*1024))
	_ = postResp.Body.Close()

	if serverRefusedBatch(postResp.StatusCode, respBody) {
		return true, fmt.Errorf("vps server rejected our probe (no answer to an encrypted batch).\n  Most likely cause: AES key mismatch. The tunnel_key in client_config.json must be byte-identical to the one in server_config.json on the VPS")
	}
	switch postResp.StatusCode {
	case http.StatusOK:
		// Continue to body check below.
	case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		if bytes.Contains(bytes.ToLower(respBody), []byte("<html")) {
			return false, fmt.Errorf("vps unreachable from apps script (HTTP %d, HTML error page).\n  Fix: confirm VPS_URL in Code.gs points to your VPS, that goose-server is running, and that the port is reachable from Google (try: curl http://YOUR.VPS.IP:8443/healthz from a different network)", postResp.StatusCode)
		}
		return false, fmt.Errorf("http %d from apps script — vps may be unreachable: %s", postResp.StatusCode, snippet(respBody))
	default:
		return false, fmt.Errorf("unexpected HTTP %d during probe: %s", postResp.StatusCode, snippet(respBody))
	}

	if isLikelyNonBatchRelayPayload(respBody) {
		reason, _ := classifyRelayErrorBody(respBody)
		if reason != "" {
			return false, fmt.Errorf("relay returned a non-batch response: %s", reason)
		}
		return false, fmt.Errorf("relay returned a non-batch response.\n  The apps script deployment may be misconfigured or hitting a quota error: %s", snippet(respBody))
	}
	rxFrames, err := frame.DecodeBatchAs(format, c.aead, respBody)
	if err != nil {
		return true, fmt.Errorf("response from VPS could not be decrypted (%v).\n  Most likely cause: AES key mismatch. tunnel_key in client_config.json must be byte-identical to server_config.json on the VPS", err)
	}
	var serverInfo *protocol.VersionInfo
	for _, f := range rxFrames {
		if !f.HasFlag(frame.FlagRST) || len(f.Payload) == 0 {
			continue
		}
		info, perr := protocol.DecodeVersionInfo(f.Payload)
		if perr != nil || !info.OK {
			continue
		}
		serverInfo = info
		break
	}
	// a server older than v1.6 answers without its version
	if serverInfo != nil && serverInfo.Protocol != protocol.ProtocolVersion {
		return false, fmt.Errorf("server protocol mismatch: server=%d client=%d.\n  Fix: update goose-server or goose-client so they match", serverInfo.Protocol, protocol.ProtocolVersion)
	}
	return false, nil
}

// serverRefusedBatch reports the answer of a server that could not read the
// batch: HTTP 204. Apps Script cannot pass that on; up to v1.5 Code.gs answers
// an empty 200 instead, and later ones an error that names the status. A server
// that read the batch always answers with one of its own, never with nothing.
func serverRefusedBatch(status int, body []byte) bool {
	switch {
	case status == http.StatusNoContent:
		return true
	case status == http.StatusOK && len(bytes.TrimSpace(body)) == 0:
		return true
	}
	return bytes.Contains(body, []byte("upstream status 204"))
}

// snippet returns the first ~120 bytes of body for use in error messages,
// trimmed and with control chars stripped.
func snippet(b []byte) string {
	const maxLen = 120
	t := bytes.TrimSpace(b)
	if len(t) > maxLen {
		t = t[:maxLen]
	}
	out := make([]byte, 0, len(t)+3)
	for _, c := range t {
		if c < 0x20 || c == 0x7f {
			out = append(out, ' ')
			continue
		}
		out = append(out, c)
	}
	if len(b) > maxLen {
		out = append(out, '.', '.', '.')
	}
	return string(out)
}
