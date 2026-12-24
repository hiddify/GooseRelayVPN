package carrier

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kianmhz/GooseRelayVPN/internal/frame"
)

const hKey = "0000000000000000000000000000000000000000000000000000000000000000"

// hRelay is an Apps Script deployment in front of a server that understands one batch format; it
// answers every session with a reset. refused is what the deployment says when the server refuses.
func hRelay(t *testing.T, format frame.WireFormat, key string, doGet string, refused func(w http.ResponseWriter)) string {
	aead, err := frame.NewCryptoFromHexKey(key)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, doGet)
			return
		}
		body, _ := io.ReadAll(r.Body)
		frames, err := frame.DecodeBatchAs(format, aead, body)
		if err != nil {
			refused(w)
			return
		}
		var resets []*frame.Frame
		for _, f := range frames {
			resets = append(resets, &frame.Frame{SessionID: f.SessionID, Flags: frame.FlagRST})
		}
		answer, _ := frame.EncodeBatchAs(format, aead, [frame.ClientIDLen]byte{1}, resets)
		_, _ = w.Write(answer)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func hEmpty(w http.ResponseWriter) {}

func hError(w http.ResponseWriter) {
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = io.WriteString(w, "<html><body>Error: upstream status 204:  (line 64, file \"Code\")</body></html>")
}

// Servers and deployments that were installed with an older GooseRelayVPN go on working: the client
// finds the batch format of the server.
func TestH_DiagnoseFindsTheFormatOfTheServer(t *testing.T) {
	for _, format := range frame.WireFormats {
		for doGet, refused := range map[string]func(http.ResponseWriter){
			"GooseRelay forwarder OK":                         hEmpty,
			`{"ok":true,"date":"2026-05-04","count":1}`:       hError,
			`{"ok":true,"count":1,"version":1,"protocol":1}`:  hError,
			`{"ok":true,"count":1,"version":1,"protocol":1} `: func(w http.ResponseWriter) { w.WriteHeader(http.StatusNoContent) },
		} {
			t.Run(fmt.Sprint(format, " ", doGet), func(t *testing.T) {
				client, err := New(Config{ScriptURLs: []string{hRelay(t, format, hKey, doGet, refused)}, AESKeyHex: hKey})
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err = client.Diagnose(ctx); err != nil {
					t.Fatal(err)
				}
				if client.WireFormat() != format {
					t.Fatalf("found %v", client.WireFormat())
				}
				// a session: the server resets it, so it could read the poll and the client its answer
				s := client.NewSession("example.com:443")
				runCtx, stop := context.WithCancel(context.Background())
				defer stop()
				go func() { _ = client.Run(runCtx) }()
				select {
				case _, open := <-s.RxChan:
					if open {
						t.Fatal("got data")
					}
				case <-time.After(5 * time.Second):
					t.Fatal("the server did not get the session")
				}
			})
		}
	}
}

func TestH_DiagnoseBlamesTheKey(t *testing.T) {
	url := hRelay(t, frame.WireFlags, strings.Repeat("1", 64), "GooseRelay forwarder OK", hEmpty)
	client, err := New(Config{ScriptURLs: []string{url}, AESKeyHex: hKey})
	if err != nil {
		t.Fatal(err)
	}
	if err = client.Diagnose(context.Background()); err == nil || !strings.Contains(err.Error(), "AES key mismatch") {
		t.Fatal(err)
	}
}

// New connects to nothing: it held the start of every config with several SNI hosts for up to 16
// seconds, and dialed outside of the tunnel before it was up.
func TestH_NewConnectsToNothing(t *testing.T) {
	asked := make(chan struct{}, 16)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked <- struct{}{}
		time.Sleep(time.Second)
	}))
	defer server.Close()
	start := time.Now()
	_, err := New(Config{ScriptURLs: []string{server.URL}, AESKeyHex: hKey, Fronting: FrontingConfig{SNIHosts: []string{"a", "b"}}})
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Fatalf("New took %v", took)
	}
	select {
	case <-asked:
		t.Fatal("New sent a request")
	case <-time.After(300 * time.Millisecond):
	}
}
