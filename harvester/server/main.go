// Command harvester-server is the server side of the dactyloscopy fingerprint
// harvester. It terminates TLS with an interceptls-wrapped listener,
// fingerprints every connecting client with dactyloscopy, and appends one JSON
// line per harvested request to the harvest log.
//
// The harvest log is the source of truth for the fingerprint DB; the
// load_sqlite.py helper turns it into a queryable SQLite database.
//
// Endpoints:
//
//	/harvest   a harvested request (any mechanism); logs fingerprint + headers
//	/ws        a WebSocket upgrade; logs fingerprint + headers, then hangs up
//	/healthz   a liveness probe; not logged
//
// Any client that speaks HTTPS and requests /harvest with the run/client/cver/
// mode/mechanism/seq query parameters is fingerprinted — browsers are just the
// first client family; CLI tools, language HTTP clients and attack tools plug
// into the same protocol.
package main

import (
	"crypto/sha1" // #nosec G504 -- SHA-1 is mandated by the RFC 6455 WebSocket handshake, not a security choice
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/LeeBrotherston/dactyloscopy"
	"github.com/LeeBrotherston/dactyloscopy/interceptls"
)

// harvestRecord is one line of the harvest log: everything the server can see
// about a single request — the client's TLS fingerprint, its HTTP headers, and
// the client-supplied run metadata (run, client, cver, mode, mechanism, seq).
type harvestRecord struct {
	Timestamp   string                    `json:"ts"`
	RunID       string                    `json:"run_id,omitempty"`
	Client      string                    `json:"client,omitempty"`
	ClientVer   string                    `json:"cver,omitempty"`
	Mode        string                    `json:"mode,omitempty"`
	Mechanism   string                    `json:"mechanism,omitempty"`
	Seq         int                       `json:"seq,omitempty"`
	RemoteAddr  string                    `json:"remote"`
	Method      string                    `json:"method"`
	Proto       string                    `json:"proto"`
	Path        string                    `json:"path"`
	UserAgent   string                    `json:"user_agent,omitempty"`
	Headers     http.Header               `json:"headers,omitempty"`
	ParseError  string                    `json:"parse_error,omitempty"`
	Fingerprint *dactyloscopy.Fingerprint `json:"fingerprint,omitempty"`
}

// harvester appends harvest records to the log, serialising writes so
// concurrent requests don't interleave.
type harvester struct {
	mu  sync.Mutex
	out *os.File
}

// log appends one record to the harvest log and to stdout.
func (h *harvester) log(rec harvestRecord) {
	b, err := json.Marshal(rec)
	if err != nil {
		log.Printf("harvest: marshalling record: %v", err)
		return
	}
	b = append(b, '\n')

	h.mu.Lock()
	defer h.mu.Unlock()
	if _, err := h.out.Write(b); err != nil {
		log.Printf("harvest: writing record: %v", err)
	}
	if err := h.out.Sync(); err != nil {
		log.Printf("harvest: syncing log: %v", err)
	}
	if _, err := os.Stdout.Write(b); err != nil {
		log.Printf("harvest: writing to stdout: %v", err)
	}
}

// record builds a harvest record from a request, pulling the client
// fingerprint out of the request context.
func (h *harvester) record(w http.ResponseWriter, r *http.Request) harvestRecord {
	q := r.URL.Query()
	rec := harvestRecord{
		Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
		RunID:      q.Get("run"),
		Client:     q.Get("client"),
		ClientVer:  q.Get("cver"),
		Mode:       q.Get("mode"),
		Mechanism:  q.Get("mechanism"),
		Seq:        atoiOr(q.Get("seq")),
		RemoteAddr: r.RemoteAddr,
		Method:     r.Method,
		Proto:      r.Proto,
		Path:       r.URL.Path,
		UserAgent:  r.UserAgent(),
		Headers:    r.Header.Clone(),
	}
	fp := interceptls.GetFingerprintFromRequest(w, r)
	if fp.Err == nil {
		// ProcessClientHello doesn't compute the hashes; do it here so the
		// log carries JA3 (and JA4) alongside the raw fields.
		if err := fp.MakeHashes(); err != nil {
			rec.ParseError = fmt.Sprintf("generating hashes: %v", err)
		}
		rec.Fingerprint = &fp
	} else {
		rec.ParseError = fp.Err.Error()
	}
	return rec
}

func (h *harvester) handleHarvest(w http.ResponseWriter, r *http.Request) {
	h.log(h.record(w, r))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = fmt.Fprint(w, "ok\n")
}

func handleHealthz(w http.ResponseWriter, _ *http.Request) {
	_, _ = fmt.Fprint(w, "ok\n")
}

// handleWebSocket logs the upgrade request like any other harvest, completes
// the RFC 6455 handshake, then hangs up. We don't speak WebSocket frames — the
// ClientHello and the upgrade request are all the harvester needs.
func (h *harvester) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || key == "" {
		http.Error(w, "not a websocket upgrade request", http.StatusBadRequest)
		return
	}

	rec := h.record(w, r)

	accept := websocketAcceptKey(key)
	conn, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "hijack failed", http.StatusInternalServerError)
		return
	}
	_, _ = fmt.Fprintf(conn,
		"HTTP/1.1 101 Switching Protocols\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: %s\r\n\r\n",
		accept)
	_ = conn.Close()

	h.log(rec)
}

const websocketGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// websocketAcceptKey computes the Sec-WebSocket-Accept value mandated by
// RFC 6455 section 1.3. SHA-1 is a protocol requirement here, not a choice.
func websocketAcceptKey(key string) string {
	sum := sha1.Sum([]byte(key + websocketGUID)) // #nosec G504 -- RFC 6455 mandates SHA-1 for the handshake
	return base64.StdEncoding.EncodeToString(sum[:])
}

func atoiOr(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return n
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	addr := envOr("HARVEST_ADDR", ":8443")
	outPath := envOr("HARVEST_OUT", "harvested/harvested.jsonl")
	certPath := envOr("HARVEST_CERT", "certs/server.crt")
	keyPath := envOr("HARVEST_KEY", "certs/server.key")

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		log.Fatalf("loading certificate: %v", err)
	}

	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			log.Fatalf("creating output directory: %v", err)
		}
	}
	out, err := os.OpenFile(outPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		log.Fatalf("opening harvest log: %v", err)
	}

	h := &harvester{out: out}

	mux := http.NewServeMux()
	mux.HandleFunc("/harvest", h.handleHarvest)
	mux.HandleFunc("/ws", h.handleWebSocket)
	mux.HandleFunc("/healthz", handleHealthz)

	srv := &http.Server{
		Handler:     mux,
		ConnContext: interceptls.ConnContextHandler,
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("listening on %s: %v", addr, err)
	}

	// MinVersion TLS 1.2: every client we harvest speaks it. This is a server
	// setting and does not affect the ClientHello fingerprint (that reflects
	// the client's own advertised versions).
	listener := interceptls.NewInterceptListener(ln, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})

	log.Printf("harvester-server listening on %s, logging to %s", ln.Addr(), outPath)
	if err := srv.Serve(listener); err != nil {
		log.Fatalf("serving: %v", err)
	}
}