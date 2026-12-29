// Client-side adversarial contract test harness aligned byte-for-byte with wire_protocol_v1.md.
// Exposes real Go 1.27 TLS 1.3 (X25519MLKEM768) + crypto/mldsa (ML-DSA-65) server endpoints
// plus controlled MITM/downgrade/replay/cross-key-mix fault injection modes for security verification.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type challengeEntry struct {
	challengeID    string
	keyID          string
	clientNonceHex string
	serverNonceHex string
	expiresUnixMs  int64
	consumed       bool
}

type deviceKey struct {
	KeyID        string `json:"key_id"`
	KeyLabel     string `json:"key_label"`
	Ed25519Pub   string `json:"ed25519_pub"`
	MLDSA65Pub   string `json:"mldsa65_pub"`
	CreatedMs    int64  `json:"created_unix_ms"`
	edPubRaw     []byte
	mlPubRaw     []byte
}

type sessionEntry struct {
	token     string
	keyID     string
	keyLabel  string
	expiresMs int64
}

type shareEntry struct {
	ShareID            string `json:"share_id"`
	ShareURLPath       string `json:"share_url_path"`
	TargetPath         string `json:"target_path"`
	ExpiresUnixMs      int64  `json:"expires_unix_ms"`
	RemainingDownloads int    `json:"remaining_downloads"`
	MaxDownloads       int    `json:"max_downloads"`
}

type taskEntry struct {
	TaskID            string `json:"task_id"`
	TaskKind          string `json:"task_kind"`
	KeyID             string `json:"key_id"`
	KeyLabel          string `json:"key_label"`
	TargetPath        string `json:"target_path"`
	TotalBytes        int64  `json:"total_bytes"`
	TransferredBytes  int64  `json:"transferred_bytes"`
	ChunkBytes        int64  `json:"chunk_bytes"`
	ReceivedBitmapB64 string `json:"received_bitmap_b64,omitempty"`
	Status            string `json:"status"`
	ErrorMessage      string `json:"error_message,omitempty"`
	UpdatedUnixMs     int64  `json:"updated_unix_ms"`
}

type uploadState struct {
	task       *taskEntry
	totalBytes int64
	chunkBytes int64
	data       []byte
	chunksGot  []bool
	expected   string
}

type harnessServer struct {
	spkiSHA256Hex   string
	mldsaPriv       *mldsa.PrivateKey
	mldsaPubBytes   []byte
	mldsaSHA256Hex  string
	tlsCert         tls.Certificate
	tamperServerSig      atomic.Bool
	tamperChallengeField atomic.Value
	dropNextHits         atomic.Int64
	omitEtagOnce         atomic.Bool
	ifRange200Count      atomic.Int64
	httpHits             atomic.Int64
	pskAccepted          atomic.Int64
	fsStrong             atomic.Bool

	mu         sync.Mutex
	challenges map[string]*challengeEntry
	keys       map[string]*deviceKey
	sessions   map[string]*sessionEntry
	files          map[string][]byte
	fileGen        map[string]int64
	pendingReplace map[string][]byte
	uploads        map[string]*uploadState
	tasks      map[string]*taskEntry
	shares     map[string]*shareEntry
	lanAddrs   []string
}

func computeKeyID(edPub, mlPub []byte) string {
	h := sha256.New()
	h.Write([]byte("PCD-KEY-V1\x00"))
	h.Write(edPub)
	h.Write(mlPub)
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func makeSelfSignedCert(cn string, caKey *ecdsa.PrivateKey, caCert *x509.Certificate) (tls.Certificate, string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	spkiDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	sum := sha256.Sum256(spkiDER)
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	parent := tpl
	signer := any(priv)
	if caCert != nil && caKey != nil {
		parent = caCert
		signer = caKey
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tpl, parent, &priv.PublicKey, signer)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  priv,
	}, hex.EncodeToString(sum[:]), nil
}

func makeCA() (*ecdsa.PrivateKey, *x509.Certificate, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Fake Rogue CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return priv, cert, der, err
}

func newHarnessServer() (*harnessServer, error) {
	cert, spkiHex, err := makeSelfSignedCert("pcd-server", nil, nil)
	if err != nil {
		return nil, err
	}
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	mlPub := mlPriv.PublicKey().Bytes()
	mlSum := sha256.Sum256(mlPub)

	s := &harnessServer{
		spkiSHA256Hex:  spkiHex,
		mldsaPriv:      mlPriv,
		mldsaPubBytes:  mlPub,
		mldsaSHA256Hex: hex.EncodeToString(mlSum[:]),
		tlsCert:        cert,
		challenges:     map[string]*challengeEntry{},
		keys:           map[string]*deviceKey{},
		sessions:       map[string]*sessionEntry{},
		files:          map[string][]byte{},
		fileGen:        map[string]int64{},
		pendingReplace: map[string][]byte{},
		uploads:        map[string]*uploadState{},
		tasks:          map[string]*taskEntry{},
		shares:         map[string]*shareEntry{},
	}
	s.fsStrong.Store(true)
	s.tamperChallengeField.Store("")
	return s, nil
}

func (s *harnessServer) maybeDropConn(w http.ResponseWriter) bool {
	for {
		cur := s.dropNextHits.Load()
		if cur <= 0 {
			return false
		}
		if s.dropNextHits.CompareAndSwap(cur, cur-1) {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return true
				}
			}
			return false
		}
	}
}

func (s *harnessServer) strongEtag(path string) string {
	data := s.files[path]
	gen := s.fileGen[path]
	return fmt.Sprintf("\"v1-100-%d-%d-%d-%d\"", 1000+gen, len(data), 1700000000+gen, 1700000000+gen)
}

func (s *harnessServer) authPrincipal(r *http.Request) (*sessionEntry, bool) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return nil, false
	}
	tok := strings.TrimPrefix(auth, "Bearer ")
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[tok]
	if !ok || sess.expiresMs < time.Now().UnixMilli() {
		return nil, false
	}
	if _, keyExists := s.keys[sess.keyID]; !keyExists {
		return nil, false
	}
	return sess, true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *harnessServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v1/auth/challenge", func(w http.ResponseWriter, r *http.Request) {
		s.httpHits.Add(1)
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]string{"error": "method"})
			return
		}
		var req struct {
			KeyID       string `json:"key_id"`
			ClientNonce string `json:"client_nonce"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "bad json"})
			return
		}
		s.mu.Lock()
		emptyKeys := len(s.keys) == 0
		s.mu.Unlock()
		if emptyKeys {
			writeJSON(w, 403, map[string]string{"error": "empty key table"})
			return
		}
		cn, err := base64.StdEncoding.DecodeString(req.ClientNonce)
		if err != nil || len(cn) != 32 {
			writeJSON(w, 400, map[string]string{"error": "bad client_nonce"})
			return
		}
		var cid [16]byte
		var sn [32]byte
		_, _ = rand.Read(cid[:])
		_, _ = rand.Read(sn[:])
		cidHex := hex.EncodeToString(cid[:])
		cnHex := hex.EncodeToString(cn)
		snHex := hex.EncodeToString(sn[:])
		msg := fmt.Sprintf("PCD-AUTH-SERVER-V1\n%s\n%s\n%s\n%s", cidHex, cnHex, snHex, s.spkiSHA256Hex)
		sig, err := s.mldsaPriv.SignDeterministic([]byte(msg), &mldsa.Options{})
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": "sign failed"})
			return
		}
		if s.tamperServerSig.Load() {
			sig[0] ^= 0xff
		}
		outSPKI := s.spkiSHA256Hex
		outSN := sn[:]
		if tf, ok := s.tamperChallengeField.Load().(string); ok {
			switch tf {
			case "server_nonce":
				mut := make([]byte, len(sn))
				copy(mut, sn[:])
				mut[0] ^= 0xff
				outSN = mut
			case "server_spki_sha256":
				if strings.HasPrefix(outSPKI, "0") {
					outSPKI = "1" + outSPKI[1:]
				} else {
					outSPKI = "0" + outSPKI[1:]
				}
			}
		}
		exp := time.Now().Add(60 * time.Second).UnixMilli()
		s.mu.Lock()
		s.challenges[cidHex] = &challengeEntry{
			challengeID:    cidHex,
			keyID:          strings.ToLower(req.KeyID),
			clientNonceHex: cnHex,
			serverNonceHex: snHex,
			expiresUnixMs:  exp,
		}
		s.mu.Unlock()
		writeJSON(w, 200, map[string]any{
			"challenge_id":       cidHex,
			"server_nonce":       base64.StdEncoding.EncodeToString(outSN),
			"server_spki_sha256": outSPKI,
			"server_mldsa65_pub": base64.StdEncoding.EncodeToString(s.mldsaPubBytes),
			"server_mldsa65_sig": base64.StdEncoding.EncodeToString(sig),
			"expires_unix_ms":    exp,
		})
	})

	mux.HandleFunc("/drive/v1/auth/verify", func(w http.ResponseWriter, r *http.Request) {
		s.httpHits.Add(1)
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]string{"error": "method"})
			return
		}
		var req struct {
			ChallengeID string `json:"challenge_id"`
			KeyID       string `json:"key_id"`
			Ed25519Sig  string `json:"ed25519_sig"`
			MLDSA65Sig  string `json:"mldsa65_sig"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "bad json"})
			return
		}
		cid := strings.ToLower(req.ChallengeID)
		kid := strings.ToLower(req.KeyID)
		s.mu.Lock()
		ch, ok := s.challenges[cid]
		if !ok || ch.consumed || ch.expiresUnixMs < time.Now().UnixMilli() || ch.keyID != kid {
			s.mu.Unlock()
			writeJSON(w, 401, map[string]string{"error": "invalid or replayed challenge"})
			return
		}
		ch.consumed = true
		dk, keyOk := s.keys[kid]
		s.mu.Unlock()
		if !keyOk {
			writeJSON(w, 401, map[string]string{"error": "unknown key_id"})
			return
		}
		edSig, err1 := base64.StdEncoding.DecodeString(req.Ed25519Sig)
		mlSig, err2 := base64.StdEncoding.DecodeString(req.MLDSA65Sig)
		if err1 != nil || err2 != nil || len(edSig) != ed25519.SignatureSize || len(mlSig) != 3309 {
			writeJSON(w, 401, map[string]string{"error": "invalid signature length"})
			return
		}
		msg := fmt.Sprintf("PCD-AUTH-CLIENT-V1\n%s\n%s\n%s\n%s\n%s", cid, kid, ch.clientNonceHex, ch.serverNonceHex, s.spkiSHA256Hex)
		if !ed25519.Verify(dk.edPubRaw, []byte(msg), edSig) {
			writeJSON(w, 401, map[string]string{"error": "ed25519 verify failed"})
			return
		}
		mlPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), dk.mlPubRaw)
		if err != nil || mldsa.Verify(mlPub, []byte(msg), mlSig, &mldsa.Options{}) != nil {
			writeJSON(w, 401, map[string]string{"error": "mldsa65 verify failed"})
			return
		}
		var tokRaw [32]byte
		_, _ = rand.Read(tokRaw[:])
		tok := base64.RawURLEncoding.EncodeToString(tokRaw[:])
		exp := time.Now().Add(15 * time.Minute).UnixMilli()
		s.mu.Lock()
		s.sessions[tok] = &sessionEntry{token: tok, keyID: kid, keyLabel: dk.KeyLabel, expiresMs: exp}
		s.mu.Unlock()
		writeJSON(w, 200, map[string]any{
			"session_token":   tok,
			"key_id":          kid,
			"key_label":       dk.KeyLabel,
			"expires_unix_ms": exp,
		})
	})

	mux.HandleFunc("/drive/v1/system/endpoints", func(w http.ResponseWriter, r *http.Request) {
		s.httpHits.Add(1)
		if _, ok := s.authPrincipal(r); !ok {
			writeJSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		s.mu.Lock()
		lans := append([]string{}, s.lanAddrs...)
		s.mu.Unlock()
		writeJSON(w, 200, map[string]any{
			"lan_endpoints":          lans,
			"server_spki_sha256":     s.spkiSHA256Hex,
			"server_mldsa65_sha256":  s.mldsaSHA256Hex,
			"fs_strong_snapshot":     s.fsStrong.Load(),
		})
	})

	mux.HandleFunc("/drive/v1/keys", func(w http.ResponseWriter, r *http.Request) {
		s.httpHits.Add(1)
		if _, ok := s.authPrincipal(r); !ok {
			writeJSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		if r.Method == http.MethodGet {
			s.mu.Lock()
			list := make([]*deviceKey, 0, len(s.keys))
			for _, k := range s.keys {
				list = append(list, k)
			}
			s.mu.Unlock()
			writeJSON(w, 200, map[string]any{"keys": list})
			return
		}
		if r.Method == http.MethodPost {
			var req struct {
				KeyLabel   string `json:"key_label"`
				Ed25519Pub string `json:"ed25519_pub"`
				MLDSA65Pub string `json:"mldsa65_pub"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(w, 400, map[string]string{"error": "bad json"})
				return
			}
			edRaw, err1 := base64.StdEncoding.DecodeString(req.Ed25519Pub)
			mlRaw, err2 := base64.StdEncoding.DecodeString(req.MLDSA65Pub)
			if err1 != nil || err2 != nil || len(edRaw) != 32 || len(mlRaw) != 1952 {
				writeJSON(w, 400, map[string]string{"error": "bad pubkey length"})
				return
			}
			kid := computeKeyID(edRaw, mlRaw)
			now := time.Now().UnixMilli()
			s.mu.Lock()
			s.keys[kid] = &deviceKey{KeyID: kid, KeyLabel: req.KeyLabel, Ed25519Pub: req.Ed25519Pub, MLDSA65Pub: req.MLDSA65Pub, CreatedMs: now, edPubRaw: edRaw, mlPubRaw: mlRaw}
			s.mu.Unlock()
			writeJSON(w, 201, map[string]any{"key_id": kid, "key_label": req.KeyLabel, "created_unix_ms": now})
			return
		}
		writeJSON(w, 405, map[string]string{"error": "method"})
	})

	mux.HandleFunc("/drive/v1/keys/", func(w http.ResponseWriter, r *http.Request) {
		s.httpHits.Add(1)
		if _, ok := s.authPrincipal(r); !ok {
			writeJSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		if r.Method != http.MethodDelete {
			writeJSON(w, 405, map[string]string{"error": "method"})
			return
		}
		kid := strings.ToLower(strings.TrimPrefix(r.URL.Path, "/drive/v1/keys/"))
		s.mu.Lock()
		delete(s.keys, kid)
		for tok, sess := range s.sessions {
			if sess.keyID == kid {
				delete(s.sessions, tok)
			}
		}
		s.mu.Unlock()
		writeJSON(w, 200, map[string]any{"deleted": kid})
	})

	mux.HandleFunc("/drive/v1/fs/list", func(w http.ResponseWriter, r *http.Request) {
		s.httpHits.Add(1)
		if _, ok := s.authPrincipal(r); !ok {
			writeJSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		dir := r.URL.Query().Get("path")
		if dir == "" {
			dir = "/"
		}
		strong := s.fsStrong.Load()
		s.mu.Lock()
		entries := []map[string]any{}
		for path, data := range s.files {
			if dir == "/" || strings.HasPrefix(path, strings.TrimSuffix(dir, "/")+"/") {
				idx := strings.LastIndex(path, "/")
				name := path[idx+1:]
				entry := map[string]any{
					"name":              name,
					"rel_path":          path,
					"is_dir":            false,
					"size_bytes":        len(data),
					"mtime_unix_ms":     time.Now().UnixMilli(),
					"snapshot_reliable": strong,
				}
				if strong {
					entry["strong_etag"] = s.strongEtag(path)
				}
				entries = append(entries, entry)
			}
		}
		s.mu.Unlock()
		writeJSON(w, 200, map[string]any{"path": dir, "entries": entries})
	})

	mux.HandleFunc("/drive/v1/fs/content", func(w http.ResponseWriter, r *http.Request) {
		s.httpHits.Add(1)
		if _, ok := s.authPrincipal(r); !ok {
			writeJSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		if s.maybeDropConn(w) {
			return
		}
		path := r.URL.Query().Get("path")
		s.mu.Lock()
		if r.Method == http.MethodGet &&
			r.Header.Get("Range") != "" &&
			r.Header.Get("If-Range") != "" &&
			!strings.HasPrefix(r.Header.Get("Range"), "bytes=0-") {
			if repl, hasRepl := s.pendingReplace[path]; hasRepl {
				s.files[path] = repl
				s.fileGen[path]++
				delete(s.pendingReplace, path)
			}
		}
		data, ok := s.files[path]
		strong := s.fsStrong.Load()
		etag := ""
		if ok && strong {
			etag = s.strongEtag(path)
		}
		s.mu.Unlock()
		if !ok {
			writeJSON(w, 404, map[string]string{"error": "not found"})
			return
		}
		if strong {
			if r.Method != http.MethodGet || !s.omitEtagOnce.CompareAndSwap(true, false) {
				w.Header().Set("ETag", etag)
			}
			w.Header().Set("X-Snapshot-Reliable", "true")
			if r.Header.Get("Range") != "" && r.Header.Get("If-Range") != "" && r.Header.Get("If-Range") != etag {
				s.ifRange200Count.Add(1)
			}
		} else {
			sum := sha256.Sum256(data)
			w.Header().Set("X-Snapshot-Reliable", "false")
			w.Header().Set("X-Content-SHA256", hex.EncodeToString(sum[:]))
			if r.Header.Get("If-Range") != "" {
				r.Header.Del("Range")
				r.Header.Del("If-Range")
			}
		}
		http.ServeContent(w, r, path, time.Unix(1700000000, 0), bytes.NewReader(data))
	})

	mux.HandleFunc("/drive/v1/fs/upload", func(w http.ResponseWriter, r *http.Request) {
		s.httpHits.Add(1)
		if _, ok := s.authPrincipal(r); !ok {
			writeJSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		if r.ContentLength < 0 {
			writeJSON(w, 400, map[string]string{"error": "missing Content-Length"})
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": "read body"})
			return
		}
		want := strings.ToLower(r.Header.Get("X-Content-SHA256"))
		gotSum := sha256.Sum256(body)
		got := hex.EncodeToString(gotSum[:])
		if want == "" || want != got {
			writeJSON(w, 400, map[string]string{"error": "sha256 mismatch"})
			return
		}
		path := r.URL.Query().Get("path")
		s.mu.Lock()
		s.files[path] = body
		s.fileGen[path]++
		s.mu.Unlock()
		writeJSON(w, 200, map[string]any{"path": path, "size_bytes": len(body), "sha256": got})
	})

	mux.HandleFunc("/drive/v1/uploads", func(w http.ResponseWriter, r *http.Request) {
		s.httpHits.Add(1)
		p, ok := s.authPrincipal(r)
		if !ok {
			writeJSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		var req struct {
			TargetPath     string `json:"target_path"`
			TotalBytes     int64  `json:"total_bytes"`
			ChunkBytes     int64  `json:"chunk_bytes"`
			ExpectedSHA256 string `json:"expected_sha256"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "bad json"})
			return
		}
		if req.ChunkBytes < 4*1024*1024 || req.ChunkBytes > 8*1024*1024 {
			writeJSON(w, 400, map[string]string{"error": "chunk_bytes must be 4-8 MiB"})
			return
		}
		var uid [16]byte
		_, _ = rand.Read(uid[:])
		id := hex.EncodeToString(uid[:])
		numChunks := 0
		if req.TotalBytes > 0 {
			numChunks = int((req.TotalBytes + req.ChunkBytes - 1) / req.ChunkBytes)
		}
		bm := make([]byte, (numChunks+7)/8)
		bmB64 := ""
		if len(bm) > 0 {
			bmB64 = base64.StdEncoding.EncodeToString(bm)
		}
		task := &taskEntry{
			TaskID:            id,
			TaskKind:          "client_upload",
			KeyID:             p.keyID,
			KeyLabel:          p.keyLabel,
			TargetPath:        req.TargetPath,
			TotalBytes:        req.TotalBytes,
			ChunkBytes:        req.ChunkBytes,
			ReceivedBitmapB64: bmB64,
			Status:            "active",
			UpdatedUnixMs:     time.Now().UnixMilli(),
		}
		s.mu.Lock()
		s.uploads[id] = &uploadState{
			task:       task,
			totalBytes: req.TotalBytes,
			chunkBytes: req.ChunkBytes,
			data:       make([]byte, req.TotalBytes),
			chunksGot:  make([]bool, numChunks),
			expected:   strings.ToLower(req.ExpectedSHA256),
		}
		s.tasks[id] = task
		s.mu.Unlock()
		writeJSON(w, 201, map[string]any{
			"upload_id":           id,
			"chunk_bytes":         req.ChunkBytes,
			"total_chunks":        numChunks,
			"received_bitmap_b64": bmB64,
		})
	})

	mux.HandleFunc("/drive/v1/uploads/", func(w http.ResponseWriter, r *http.Request) {
		s.httpHits.Add(1)
		if _, ok := s.authPrincipal(r); !ok {
			writeJSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/drive/v1/uploads/")
		parts := strings.Split(rest, "/")
		if len(parts) == 3 && parts[1] == "chunks" && r.Method == http.MethodPut {
			if s.maybeDropConn(w) {
				return
			}
			id := parts[0]
			idx, err := strconv.Atoi(parts[2])
			if err != nil {
				writeJSON(w, 400, map[string]string{"error": "bad index"})
				return
			}
			body, _ := io.ReadAll(r.Body)
			want := strings.ToLower(r.Header.Get("X-Chunk-SHA256"))
			sum := sha256.Sum256(body)
			if want != hex.EncodeToString(sum[:]) {
				writeJSON(w, 400, map[string]string{"error": "chunk sha256 mismatch"})
				return
			}
			s.mu.Lock()
			up, ok := s.uploads[id]
			if !ok {
				s.mu.Unlock()
				writeJSON(w, 404, map[string]string{"error": "upload not found"})
				return
			}
			start := int64(idx) * up.chunkBytes
			copy(up.data[start:], body)
			wasGot := up.chunksGot[idx]
			up.chunksGot[idx] = true
			bm, _ := base64.StdEncoding.DecodeString(up.task.ReceivedBitmapB64)
			if idx/8 < len(bm) {
				bm[idx/8] |= 1 << uint(idx%8)
				up.task.ReceivedBitmapB64 = base64.StdEncoding.EncodeToString(bm)
			}
			if !wasGot {
				up.task.TransferredBytes += int64(len(body))
			}
			up.task.UpdatedUnixMs = time.Now().UnixMilli()
			s.mu.Unlock()
			writeJSON(w, 200, map[string]any{"ok": true})
			return
		}
		if len(parts) == 2 && parts[1] == "complete" && r.Method == http.MethodPost {
			id := parts[0]
			s.mu.Lock()
			up, ok := s.uploads[id]
			if !ok {
				s.mu.Unlock()
				writeJSON(w, 404, map[string]string{"error": "upload not found"})
				return
			}
			sum := sha256.Sum256(up.data)
			if hex.EncodeToString(sum[:]) != up.expected {
				s.mu.Unlock()
				writeJSON(w, 400, map[string]string{"error": "full sha256 mismatch"})
				return
			}
			s.files[up.task.TargetPath] = append([]byte{}, up.data...)
			s.fileGen[up.task.TargetPath]++
			delete(s.uploads, id)
			delete(s.tasks, id)
			s.mu.Unlock()
			writeJSON(w, 200, map[string]any{"ok": true})
			return
		}
		writeJSON(w, 404, map[string]string{"error": "route"})
	})

	mux.HandleFunc("/drive/v1/downloads", func(w http.ResponseWriter, r *http.Request) {
		s.httpHits.Add(1)
		p, ok := s.authPrincipal(r)
		if !ok {
			writeJSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		var tid [16]byte
		_, _ = rand.Read(tid[:])
		id := hex.EncodeToString(tid[:])
		targetDir, _ := req["target_dir"].(string)
		task := &taskEntry{
			TaskID:        id,
			TaskKind:      "offline_download",
			KeyID:         p.keyID,
			KeyLabel:      p.keyLabel,
			TargetPath:    targetDir,
			Status:        "active",
			UpdatedUnixMs: time.Now().UnixMilli(),
		}
		s.mu.Lock()
		s.tasks[id] = task
		s.mu.Unlock()
		writeJSON(w, 201, task)
	})

	mux.HandleFunc("/drive/v1/tasks", func(w http.ResponseWriter, r *http.Request) {
		s.httpHits.Add(1)
		if _, ok := s.authPrincipal(r); !ok {
			writeJSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		s.mu.Lock()
		list := make([]*taskEntry, 0, len(s.tasks))
		for _, t := range s.tasks {
			list = append(list, t)
		}
		s.mu.Unlock()
		writeJSON(w, 200, map[string]any{"tasks": list})
	})

	mux.HandleFunc("/drive/v1/tasks/", func(w http.ResponseWriter, r *http.Request) {
		s.httpHits.Add(1)
		if _, ok := s.authPrincipal(r); !ok {
			writeJSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/drive/v1/tasks/")
		parts := strings.Split(rest, "/")
		s.mu.Lock()
		defer s.mu.Unlock()
		t, ok := s.tasks[parts[0]]
		if !ok {
			writeJSON(w, 404, map[string]string{"error": "task not found"})
			return
		}
		if r.Method == http.MethodDelete && len(parts) == 1 {
			delete(s.tasks, parts[0])
			delete(s.uploads, parts[0])
			writeJSON(w, 200, map[string]any{"deleted": parts[0]})
			return
		}
		if r.Method == http.MethodPost && len(parts) == 2 {
			if parts[1] == "pause" {
				t.Status = "paused"
			} else if parts[1] == "resume" {
				t.Status = "active"
			}
			writeJSON(w, 200, t)
			return
		}
		writeJSON(w, 404, map[string]string{"error": "bad task action"})
	})

	mux.HandleFunc("/drive/v1/shares", func(w http.ResponseWriter, r *http.Request) {
		s.httpHits.Add(1)
		if _, ok := s.authPrincipal(r); !ok {
			writeJSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		if r.Method == http.MethodGet {
			s.mu.Lock()
			list := make([]map[string]any, 0, len(s.shares))
			for _, sh := range s.shares {
				// Match real pcd_server store.go: GET /drive/v1/shares omits share_url_path.
				list = append(list, map[string]any{
					"share_id":            sh.ShareID,
					"target_path":         sh.TargetPath,
					"expires_unix_ms":     sh.ExpiresUnixMs,
					"remaining_downloads": sh.RemainingDownloads,
					"max_downloads":       sh.MaxDownloads,
				})
			}
			s.mu.Unlock()
			writeJSON(w, 200, map[string]any{"shares": list})
			return
		}
		if r.Method == http.MethodPost {
			var req struct {
				TargetPath   string `json:"target_path"`
				TTLSeconds   int64  `json:"ttl_seconds"`
				MaxDownloads int    `json:"max_downloads"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			var sid [8]byte
			_, _ = rand.Read(sid[:])
			id := hex.EncodeToString(sid[:])
			sh := &shareEntry{
				ShareID:            id,
				ShareURLPath:       "/drive/s/" + id,
				TargetPath:         req.TargetPath,
				ExpiresUnixMs:      time.Now().Add(time.Duration(req.TTLSeconds) * time.Second).UnixMilli(),
				RemainingDownloads: req.MaxDownloads,
				MaxDownloads:       req.MaxDownloads,
			}
			s.mu.Lock()
			s.shares[id] = sh
			s.mu.Unlock()
			writeJSON(w, 201, sh)
			return
		}
		writeJSON(w, 405, map[string]string{"error": "method"})
	})

	mux.HandleFunc("/drive/v1/shares/", func(w http.ResponseWriter, r *http.Request) {
		s.httpHits.Add(1)
		if _, ok := s.authPrincipal(r); !ok {
			writeJSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		if r.Method == http.MethodDelete {
			id := strings.TrimPrefix(r.URL.Path, "/drive/v1/shares/")
			s.mu.Lock()
			delete(s.shares, id)
			s.mu.Unlock()
			writeJSON(w, 200, map[string]any{"revoked": id})
			return
		}
		writeJSON(w, 405, map[string]string{"error": "method"})
	})

	// Test harness admin endpoint (plain loopback control port, NOT exposed on TLS port).
	return mux
}

func startTLS(srv *harnessServer, mode string) (net.Listener, string, string, *tls.Config, error) {
	var cfg *tls.Config
	var err error
	var cert tls.Certificate = srv.tlsCert
	spki := srv.spkiSHA256Hex
	caCertPEM := ""
	switch mode {
	case "pqc":
		cfg = &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		}
	case "x25519_only":
		cfg = &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519},
		}
	case "p256_only":
		cfg = &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.CurveP256},
		}
	case "tls12_only":
		cfg = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
		}
	case "rogue_ca":
		caKey, caCert, caDER, e := makeCA()
		if e != nil {
			return nil, "", "", nil, e
		}
		caCertPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
		cert, spki, err = makeSelfSignedCert("127.0.0.1", caKey, caCert)
		if err != nil {
			return nil, "", "", nil, err
		}
		cfg = &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		}
	default:
		return nil, "", "", nil, fmt.Errorf("unknown mode: %s", mode)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", "", nil, err
	}
	ln := tls.NewListener(rawLn, cfg)
	hs := &http.Server{Handler: srv.handler()}
	go func() { _ = hs.Serve(ln) }()
	return ln, spki, caCertPEM, cfg, nil
}

func runSignClientCLI() {
	var req struct {
		Ed25519SeedB64 string `json:"ed25519_seed_b64"`
		MLDSA65SeedB64 string `json:"mldsa65_seed_b64"`
		Message        string `json:"message"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	edSeed, err := base64.StdEncoding.DecodeString(req.Ed25519SeedB64)
	if err != nil || len(edSeed) != ed25519.SeedSize {
		fmt.Fprintln(os.Stderr, "bad ed25519 seed")
		os.Exit(2)
	}
	mlSeed, err := base64.StdEncoding.DecodeString(req.MLDSA65SeedB64)
	if err != nil || len(mlSeed) != mldsa.PrivateKeySize {
		fmt.Fprintln(os.Stderr, "bad mldsa65 seed")
		os.Exit(2)
	}
	edPriv := ed25519.NewKeyFromSeed(edSeed)
	edSig := ed25519.Sign(edPriv, []byte(req.Message))
	mlPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mlSeed)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	mlSig, err := mlPriv.SignDeterministic([]byte(req.Message), &mldsa.Options{})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]string{
		"ed25519_sig": base64.StdEncoding.EncodeToString(edSig),
		"mldsa65_sig": base64.StdEncoding.EncodeToString(mlSig),
	})
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--sign-client" {
		runSignClientCLI()
		return
	}
	srv, err := newHarnessServer()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	pqcLn, _, _, _, err := startTLS(srv, "pqc")
	if err != nil {
		os.Exit(1)
	}
	defer pqcLn.Close()
	pqcLanLn, _, _, _, err := startTLS(srv, "pqc")
	if err != nil {
		os.Exit(1)
	}
	defer pqcLanLn.Close()
	x25519Ln, _, _, _, err := startTLS(srv, "x25519_only")
	if err != nil {
		os.Exit(1)
	}
	defer x25519Ln.Close()
	p256Ln, _, _, _, err := startTLS(srv, "p256_only")
	if err != nil {
		os.Exit(1)
	}
	defer p256Ln.Close()
	tls12Ln, _, _, _, err := startTLS(srv, "tls12_only")
	if err != nil {
		os.Exit(1)
	}
	defer tls12Ln.Close()
	rogueLn, rogueSpki, rogueCAPem, _, err := startTLS(srv, "rogue_ca")
	if err != nil {
		os.Exit(1)
	}
	defer rogueLn.Close()

	// Control HTTP API on plain loopback strictly for test orchestration.
	ctrlMux := http.NewServeMux()
	ctrlMux.HandleFunc("/ctrl/seed_key", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			KeyLabel   string `json:"key_label"`
			Ed25519Pub string `json:"ed25519_pub"`
			MLDSA65Pub string `json:"mldsa65_pub"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		edRaw, _ := base64.StdEncoding.DecodeString(req.Ed25519Pub)
		mlRaw, _ := base64.StdEncoding.DecodeString(req.MLDSA65Pub)
		kid := computeKeyID(edRaw, mlRaw)
		srv.mu.Lock()
		srv.keys[kid] = &deviceKey{KeyID: kid, KeyLabel: req.KeyLabel, Ed25519Pub: req.Ed25519Pub, MLDSA65Pub: req.MLDSA65Pub, CreatedMs: time.Now().UnixMilli(), edPubRaw: edRaw, mlPubRaw: mlRaw}
		srv.mu.Unlock()
		writeJSON(w, 200, map[string]any{"key_id": kid})
	})
	ctrlMux.HandleFunc("/ctrl/clear_keys", func(w http.ResponseWriter, r *http.Request) {
		srv.mu.Lock()
		srv.keys = map[string]*deviceKey{}
		srv.sessions = map[string]*sessionEntry{}
		srv.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	ctrlMux.HandleFunc("/ctrl/tamper_sig", func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("on") == "1"
		srv.tamperServerSig.Store(v)
		writeJSON(w, 200, map[string]any{"tamper": v})
	})
	ctrlMux.HandleFunc("/ctrl/tamper_challenge_field", func(w http.ResponseWriter, r *http.Request) {
		f := r.URL.Query().Get("field")
		if f == "none" {
			f = ""
		}
		srv.tamperChallengeField.Store(f)
		writeJSON(w, 200, map[string]any{"field": f})
	})
	ctrlMux.HandleFunc("/ctrl/drop_next", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.ParseInt(r.URL.Query().Get("n"), 10, 64)
		if n < 0 {
			n = 0
		}
		srv.dropNextHits.Store(n)
		writeJSON(w, 200, map[string]any{"drop_next": n})
	})
	ctrlMux.HandleFunc("/ctrl/omit_etag_next", func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("on") == "1"
		srv.omitEtagOnce.Store(v)
		writeJSON(w, 200, map[string]any{"omit_etag_next": v})
	})
	ctrlMux.HandleFunc("/ctrl/put_synthetic_file", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Query().Get("path")
		sz, err := strconv.Atoi(r.URL.Query().Get("size"))
		if err != nil || sz < 0 || sz > 64*1024*1024 {
			writeJSON(w, 400, map[string]string{"error": "bad size"})
			return
		}
		seed, _ := strconv.ParseUint(r.URL.Query().Get("seed"), 10, 64)
		data := make([]byte, sz)
		state := seed ^ 0x9e3779b97f4a7c15
		for i := 0; i < sz; i++ {
			state = state*6364136223846793005 + 1442695040888963407
			data[i] = byte(state >> 33)
		}
		sum := sha256.Sum256(data)
		srv.mu.Lock()
		srv.files[path] = data
		srv.fileGen[path]++
		etag := srv.strongEtag(path)
		srv.mu.Unlock()
		writeJSON(w, 200, map[string]any{"path": path, "size": sz, "etag": etag, "sha256": hex.EncodeToString(sum[:])})
	})
	ctrlMux.HandleFunc("/ctrl/stage_replace_on_range", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Query().Get("path")
		sz, err := strconv.Atoi(r.URL.Query().Get("size"))
		if err != nil || sz < 0 || sz > 64*1024*1024 {
			writeJSON(w, 400, map[string]string{"error": "bad size"})
			return
		}
		seed, _ := strconv.ParseUint(r.URL.Query().Get("seed"), 10, 64)
		data := make([]byte, sz)
		state := seed ^ 0x9e3779b97f4a7c15
		for i := 0; i < sz; i++ {
			state = state*6364136223846793005 + 1442695040888963407
			data[i] = byte(state >> 33)
		}
		sum := sha256.Sum256(data)
		srv.mu.Lock()
		srv.pendingReplace[path] = data
		srv.mu.Unlock()
		writeJSON(w, 200, map[string]any{"path": path, "size": sz, "sha256": hex.EncodeToString(sum[:])})
	})
	ctrlMux.HandleFunc("/ctrl/set_fs_strong", func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("strong") == "1"
		srv.fsStrong.Store(v)
		writeJSON(w, 200, map[string]any{"fs_strong": v})
	})
	ctrlMux.HandleFunc("/ctrl/set_lan", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Lan []string `json:"lan_endpoints"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		srv.mu.Lock()
		srv.lanAddrs = req.Lan
		srv.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	ctrlMux.HandleFunc("/ctrl/put_file", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Query().Get("path")
		data, _ := io.ReadAll(r.Body)
		srv.mu.Lock()
		srv.files[path] = data
		srv.fileGen[path]++
		etag := srv.strongEtag(path)
		srv.mu.Unlock()
		writeJSON(w, 200, map[string]any{"path": path, "size": len(data), "etag": etag})
	})
	ctrlMux.HandleFunc("/ctrl/stats", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{
			"http_hits":         srv.httpHits.Load(),
			"if_range_200_hits": srv.ifRange200Count.Load(),
		})
	})
	ctrlMux.HandleFunc("/ctrl/reset_hits", func(w http.ResponseWriter, r *http.Request) {
		srv.httpHits.Store(0)
		writeJSON(w, 200, map[string]any{"ok": true})
	})

	ctrlLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.Exit(1)
	}
	defer ctrlLn.Close()
	go func() { _ = http.Serve(ctrlLn, ctrlMux) }()

	// Emit discovery JSON line to stdout for parent test runner.
	ready := map[string]any{
		"ctrl_addr":             ctrlLn.Addr().String(),
		"pqc_addr":              pqcLn.Addr().String(),
		"pqc_lan_addr":          pqcLanLn.Addr().String(),
		"x25519_addr":           x25519Ln.Addr().String(),
		"p256_addr":             p256Ln.Addr().String(),
		"tls12_addr":            tls12Ln.Addr().String(),
		"rogue_ca_addr":         rogueLn.Addr().String(),
		"rogue_spki_sha256":     rogueSpki,
		"rogue_ca_cert_pem":     rogueCAPem,
		"server_spki_sha256":    srv.spkiSHA256Hex,
		"server_mldsa65_sha256": srv.mldsaSHA256Hex,
	}
	enc, _ := json.Marshal(ready)
	fmt.Println(string(enc))
	_ = os.Stdout.Sync()

	// Block until stdin closes.
	_, _ = io.Copy(io.Discard, os.Stdin)
}
