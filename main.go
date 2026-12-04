// ポスト量子署名 (ML-DSA) ログインのデモサーバー。
//   - 通信: TLS 1.3 + X25519MLKEM768 (PQハイブリッド鍵交換) のみ許可
//   - 認証: パスワードはサーバーに送らない。ブラウザがパスワードから ML-DSA 鍵を導出し、
//     サーバーには「公開鍵」だけを登録。ログイン時はサーバーのチャレンジに署名して証明する。
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"pqc-login-demo/internal/pq"
)

const (
	sessionTTL   = time.Hour
	challengeTTL = time.Minute
	cookieName   = "pqc_login_session"
	maxBodySize  = 16 << 10
	saltSize     = 16
	nonceSize    = 32
)

var userRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{3,32}$`)

// ---------- ユーザー保存 (JSONファイル。保存するのは公開鍵のみ) ----------

type User struct {
	Username  string `json:"username"`
	Salt      string `json:"salt"`       // パスワード→シード導出用 (base64)
	PublicKey string `json:"public_key"` // ML-DSA 公開鍵 (base64)
	Algorithm string `json:"algorithm"`
	CreatedAt string `json:"created_at"`
}

type Store struct {
	mu    sync.Mutex
	path  string
	users map[string]User
}

func NewStore(path string) (*Store, error) {
	s := &Store{path: path, users: map[string]User{}}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, s.saveLocked()
	}
	if err != nil {
		return nil, err
	}
	var list []User
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, err
	}
	for _, u := range list {
		s.users[strings.ToLower(u.Username)] = u
	}
	return s, nil
}

func (s *Store) saveLocked() error {
	list := make([]User, 0, len(s.users))
	for _, u := range s.users {
		list = append(list, u)
	}
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

var errExists = errors.New("exists")

func (s *Store) Create(u User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := strings.ToLower(u.Username)
	if _, ok := s.users[k]; ok {
		return errExists
	}
	s.users[k] = u
	return s.saveLocked()
}

func (s *Store) Get(name string) (User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[strings.ToLower(name)]
	return u, ok
}

// ---------- セッション / チャレンジ (メモリ) ----------

type sess struct {
	user    string
	sigSize int
	exp     time.Time
}

type challenge struct {
	user  string
	nonce []byte
	exp   time.Time
}

type App struct {
	store *Store

	mu         sync.Mutex
	sessions   map[string]sess
	challenges map[string]challenge
	fakeKey    []byte // 存在しないユーザーにも一貫したソルトを返すための鍵

	offered sync.Map // RemoteAddr -> offer
}

type offer struct {
	groups []string
	pq     bool
}

func recordOffer(a *App, h *tls.ClientHelloInfo) {
	o := offer{}
	for _, c := range h.SupportedCurves {
		o.groups = append(o.groups, c.String())
		if c == tls.X25519MLKEM768 {
			o.pq = true
		}
	}
	a.offered.Store(h.Conn.RemoteAddr().String(), o)
}

func NewApp(store *Store) *App {
	k := make([]byte, 32)
	rand.Read(k)
	return &App{store: store, sessions: map[string]sess{}, challenges: map[string]challenge{}, fakeKey: k}
}

func randToken(n int) []byte { b := make([]byte, n); rand.Read(b); return b }

// 存在しないユーザー名でも「ソルトが返る」ようにして、ユーザーの有無を悟らせない。
func (a *App) fakeSalt(username string) []byte {
	m := hmac.New(sha256.New, a.fakeKey)
	m.Write([]byte(strings.ToLower(username)))
	return m.Sum(nil)[:saltSize]
}

func (a *App) gc() { // a.mu を持った状態で呼ぶ
	now := time.Now()
	for k, c := range a.challenges {
		if now.After(c.exp) {
			delete(a.challenges, k)
		}
	}
	for k, s := range a.sessions {
		if now.After(s.exp) {
			delete(a.sessions, k)
		}
	}
}

// ---------- HTTP ----------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func errJSON(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		errJSON(w, 415, "JSONで送信してください")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodySize)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		errJSON(w, 400, "リクエストが不正です")
		return false
	}
	return true
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// POST /api/pq/register : ユーザー名・ソルト・公開鍵を登録 (パスワードは受け取らない)
func (a *App) register(w http.ResponseWriter, r *http.Request) {
	var in struct{ Username, Salt, PublicKey string }
	if !readJSON(w, r, &in) {
		return
	}
	if !userRe.MatchString(in.Username) {
		errJSON(w, 400, "ユーザー名は3〜32文字の英数字・._-のみ使えます")
		return
	}
	salt, err1 := base64.StdEncoding.DecodeString(in.Salt)
	pub, err2 := base64.StdEncoding.DecodeString(in.PublicKey)
	if err1 != nil || err2 != nil || len(salt) != saltSize {
		errJSON(w, 400, "ソルトまたは公開鍵の形式が不正です")
		return
	}
	if err := pq.CheckPublicKey(pub); err != nil {
		errJSON(w, 400, "公開鍵が不正です: "+err.Error())
		return
	}
	name, _, _ := pq.Info()
	switch err := a.store.Create(User{in.Username, in.Salt, in.PublicKey, name, time.Now().UTC().Format(time.RFC3339)}); {
	case errors.Is(err, errExists):
		errJSON(w, 409, "そのユーザー名は既に使われています")
	case err != nil:
		log.Println("create:", err)
		errJSON(w, 500, "保存に失敗しました")
	default:
		writeJSON(w, 201, map[string]any{"ok": "created", "public_key_size": len(pub)})
	}
}

// POST /api/pq/challenge : ソルトとランダムなnonce(チャレンジ)を返す
func (a *App) challenge(w http.ResponseWriter, r *http.Request) {
	var in struct{ Username string }
	if !readJSON(w, r, &in) {
		return
	}
	salt := a.fakeSalt(in.Username)
	if u, ok := a.store.Get(in.Username); ok {
		salt, _ = base64.StdEncoding.DecodeString(u.Salt)
	}
	id := base64.RawURLEncoding.EncodeToString(randToken(16))
	nonce := randToken(nonceSize)
	a.mu.Lock()
	a.gc()
	a.challenges[id] = challenge{in.Username, nonce, time.Now().Add(challengeTTL)}
	a.mu.Unlock()
	writeJSON(w, 200, map[string]string{"challenge_id": id, "nonce": b64(nonce), "salt": b64(salt)})
}

// POST /api/pq/login : チャレンジへの ML-DSA 署名を検証してセッション発行
func (a *App) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ChallengeID string `json:"challenge_id"`
		Signature   string `json:"signature"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	a.mu.Lock()
	c, ok := a.challenges[in.ChallengeID]
	delete(a.challenges, in.ChallengeID) // ワンタイム
	a.mu.Unlock()
	fail := func() {
		time.Sleep(300 * time.Millisecond)
		errJSON(w, 401, "ユーザー名またはパスワードが違います")
	}
	sig, err := base64.StdEncoding.DecodeString(in.Signature)
	if !ok || err != nil || time.Now().After(c.exp) {
		fail()
		return
	}
	u, found := a.store.Get(c.user)
	if !found {
		fail()
		return
	}
	pub, _ := base64.StdEncoding.DecodeString(u.PublicKey)
	if err := pq.Verify(pub, pq.Message(c.user, c.nonce), sig); err != nil {
		fail()
		return
	}
	token := base64.RawURLEncoding.EncodeToString(randToken(32))
	a.mu.Lock()
	a.sessions[token] = sess{user: u.Username, sigSize: len(sig), exp: time.Now().Add(sessionTTL)}
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: token, Path: "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	writeJSON(w, 200, map[string]any{"ok": "login", "signature_size": len(sig)})
}

func (a *App) session(r *http.Request) (sess, bool) {
	ck, err := r.Cookie(cookieName)
	if err != nil {
		return sess{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[ck.Value]
	if !ok || time.Now().After(s.exp) {
		delete(a.sessions, ck.Value)
		return sess{}, false
	}
	return s, true
}

func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	if ck, err := r.Cookie(cookieName); err == nil {
		a.mu.Lock()
		delete(a.sessions, ck.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true})
	writeJSON(w, 200, map[string]string{"ok": "logout"})
}

func (a *App) me(w http.ResponseWriter, r *http.Request) {
	s, ok := a.session(r)
	if !ok {
		errJSON(w, 401, "unauthorized")
		return
	}
	algo, pkSize, sigSize := pq.Info()
	info := map[string]any{
		"username":                s.user,
		"auth_algorithm":          algo,
		"public_key_size":         pkSize,
		"signature_size":          sigSize,
		"login_signature_size":    s.sigSize,
		"password_sent_to_server": false,
	}
	if u, ok := a.store.Get(s.user); ok {
		pub, _ := base64.StdEncoding.DecodeString(u.PublicKey)
		head := pub
		if len(head) > 24 {
			head = head[:24]
		}
		info["stored_public_key_head_hex"] = hex.EncodeToString(head) + "…"
	}
	if r.TLS != nil {
		v, _ := a.offered.Load(r.RemoteAddr)
		o, _ := v.(offer)
		info["tls_version"] = tls.VersionName(r.TLS.Version)
		info["cipher_suite"] = tls.CipherSuiteName(r.TLS.CipherSuite)
		info["pq_key_exchange"] = o.pq
		info["key_exchange"] = map[bool]string{true: "X25519MLKEM768 (ハイブリッド: X25519 + ML-KEM-768)", false: "X25519 (従来型)"}[o.pq]
	}
	writeJSON(w, 200, info)
}

func (a *App) guardHome(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := a.session(r); !ok {
			http.Redirect(w, r, "/login.html", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cache-Control", "no-store")
		// WASM の実行に 'wasm-unsafe-eval' が必要。インラインスクリプトは引き続き禁止。
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'")
		next.ServeHTTP(w, r)
	})
}

// ---------- TLS ----------

func loadOrCreateCert(dir string) (tls.Certificate, error) {
	crt, key := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	if c, err := tls.LoadX509KeyPair(crt, key); err == nil {
		return c, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return tls.Certificate{}, err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	sn, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: "localhost", Organization: []string{"PQC Login Demo"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	kb, _ := x509.MarshalECPrivateKey(priv)
	if err := os.WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return tls.Certificate{}, err
	}
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return tls.Certificate{}, err
	}
	return tls.LoadX509KeyPair(crt, key)
}

// newTLSConfig は PQ 専用 (X25519MLKEM768 のみ) の TLS 1.3 設定。
func newTLSConfig(cert tls.Certificate, app *App) *tls.Config {
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			recordOffer(app, h)
			return nil, nil
		},
	}
}

func newMux(app *App, webDir string) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/pq/register", app.register)
	mux.HandleFunc("POST /api/pq/challenge", app.challenge)
	mux.HandleFunc("POST /api/pq/login", app.login)
	mux.HandleFunc("POST /api/logout", app.logout)
	mux.HandleFunc("GET /api/me", app.me)
	mux.Handle("GET /home.html", app.guardHome(http.FileServer(http.Dir(webDir))))
	mux.Handle("GET /", http.FileServer(http.Dir(webDir)))
	return mux
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func main() {
	dataDir := env("DATA_DIR", "data")
	webDir := env("WEB_DIR", "web")
	httpsAddr := env("HTTPS_ADDR", ":9443")
	httpAddr := env("HTTP_ADDR", ":9080")
	httpsPublic := env("HTTPS_PUBLIC_PORT", "9443")

	store, err := NewStore(filepath.Join(dataDir, "pq_users.json"))
	if err != nil {
		log.Fatal(err)
	}
	cert, err := loadOrCreateCert(filepath.Join(dataDir, "certs"))
	if err != nil {
		log.Fatal(err)
	}
	app := NewApp(store)
	srv := &http.Server{
		Addr: httpsAddr, Handler: secure(newMux(app, webDir)), TLSConfig: newTLSConfig(cert, app),
		ReadHeaderTimeout: 10 * time.Second,
		ConnState: func(c net.Conn, s http.ConnState) {
			if s == http.StateClosed || s == http.StateHijacked {
				app.offered.Delete(c.RemoteAddr().String())
			}
		},
	}
	go func() {
		redir := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host, _, err := net.SplitHostPort(r.Host)
			if err != nil {
				host = r.Host
			}
			http.Redirect(w, r, "https://"+net.JoinHostPort(host, httpsPublic)+r.URL.RequestURI(), http.StatusMovedPermanently)
		})
		log.Println("HTTP redirect on", httpAddr)
		log.Println(http.ListenAndServe(httpAddr, redir))
	}()
	name, pk, sig := pq.Info()
	log.Printf("HTTPS (TLS1.3, PQ-only: X25519MLKEM768) on %s / auth: %s (pk %dB, sig %dB)", httpsAddr, name, pk, sig)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
