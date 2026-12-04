package main

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"pqc-login-demo/internal/pq"
)

type client struct {
	t    *testing.T
	c    *http.Client
	base string
}

func (c *client) post(path string, body any) (int, map[string]any) {
	b, _ := json.Marshal(body)
	r, err := c.c.Post(c.base+path, "application/json", strings.NewReader(string(b)))
	if err != nil {
		c.t.Fatal(err)
	}
	defer r.Body.Close()
	var m map[string]any
	json.NewDecoder(r.Body).Decode(&m)
	return r.StatusCode, m
}

func seedOf(t *testing.T, pw string, salt []byte) []byte {
	s, err := pbkdf2.Key(sha256.New, pw, salt, 1000, pq.SeedSize) // テストでは反復を減らす
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func b64s(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func unb(s any) []byte     { b, _ := base64.StdEncoding.DecodeString(s.(string)); return b }

// PQ専用TLS上で、登録 → チャレンジ署名ログイン → /api/me を通しで確認する。
func TestRegisterAndSignatureLogin(t *testing.T) {
	dir := t.TempDir()
	cert, err := loadOrCreateCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	store, _ := NewStore(dir + "/pq_users.json")
	app := NewApp(store)
	ts := httptest.NewUnstartedServer(newMux(app, "web"))
	ts.TLS = newTLSConfig(cert, app)
	ts.StartTLS()
	defer ts.Close()

	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	mk := func(curves ...tls.CurveID) *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13, CurvePreferences: curves}}}
	}
	if _, err := mk(tls.X25519).Get(ts.URL + "/api/me"); err == nil {
		t.Fatal("classic-only client must be rejected")
	}
	cl := &client{t, mk(tls.X25519MLKEM768), ts.URL}

	// 登録: クライアントがシードから公開鍵を作る (パスワードは送らない)
	salt := make([]byte, 16)
	copy(salt, "0123456789abcdef")
	pub, err := pq.PublicKeyFromSeed(seedOf(t, "correct horse", salt))
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := cl.post("/api/pq/register", map[string]string{"username": "alice", "salt": b64s(salt), "publicKey": b64s(pub)}); code != 201 {
		t.Fatalf("register %d", code)
	}
	if code, _ := cl.post("/api/pq/register", map[string]string{"username": "ALICE", "salt": b64s(salt), "publicKey": b64s(pub)}); code != 409 {
		t.Fatalf("dup %d", code)
	}
	if code, _ := cl.post("/api/pq/register", map[string]string{"username": "bob", "salt": b64s(salt), "publicKey": "AAAA"}); code != 400 {
		t.Fatalf("bad key %d", code)
	}

	login := func(user, pw string) int {
		_, ch := cl.post("/api/pq/challenge", map[string]string{"username": user})
		seed := seedOf(t, pw, unb(ch["salt"]))
		sig, err := pq.Sign(seed, pq.Message(user, unb(ch["nonce"])))
		if err != nil {
			t.Fatal(err)
		}
		code, _ := cl.post("/api/pq/login", map[string]string{"challenge_id": ch["challenge_id"].(string), "signature": b64s(sig)})
		return code
	}
	if c := login("alice", "wrong password"); c != 401 {
		t.Fatalf("wrong pw %d", c)
	}
	if c := login("nobody", "whatever"); c != 401 {
		t.Fatalf("unknown user %d", c)
	}
	if c := login("alice", "correct horse"); c != 200 {
		t.Fatalf("login %d", c)
	}

	// チャレンジはワンタイム: 同じ署名の再送は拒否
	_, ch := cl.post("/api/pq/challenge", map[string]string{"username": "alice"})
	sig, _ := pq.Sign(seedOf(t, "correct horse", unb(ch["salt"])), pq.Message("alice", unb(ch["nonce"])))
	body := map[string]string{"challenge_id": ch["challenge_id"].(string), "signature": b64s(sig)}
	if c, _ := cl.post("/api/pq/login", body); c != 200 {
		t.Fatalf("first %d", c)
	}
	if c, _ := cl.post("/api/pq/login", body); c != 401 {
		t.Fatalf("replay %d", c)
	}
}
