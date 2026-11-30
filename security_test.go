package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEncryption(t *testing.T) {
	t.Setenv("NOT_MY_KEY", "test-only")
	p := []byte("private key")
	a, e := encryptKey(p)
	if e != nil {
		t.Fatal(e)
	}
	b, e := encryptKey(p)
	if e != nil || bytes.Equal(a, b) {
		t.Fatal("nonce reuse")
	}
	v, e := decryptKey(a)
	if e != nil || !bytes.Equal(v, p) {
		t.Fatal("round trip")
	}
	a[len(a)-1] ^= 1
	if _, e = decryptKey(a); e == nil {
		t.Fatal("tampering accepted")
	}
}
func TestRegistrationAndLogging(t *testing.T) {
	s, _ := setup(t)
	r := createRouter(s)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", "/register", strings.NewReader(`{"username":"alice","email":"alice@example.com"}`)))
	if w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	var p map[string]string
	if e := json.Unmarshal(w.Body.Bytes(), &p); e != nil {
		t.Fatal(e)
	}
	var h string
	if e := s.db.QueryRow(`SELECT password_hash FROM users WHERE username=?`, "alice").Scan(&h); e != nil || !verifyPassword(p["password"], h) {
		t.Fatal("password hash")
	}
	w = httptest.NewRecorder()
	q := httptest.NewRequest("POST", "/auth", nil)
	q.SetBasicAuth("alice", p["password"])
	r.ServeHTTP(w, q)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var n int
	if e := s.db.QueryRow(`SELECT COUNT(*) FROM auth_logs WHERE user_id IS NOT NULL`).Scan(&n); e != nil || n != 1 {
		t.Fatal("missing log")
	}
}
func TestLimiter(t *testing.T) {
	var l requestLimiter
	for i := 0; i < 10; i++ {
		if !l.allow() {
			t.Fatal("early limit")
		}
	}
	if l.allow() {
		t.Fatal("limit not enforced")
	}
}
