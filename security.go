package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/crypto/argon2"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

func keyCipher() (cipher.AEAD, error) {
	secret := os.Getenv("NOT_MY_KEY")
	if secret == "" {
		return nil, errors.New("NOT_MY_KEY must be set")
	}
	key := sha256.Sum256([]byte(secret))
	b, e := aes.NewCipher(key[:])
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(b)
}
func encryptKey(data []byte) ([]byte, error) {
	a, e := keyCipher()
	if e != nil {
		return nil, e
	}
	n := make([]byte, a.NonceSize())
	if _, e = rand.Read(n); e != nil {
		return nil, e
	}
	return a.Seal(n, n, data, nil), nil
}
func decryptKey(data []byte) ([]byte, error) {
	a, e := keyCipher()
	if e != nil {
		return nil, e
	}
	n := a.NonceSize()
	if len(data) < n {
		return nil, errors.New("invalid ciphertext")
	}
	return a.Open(nil, data[:n], data[n:], nil)
}
func initSecurity(db *sql.DB) error {
	if _, e := keyCipher(); e != nil {
		return e
	}
	_, e := db.Exec(`PRAGMA foreign_keys=ON; CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE,password_hash TEXT NOT NULL,email TEXT UNIQUE,date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,last_login TIMESTAMP); CREATE TABLE IF NOT EXISTS auth_logs(id INTEGER PRIMARY KEY AUTOINCREMENT,request_ip TEXT NOT NULL,request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,user_id INTEGER,FOREIGN KEY(user_id) REFERENCES users(id));`)
	if e != nil {
		return e
	}
	// Reject legacy plaintext or wrong-key databases rather than silently losing keys.
	rows, e := db.Query(`SELECT key FROM keys`)
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var b []byte
		if e = rows.Scan(&b); e != nil {
			return e
		}
		if _, e = decryptKey(b); e != nil {
			return errors.New("existing keys cannot be decrypted; use a fresh database or migrate offline")
		}
	}
	return rows.Err()
}
func uuidPassword() (string, error) {
	b := make([]byte, 16)
	if _, e := rand.Read(b); e != nil {
		return "", e
	}
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}
func hashPassword(p string) (string, error) {
	salt := make([]byte, 16)
	if _, e := rand.Read(salt); e != nil {
		return "", e
	}
	h := argon2.IDKey([]byte(p), salt, 2, 19456, 1, 32)
	return fmt.Sprintf("$argon2id$v=19$m=19456,t=2,p=1$%s$%s", base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(h)), nil
}
func verifyPassword(p, h string) bool {
	parts := strings.Split(h, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" || parts[3] != "m=19456,t=2,p=1" {
		return false
	}
	salt, e := base64.RawStdEncoding.DecodeString(parts[4])
	if e != nil || len(salt) != 16 {
		return false
	}
	want, e := base64.RawStdEncoding.DecodeString(parts[5])
	if e != nil || len(want) != 32 {
		return false
	}
	return subtle.ConstantTimeCompare(want, argon2.IDKey([]byte(p), salt, 2, 19456, 1, 32)) == 1
}
func (s *Server) registerHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}
	var u struct {
		Username string `json:"username"`
		Email    string `json:"email"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&u) != nil || strings.TrimSpace(u.Username) == "" || strings.TrimSpace(u.Email) == "" {
		http.Error(w, "invalid registration", 400)
		return
	}
	p, e := uuidPassword()
	if e != nil {
		http.Error(w, "registration failed", 500)
		return
	}
	h, e := hashPassword(p)
	if e != nil {
		http.Error(w, "registration failed", 500)
		return
	}
	if _, e = s.db.Exec(`INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`, u.Username, u.Email, h); e != nil {
		http.Error(w, "registration failed", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(201)
	json.NewEncoder(w).Encode(map[string]string{"password": p})
}
func (s *Server) authUser(r *http.Request) (string, sql.NullInt64, error) {
	u, p, ok := r.BasicAuth()
	if !ok {
		var v struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		e := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&v)
		if e != nil && e != io.EOF {
			return "", sql.NullInt64{}, e
		}
		u, p = v.Username, v.Password
	}
	if u == "" && p == "" {
		return "userABC", sql.NullInt64{}, nil
	}
	var id int64
	var h string
	e := s.db.QueryRow(`SELECT id,password_hash FROM users WHERE username=?`, u).Scan(&id, &h)
	if e != nil || !verifyPassword(p, h) {
		return "", sql.NullInt64{}, errors.New("invalid credentials")
	}
	return u, sql.NullInt64{Int64: id, Valid: true}, nil
}
func (s *Server) logAuth(r *http.Request, id sql.NullInt64) error {
	ip, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil {
		ip = r.RemoteAddr
	}
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.Exec(`INSERT INTO auth_logs(request_ip,user_id) VALUES(?,?)`, ip, id); e != nil {
		return e
	}
	if id.Valid {
		if _, e = tx.Exec(`UPDATE users SET last_login=CURRENT_TIMESTAMP WHERE id=?`, id.Int64); e != nil {
			return e
		}
	}
	return tx.Commit()
}

type requestLimiter struct {
	mu    sync.Mutex
	times []time.Time
}

func (l *requestLimiter) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for len(l.times) > 0 && now.Sub(l.times[0]) >= time.Second {
		l.times = l.times[1:]
	}
	if len(l.times) >= 10 {
		return false
	}
	l.times = append(l.times, now)
	return true
}
