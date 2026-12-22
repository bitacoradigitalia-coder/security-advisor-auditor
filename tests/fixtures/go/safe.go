package main

import (
	"crypto/rand"
	"database/sql"
	"net/http"
	"time"
)

// Safe: crypto/rand for security
func safeToken() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

// Safe: HTTP client with timeout
func safeHTTPClient() *http.Client {
	return &http.Client{Timeout: 10 * time.Second}
}

// Safe: HTTP server with timeouts
func safeServer() *http.Server {
	return &http.Server{
		Addr:         ":8080",
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}
}

// Safe: parameterized query
func safeQuery(db *sql.DB, userId string) {
	db.Query("SELECT * FROM users WHERE id = ?", userId)
}
