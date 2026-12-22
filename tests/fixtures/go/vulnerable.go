package main

import (
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"
)

// Vulnerable: command injection
 func vulnerableCommand(input string) {
	cmd := exec.Command("sh", "-c", input)
	cmd.Run()
}

// Vulnerable: SQL injection
func vulnerableQuery(db *sql.DB, userId string) {
	query := "SELECT * FROM users WHERE id = " + userId
	db.Query(query)
}

// Vulnerable: TLS skip verify
func vulnerableTLS() {
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	_ = client
}

// Vulnerable: hardcoded password
func vulnerablePassword() {
	password := "SuperSecret123!"
	fmt.Println(password)
}

// Vulnerable: weak random
func vulnerableRandom() {
	token := rand.Intn(1000)
	_ = token
}

// Safe: parameterized query
func safeQuery(db *sql.DB, userId string) {
	db.Query("SELECT * FROM users WHERE id = ?", userId)
}
