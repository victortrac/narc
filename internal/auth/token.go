package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/victortrac/narc/internal/userctx"
)

const tokenFile = "auth_token"

// BootstrapURL returns the local UI URL with a one-time fragment token.
func BootstrapURL(port int, token string) string {
	return fmt.Sprintf("http://127.0.0.1:%d#token=%s", port, token)
}

// ReadToken reads an existing auth token from configDir/auth_token without
// creating configDir or generating a new token file. It returns an error
// wrapping os.ErrNotExist if the token file is absent, or an error if empty.
func ReadToken(configDir string) (string, error) {
	tokenPath := filepath.Join(configDir, tokenFile)
	data, err := os.ReadFile(tokenPath)
	if err != nil {
		return "", fmt.Errorf("reading auth token: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("auth token file %s is empty", tokenPath)
	}
	return token, nil
}

// EnsureToken reads an existing auth token from configDir/auth_token, or
// generates a new one (32 random bytes, hex-encoded) and saves it with 0600
// permissions. It returns the token string.
func EnsureToken(configDir string) (string, error) {
	token, err := ReadToken(configDir)
	if err == nil {
		return token, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	tokenPath := filepath.Join(configDir, tokenFile)

	// Generate a new token: 32 random bytes -> 64-char hex string.
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token = hex.EncodeToString(raw)

	if err := userctx.WriteFileOwned(tokenPath, []byte(token), 0600); err != nil {
		return "", err
	}
	return token, nil
}

// Middleware returns an HTTP middleware that rejects requests whose
// Authorization header does not carry the valid Bearer token with 401.
func Middleware(validToken string) func(http.Handler) http.Handler {
	validTokenBytes := []byte(validToken)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			const prefix = "Bearer "
			if !strings.HasPrefix(authHeader, prefix) {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
			token := authHeader[len(prefix):]
			if len(validTokenBytes) == 0 || subtle.ConstantTimeCompare([]byte(token), validTokenBytes) != 1 {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
