package auth

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateToken(t *testing.T) {
	dir := t.TempDir()

	token, err := EnsureToken(dir)
	if err != nil {
		t.Fatalf("EnsureToken() error: %v", err)
	}

	// 32 random bytes hex-encoded = 64 chars minimum
	if len(token) < 32 {
		t.Errorf("expected token length >= 32, got %d", len(token))
	}

	// Second call should return the same token (idempotent)
	token2, err := EnsureToken(dir)
	if err != nil {
		t.Fatalf("EnsureToken() second call error: %v", err)
	}
	if token != token2 {
		t.Errorf("expected idempotent token, got different values: %q vs %q", token, token2)
	}
}

func TestTokenFilePermissions(t *testing.T) {
	dir := t.TempDir()

	_, err := EnsureToken(dir)
	if err != nil {
		t.Fatalf("EnsureToken() error: %v", err)
	}

	tokenPath := filepath.Join(dir, "auth_token")
	info, err := os.Stat(tokenPath)
	if err != nil {
		t.Fatalf("failed to stat auth_token: %v", err)
	}

	perm := info.Mode().Perm()
	if perm != 0600 {
		t.Errorf("expected file permissions 0600, got %04o", perm)
	}
}

func TestMiddlewareAllowsValidToken(t *testing.T) {
	validToken := "my-secret-token"
	handler := Middleware(validToken)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+validToken)
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rr.Code)
	}
}

func TestMiddlewareRejectsInvalidToken(t *testing.T) {
	validToken := "my-secret-token"
	handler := Middleware(validToken)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer wrong-token")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", rr.Code)
	}
}

func TestMiddlewareRejectsMissingToken(t *testing.T) {
	validToken := "my-secret-token"
	handler := Middleware(validToken)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", rr.Code)
	}
}

func TestBootstrapURLUsesFragmentToken(t *testing.T) {
	url := BootstrapURL(8844, "my-secret-token")

	if url != "http://127.0.0.1:8844#token=my-secret-token" {
		t.Fatalf("BootstrapURL() = %q, want fragment bootstrap URL", url)
	}
}
