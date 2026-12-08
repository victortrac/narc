package auth

import (
	"errors"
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

func TestMiddlewareConstantTimeComparisonEdgeCases(t *testing.T) {
	validToken := "abcdef0123456789"
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	cases := []struct {
		name       string
		valid      string
		authHeader string
		wantCode   int
	}{
		{
			name:       "exact match",
			valid:      validToken,
			authHeader: "Bearer " + validToken,
			wantCode:   http.StatusOK,
		},
		{
			name:       "same length last byte mismatch",
			valid:      validToken,
			authHeader: "Bearer abcdef0123456780",
			wantCode:   http.StatusUnauthorized,
		},
		{
			name:       "prefix of valid token",
			valid:      validToken,
			authHeader: "Bearer abcdef012345678",
			wantCode:   http.StatusUnauthorized,
		},
		{
			name:       "valid token with trailing char",
			valid:      validToken,
			authHeader: "Bearer " + validToken + "x",
			wantCode:   http.StatusUnauthorized,
		},
		{
			name:       "empty valid token rejected",
			valid:      "",
			authHeader: "Bearer ",
			wantCode:   http.StatusUnauthorized,
		},
		{
			name:       "wrong scheme rejected",
			valid:      validToken,
			authHeader: "Basic " + validToken,
			wantCode:   http.StatusUnauthorized,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handler := Middleware(tc.valid)(okHandler)
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Authorization", tc.authHeader)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", rr.Code, tc.wantCode)
			}
		})
	}
}

func TestBootstrapURLUsesFragmentToken(t *testing.T) {
	url := BootstrapURL(8844, "my-secret-token")

	if url != "http://127.0.0.1:8844#token=my-secret-token" {
		t.Fatalf("BootstrapURL() = %q, want fragment bootstrap URL", url)
	}
}

func TestReadTokenMissingDoesNotCreateDirOrFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing-config-dir")

	_, err := ReadToken(dir)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadToken() error = %v, want errors.Is(err, os.ErrNotExist)", err)
	}
	if _, statErr := os.Stat(dir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected ReadToken not to create config dir %s, stat err = %v", dir, statErr)
	}
}

func TestReadTokenMissingFileInExistingDir(t *testing.T) {
	dir := t.TempDir()

	_, err := ReadToken(dir)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadToken() error = %v, want errors.Is(err, os.ErrNotExist)", err)
	}
	tokenPath := filepath.Join(dir, tokenFile)
	if _, statErr := os.Stat(tokenPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected ReadToken not to create %s, stat err = %v", tokenPath, statErr)
	}
}

func TestReadTokenEmptyFileReturnsError(t *testing.T) {
	dir := t.TempDir()
	tokenPath := filepath.Join(dir, tokenFile)
	if err := os.WriteFile(tokenPath, []byte("  \n\t "), 0600); err != nil {
		t.Fatalf("WriteFile() error: %v", err)
	}

	_, err := ReadToken(dir)
	if err == nil {
		t.Fatal("ReadToken() expected error for empty token file, got nil")
	}
	if errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadToken() unexpected os.ErrNotExist for empty token file: %v", err)
	}
}

func TestReadTokenReturnsTrimmedExistingToken(t *testing.T) {
	dir := t.TempDir()
	tokenPath := filepath.Join(dir, tokenFile)
	if err := os.WriteFile(tokenPath, []byte("  test-token-value\n"), 0600); err != nil {
		t.Fatalf("WriteFile() error: %v", err)
	}

	token, err := ReadToken(dir)
	if err != nil {
		t.Fatalf("ReadToken() error: %v", err)
	}
	if token != "test-token-value" {
		t.Fatalf("ReadToken() = %q, want %q", token, "test-token-value")
	}
}
