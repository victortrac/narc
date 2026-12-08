package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/victortrac/narc/internal/config"
)

func runCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	prevOut := rootCmd.OutOrStdout()
	prevErr := rootCmd.ErrOrStderr()
	prevConfigDir := configDir
	prevStatusNoToken := statusNoToken
	var output bytes.Buffer
	rootCmd.SetOut(&output)
	rootCmd.SetErr(&output)
	configDir = ""
	statusNoToken = false
	rootCmd.SetArgs(args)
	defer func() {
		rootCmd.SetOut(prevOut)
		rootCmd.SetErr(prevErr)
		rootCmd.SetArgs(nil)
		configDir = prevConfigDir
		statusNoToken = prevStatusNoToken
	}()

	err := rootCmd.Execute()
	return output.String(), err
}

func serverPort(t *testing.T, rawURL string) int {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("url.Parse(%q) error: %v", rawURL, err)
	}
	_, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatalf("SplitHostPort(%q) error: %v", u.Host, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("Atoi(%q) error: %v", portStr, err)
	}
	return port
}

func TestRootHelpMentionsVerbosityFlag(t *testing.T) {
	help, err := runCLI(t, "help")
	if err != nil {
		t.Fatalf("Execute() error: %v", err)
	}

	if !strings.Contains(help, "--verbosity") {
		t.Fatalf("expected root help to mention --verbosity, got %q", help)
	}
	if !strings.Contains(help, "narc start --verbosity DEBUG") {
		t.Fatalf("expected root help to include a start verbosity example, got %q", help)
	}
}

func TestResolveConfiguredPort(t *testing.T) {
	defaultPort := config.Default().Port

	t.Run("missing config does not create file", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "missing")
		if got := resolveConfiguredPort(dir); got != defaultPort {
			t.Fatalf("resolveConfiguredPort() = %d, want %d", got, defaultPort)
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected dir %s not to be created, stat err = %v", dir, err)
		}
	})

	t.Run("custom port from config.yaml", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("port: 9901\n"), 0644); err != nil {
			t.Fatalf("WriteFile() error: %v", err)
		}
		if got := resolveConfiguredPort(dir); got != 9901 {
			t.Fatalf("resolveConfiguredPort() = %d, want 9901", got)
		}
	})

	t.Run("non-positive port falls back to default", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("port: 0\n"), 0644); err != nil {
			t.Fatalf("WriteFile() error: %v", err)
		}
		if got := resolveConfiguredPort(dir); got != defaultPort {
			t.Fatalf("resolveConfiguredPort() = %d, want %d", got, defaultPort)
		}
	})

	t.Run("invalid yaml falls back to default", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("port: [bad\n"), 0644); err != nil {
			t.Fatalf("WriteFile() error: %v", err)
		}
		if got := resolveConfiguredPort(dir); got != defaultPort {
			t.Fatalf("resolveConfiguredPort() = %d, want %d", got, defaultPort)
		}
	})
}

func TestStatusHTTPClientHasTimeout(t *testing.T) {
	if statusHTTPClient == nil {
		t.Fatal("statusHTTPClient must not be nil")
	}
	if statusHTTPClient.Timeout != 2*time.Second {
		t.Fatalf("statusHTTPClient.Timeout = %v, want 2s", statusHTTPClient.Timeout)
	}
}

func TestStatusCmdReadOnlyWhenAuthTokenMissing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "uninitialized")

	out, err := runCLI(t, "--config-dir", dir, "status")
	if err != nil {
		t.Fatalf("status error: %v", err)
	}
	if !strings.Contains(out, "not running") {
		t.Fatalf("expected not running status output, got %q", out)
	}
	if _, statErr := os.Stat(dir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected status not to create %s, stat err = %v", dir, statErr)
	}

	existingDir := t.TempDir()
	out, err = runCLI(t, "--config-dir", existingDir, "status")
	if err != nil {
		t.Fatalf("status error: %v", err)
	}
	if !strings.Contains(out, "not running") {
		t.Fatalf("expected not running status output, got %q", out)
	}
	for _, name := range []string{"auth_token", "config.yaml"} {
		if _, statErr := os.Stat(filepath.Join(existingDir, name)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected status not to create %s, stat err = %v", name, statErr)
		}
	}
}

func TestStatusCmdCustomPortSuccess(t *testing.T) {
	const token = "secret-cli-token"
	var gotAuth string
	var gotPath string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	port := serverPort(t, srv.URL)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "auth_token"), []byte(token+"\n"), 0600); err != nil {
		t.Fatalf("WriteFile(auth_token) error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(fmt.Sprintf("port: %d\n", port)), 0644); err != nil {
		t.Fatalf("WriteFile(config.yaml) error: %v", err)
	}

	out, err := runCLI(t, "--config-dir", dir, "status")
	if err != nil {
		t.Fatalf("status error: %v", err)
	}
	if gotPath != "/api/health" {
		t.Fatalf("probe path = %q, want /api/health", gotPath)
	}
	if gotAuth != "Bearer "+token {
		t.Fatalf("Authorization = %q, want %q", gotAuth, "Bearer "+token)
	}
	wantURL := fmt.Sprintf("http://127.0.0.1:%d#token=%s", port, token)
	if !strings.Contains(out, wantURL) {
		t.Fatalf("expected output to contain %q, got %q", wantURL, out)
	}
}

func TestStatusCmdFallsBackToEventsLimit1On404(t *testing.T) {
	const token = "secret-cli-token"
	var paths []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.RequestURI())
		if r.URL.Path == "/api/health" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	port := serverPort(t, srv.URL)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "auth_token"), []byte(token+"\n"), 0600); err != nil {
		t.Fatalf("WriteFile(auth_token) error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(fmt.Sprintf("port: %d\n", port)), 0644); err != nil {
		t.Fatalf("WriteFile(config.yaml) error: %v", err)
	}

	out, err := runCLI(t, "--config-dir", dir, "status")
	if err != nil {
		t.Fatalf("status error: %v", err)
	}
	if len(paths) != 2 || paths[0] != "/api/health" || paths[1] != "/api/events?limit=1" {
		t.Fatalf("probe paths = %v, want [/api/health /api/events?limit=1]", paths)
	}
	wantURL := fmt.Sprintf("http://127.0.0.1:%d#token=%s", port, token)
	if !strings.Contains(out, wantURL) {
		t.Fatalf("expected output to contain %q, got %q", wantURL, out)
	}
}

func TestStatusCmdNon200Responses(t *testing.T) {
	cases := []struct {
		name       string
		statusCode int
		wantSubstr string
	}{
		{name: "unauthorized", statusCode: http.StatusUnauthorized, wantSubstr: "unauthorized"},
		{name: "unexpected status", statusCode: http.StatusServiceUnavailable, wantSubstr: "503"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.statusCode)
			}))
			defer srv.Close()

			port := serverPort(t, srv.URL)
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "auth_token"), []byte("tok"), 0600); err != nil {
				t.Fatalf("WriteFile(auth_token) error: %v", err)
			}
			if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(fmt.Sprintf("port: %d\n", port)), 0644); err != nil {
				t.Fatalf("WriteFile(config.yaml) error: %v", err)
			}

			out, err := runCLI(t, "--config-dir", dir, "status")
			if err != nil {
				t.Fatalf("status error: %v", err)
			}
			if strings.Contains(out, "narc is running on http://") {
				t.Fatalf("did not expect running URL on non-200 response, got %q", out)
			}
			if !strings.Contains(strings.ToLower(out), tc.wantSubstr) {
				t.Fatalf("expected output to contain %q, got %q", tc.wantSubstr, out)
			}
		})
	}
}

func TestUICmdCustomPortAndReadOnlyToken(t *testing.T) {
	t.Run("missing auth_token returns error without creating files", func(t *testing.T) {
		dir := t.TempDir()
		_, err := runCLI(t, "--config-dir", dir, "ui")
		if err == nil {
			t.Fatal("expected ui error when auth_token is missing")
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected wrapped os.ErrNotExist, got %v", err)
		}
		for _, name := range []string{"auth_token", "config.yaml"} {
			if _, statErr := os.Stat(filepath.Join(dir, name)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("expected ui not to create %s, stat err = %v", name, statErr)
			}
		}
	})

	t.Run("uses configured port from config.yaml", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "auth_token"), []byte("ui-secret"), 0600); err != nil {
			t.Fatalf("WriteFile(auth_token) error: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("port: 9123\n"), 0644); err != nil {
			t.Fatalf("WriteFile(config.yaml) error: %v", err)
		}

		prevOpenBrowser := openBrowser
		var gotCmd, gotURL string
		openBrowser = func(name, targetURL string) error {
			gotCmd = name
			gotURL = targetURL
			return nil
		}
		defer func() { openBrowser = prevOpenBrowser }()

		out, err := runCLI(t, "--config-dir", dir, "ui")
		if err != nil {
			t.Fatalf("ui error: %v", err)
		}

		wantURL := "http://127.0.0.1:9123#token=ui-secret"
		switch runtime.GOOS {
		case "linux":
			if gotCmd != "xdg-open" || gotURL != wantURL {
				t.Fatalf("openBrowser(%q, %q), want (xdg-open, %q)", gotCmd, gotURL, wantURL)
			}
		case "darwin":
			if gotCmd != "open" || gotURL != wantURL {
				t.Fatalf("openBrowser(%q, %q), want (open, %q)", gotCmd, gotURL, wantURL)
			}
		default:
			if !strings.Contains(out, wantURL) {
				t.Fatalf("expected output to contain %q, got %q", wantURL, out)
			}
		}
	})
}

func TestDisableDumpabilityNeverEnablesDumpable(t *testing.T) {
	prevSetDumpable := setDumpable
	defer func() { setDumpable = prevSetDumpable }()

	var called bool
	var gotVal uintptr = 99
	setDumpable = func(val uintptr) error {
		called = true
		gotVal = val
		return nil
	}

	if err := disableDumpability(); err != nil {
		t.Fatalf("disableDumpability() error: %v", err)
	}
	if !called {
		t.Fatal("expected setDumpable to be called")
	}
	if gotVal != 0 {
		t.Fatalf("setDumpable called with %d, want 0 (SUID_DUMP_DISABLE)", gotVal)
	}

	// Verify real kernel prctl behavior on Linux.
	if runtime.GOOS == "linux" {
		setDumpable = prevSetDumpable
		orig, err := getDumpable()
		if err != nil {
			t.Fatalf("getDumpable() error: %v", err)
		}
		defer func() {
			_ = setDumpable(uintptr(orig))
		}()

		if err := disableDumpability(); err != nil {
			t.Fatalf("real disableDumpability() error: %v", err)
		}
		after, err := getDumpable()
		if err != nil {
			t.Fatalf("getDumpable() after disable error: %v", err)
		}
		if after != 0 {
			t.Fatalf("PR_GET_DUMPABLE = %d after disableDumpability(), want 0", after)
		}
	}
}

type fakeFileInfo struct {
	name string
	mode fs.FileMode
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeFileInfo) Sys() any           { return nil }

func TestResolveTrustedBinaryPrefersAbsoluteSystemPaths(t *testing.T) {
	prevStat := statPath
	prevLookPath := lookPath
	defer func() {
		statPath = prevStat
		lookPath = prevLookPath
	}()

	t.Run("prefers trusted absolute path over PATH lookup", func(t *testing.T) {
		statPath = func(p string) (os.FileInfo, error) {
			if p == "/usr/sbin/setcap" {
				return fakeFileInfo{name: "setcap", mode: 0755}, nil
			}
			return nil, os.ErrNotExist
		}
		lookPath = func(name string) (string, error) {
			t.Fatalf("lookPath(%q) should not be called when trusted path exists", name)
			return "/tmp/attacker/setcap", nil
		}

		got, err := resolveTrustedBinary("setcap")
		if err != nil {
			t.Fatalf("resolveTrustedBinary(setcap) error: %v", err)
		}
		if got != "/usr/sbin/setcap" {
			t.Fatalf("resolveTrustedBinary(setcap) = %q, want /usr/sbin/setcap", got)
		}
	})

	t.Run("skips non-executable and directory candidates", func(t *testing.T) {
		statPath = func(p string) (os.FileInfo, error) {
			switch p {
			case "/usr/bin/sudo":
				return fakeFileInfo{name: "sudo", mode: fs.ModeDir | 0755}, nil
			case "/bin/sudo":
				return fakeFileInfo{name: "sudo", mode: 0755}, nil
			default:
				return nil, os.ErrNotExist
			}
		}
		lookPath = func(name string) (string, error) {
			t.Fatalf("lookPath(%q) should not be called", name)
			return "", nil
		}

		got, err := resolveTrustedBinary("sudo")
		if err != nil {
			t.Fatalf("resolveTrustedBinary(sudo) error: %v", err)
		}
		if got != "/bin/sudo" {
			t.Fatalf("resolveTrustedBinary(sudo) = %q, want /bin/sudo", got)
		}
	})

	t.Run("falls back to lookPath when no trusted path exists", func(t *testing.T) {
		statPath = func(string) (os.FileInfo, error) {
			return nil, os.ErrNotExist
		}
		lookPath = func(name string) (string, error) {
			return "/nix/store/bin/" + name, nil
		}

		got, err := resolveTrustedBinary("getcap")
		if err != nil {
			t.Fatalf("resolveTrustedBinary(getcap) error: %v", err)
		}
		if got != "/nix/store/bin/getcap" {
			t.Fatalf("resolveTrustedBinary(getcap) = %q, want /nix/store/bin/getcap", got)
		}
	})
}

func TestParseGetcapOutput(t *testing.T) {
	cases := []struct {
		name   string
		path   string
		output string
		want   bool
	}{
		{
			name:   "modern libcap =ep format",
			path:   "/usr/local/bin/narc",
			output: "/usr/local/bin/narc cap_sys_admin,cap_perfmon,cap_bpf=ep\n",
			want:   true,
		},
		{
			name:   "older libcap equals separator +ep format",
			path:   "/usr/local/bin/narc",
			output: "/usr/local/bin/narc = cap_bpf,cap_perfmon,cap_sys_admin+ep\n",
			want:   true,
		},
		{
			name:   "path with spaces modern format",
			path:   "/home/user/my apps/narc bin",
			output: "/home/user/my apps/narc bin cap_bpf,cap_perfmon,cap_sys_admin=ep\n",
			want:   true,
		},
		{
			name:   "path with spaces older = format",
			path:   "/home/user/my apps/narc bin",
			output: "/home/user/my apps/narc bin = cap_sys_admin,cap_perfmon,cap_bpf+ep\n",
			want:   true,
		},
		{
			name:   "eip includes effective and permitted",
			path:   "/usr/local/bin/narc",
			output: "/usr/local/bin/narc cap_bpf,cap_perfmon,cap_sys_admin=eip\n",
			want:   true,
		},
		{
			name:   "multiple clauses",
			path:   "/usr/local/bin/narc",
			output: "/usr/local/bin/narc = cap_net_raw+p cap_bpf+ep cap_perfmon,cap_sys_admin+ep\n",
			want:   true,
		},
		{
			name:   "permitted only without effective rejected",
			path:   "/usr/local/bin/narc",
			output: "/usr/local/bin/narc cap_bpf,cap_perfmon,cap_sys_admin=p\n",
			want:   false,
		},
		{
			name:   "effective only without permitted rejected",
			path:   "/usr/local/bin/narc",
			output: "/usr/local/bin/narc cap_bpf,cap_perfmon,cap_sys_admin+e\n",
			want:   false,
		},
		{
			name:   "inheritable only rejected",
			path:   "/usr/local/bin/narc",
			output: "/usr/local/bin/narc cap_bpf,cap_perfmon,cap_sys_admin=i\n",
			want:   false,
		},
		{
			name:   "missing cap_sys_admin rejected",
			path:   "/usr/local/bin/narc",
			output: "/usr/local/bin/narc cap_bpf,cap_perfmon=ep\n",
			want:   false,
		},
		{
			name:   "empty output rejected",
			path:   "/usr/local/bin/narc",
			output: "",
			want:   false,
		},
		{
			name:   "bare equals rejected",
			path:   "/usr/local/bin/narc",
			output: "/usr/local/bin/narc =\n",
			want:   false,
		},
		{
			name:   "prefix collision on path rejected",
			path:   "/usr/local/bin/narc",
			output: "/usr/local/bin/narc2 cap_bpf,cap_perfmon,cap_sys_admin=ep\n",
			want:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseGetcapOutput(tc.path, tc.output); got != tc.want {
				t.Fatalf("parseGetcapOutput(%q, %q) = %v, want %v", tc.path, tc.output, got, tc.want)
			}
		})
	}
}

func TestExecutableHasRequiredCapsUsesParsedGetcap(t *testing.T) {
	prevStat := statPath
	prevLookPath := lookPath
	prevCommand := command
	defer func() {
		statPath = prevStat
		lookPath = prevLookPath
		command = prevCommand
	}()

	statPath = func(p string) (os.FileInfo, error) {
		if p == "/usr/sbin/getcap" {
			return fakeFileInfo{name: "getcap", mode: 0755}, nil
		}
		return nil, os.ErrNotExist
	}
	lookPath = func(name string) (string, error) {
		t.Fatalf("lookPath(%q) should not be called", name)
		return "", nil
	}
	const exeWithSpaces = "/tmp/my dir/narc bin"
	command = func(name string, arg ...string) *exec.Cmd {
		if name != "/usr/sbin/getcap" {
			t.Fatalf("command name = %q, want /usr/sbin/getcap", name)
		}
		if len(arg) != 1 || arg[0] != exeWithSpaces {
			t.Fatalf("command args = %v, want [%q]", arg, exeWithSpaces)
		}
		return exec.Command("sh", "-c", `printf '%s = cap_bpf,cap_perfmon,cap_sys_admin+ep\n' "$1"`, "_", exeWithSpaces)
	}

	hasCaps, err := executableHasRequiredCaps(exeWithSpaces)
	if err != nil {
		t.Fatalf("executableHasRequiredCaps() error: %v", err)
	}
	if !hasCaps {
		t.Fatal("executableHasRequiredCaps() = false, want true")
	}
}

func TestStatusCmdNoTokenFlagOmitsToken(t *testing.T) {
	const token = "secret-cli-token"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	port := serverPort(t, srv.URL)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "auth_token"), []byte(token), 0600); err != nil {
		t.Fatalf("WriteFile(auth_token) error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(fmt.Sprintf("port: %d\n", port)), 0600); err != nil {
		t.Fatalf("WriteFile(config.yaml) error: %v", err)
	}

	out, err := runCLI(t, "--config-dir", dir, "status", "--no-token")
	if err != nil {
		t.Fatalf("status --no-token error: %v", err)
	}
	wantURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	if !strings.Contains(out, wantURL) {
		t.Fatalf("expected output to contain %q, got %q", wantURL, out)
	}
	if strings.Contains(out, token) || strings.Contains(out, "#token=") {
		t.Fatalf("expected --no-token output to omit token, got %q", out)
	}
}
