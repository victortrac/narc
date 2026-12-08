package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/victortrac/narc/internal/auth"
	"github.com/victortrac/narc/internal/config"
	"github.com/victortrac/narc/internal/daemon"
	"github.com/victortrac/narc/internal/tray"
	"github.com/victortrac/narc/internal/userctx"
	"gopkg.in/yaml.v3"
)

var configDir string
var verbosity string
var statusNoToken bool

const requiredCaps = "cap_bpf,cap_perfmon,cap_sys_admin=ep"

var trustedBinaryPaths = map[string][]string{
	"sudo":   {"/usr/bin/sudo", "/bin/sudo"},
	"setcap": {"/usr/sbin/setcap", "/sbin/setcap", "/usr/bin/setcap"},
	"getcap": {"/usr/sbin/getcap", "/sbin/getcap", "/usr/bin/getcap"},
}

var (
	statPath           = os.Stat
	lookPath           = exec.LookPath
	command            = exec.Command
	execSelf           = syscall.Exec
	stdout   io.Writer = os.Stdout
	stderr   io.Writer = os.Stderr

	statusHTTPClient = &http.Client{Timeout: 2 * time.Second}
	openBrowser      = func(name, url string) error {
		cmd := command(name, url)
		if err := cmd.Start(); err != nil {
			return err
		}
		go func() {
			_ = cmd.Wait()
		}()
		return nil
	}
)

var rootCmd = &cobra.Command{
	Use:   "narc",
	Short: "NARC — Network and Access Runtime Control",
	Long:  "NARC — Network and Access Runtime Control\n\nRun `narc start --help` for daemon-specific flags such as `--verbosity`.",
	Example: strings.Join([]string{
		"  narc start",
		"  narc start --verbosity DEBUG",
		"  narc status",
		"  narc ui",
	}, "\n"),
}

var startCmd = &cobra.Command{
	Use:   "start",
	Short: "Start the daemon in the foreground",
	RunE: func(cmd *cobra.Command, args []string) error {
		verbosityLevel, err := daemon.ParseVerbosity(verbosity)
		if err != nil {
			return err
		}
		if err := ensureSelfCapabilities(); err != nil {
			return err
		}
		if err := disableDumpability(); err != nil {
			return err
		}

		d, err := daemon.New(daemon.Options{ConfigDir: configDir, Verbosity: verbosityLevel})
		if err != nil {
			return err
		}
		defer d.Shutdown()

		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer cancel()

		if tray.HasDisplay() {
			errCh := make(chan error, 1)
			tray.Run(ctx, tray.Config{
				DashboardURL: d.DashboardURL(),
				Source:       d,
				OnQuit:       cancel,
			}, func() {
				go func() {
					if err := daemon.Run(ctx, d, false); err != nil {
						errCh <- err
						cancel()
					}
				}()
			})
			select {
			case err := <-errCh:
				return err
			default:
				return nil
			}
		}

		return daemon.Run(ctx, d, false)
	},
}

func resolveTrustedBinary(name string) (string, error) {
	for _, candidate := range trustedBinaryPaths[name] {
		info, err := statPath(candidate)
		if err == nil && !info.IsDir() && info.Mode().Perm()&0111 != 0 {
			return candidate, nil
		}
	}
	return lookPath(name)
}

func ensureSelfCapabilities() error {
	if runtime.GOOS != "linux" || os.Geteuid() == 0 {
		return nil
	}

	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolving executable path: %w", err)
	}
	exePath, err = filepath.EvalSymlinks(exePath)
	if err != nil {
		return fmt.Errorf("resolving executable symlink: %w", err)
	}

	hasCaps, err := executableHasRequiredCaps(exePath)
	if err != nil {
		return err
	}
	if hasCaps {
		return nil
	}

	fmt.Fprintf(stdout, "narc needs Linux capabilities once for %s\n", exePath)
	fmt.Fprintf(stdout, "requesting sudo to run: setcap %s %s\n", requiredCaps, exePath)

	setcapPath, err := resolveTrustedBinary("setcap")
	if err != nil {
		return fmt.Errorf("finding setcap: %w", err)
	}
	sudoPath, err := resolveTrustedBinary("sudo")
	if err != nil {
		return fmt.Errorf("finding sudo: %w", err)
	}

	setcapCmd := command(sudoPath, setcapPath, requiredCaps, exePath)
	setcapCmd.Stdin = os.Stdin
	setcapCmd.Stdout = stdout
	setcapCmd.Stderr = stderr
	if err := setcapCmd.Run(); err != nil {
		return fmt.Errorf("running setcap via sudo: %w", err)
	}

	fmt.Fprintln(stdout, "capabilities applied; restarting narc")
	return execSelf(exePath, os.Args, os.Environ())
}

func executableHasRequiredCaps(path string) (bool, error) {
	getcapPath, err := resolveTrustedBinary("getcap")
	if err != nil {
		return false, fmt.Errorf("finding getcap: %w", err)
	}

	cmd := command(getcapPath, path)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return false, fmt.Errorf("checking capabilities with getcap: %w", err)
	}

	return parseGetcapOutput(path, out.String()), nil
}

func parseGetcapOutput(path, output string) bool {
	if path == "" {
		return false
	}
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimRight(rawLine, " \t\r\n")
		if line == "" || !strings.HasPrefix(line, path) {
			continue
		}
		rest := line[len(path):]
		if rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
			continue
		}
		rest = strings.TrimSpace(rest)
		if rest == "" || rest == "=" {
			continue
		}
		// Older libcap getcap formats output as "<path> = <cap-expr>".
		if strings.HasPrefix(rest, "= ") || strings.HasPrefix(rest, "=\t") {
			rest = strings.TrimSpace(rest[1:])
		}
		if rest == "" {
			continue
		}
		if capExprHasRequiredCaps(rest) {
			return true
		}
	}
	return false
}

func capExprHasRequiredCaps(expr string) bool {
	required := map[string]struct{}{
		"cap_bpf":       {},
		"cap_perfmon":   {},
		"cap_sys_admin": {},
	}

	for _, clause := range strings.Fields(expr) {
		opIdx := strings.IndexAny(clause, "+=-")
		if opIdx <= 0 {
			continue
		}
		capList := clause[:opIdx]
		actions := clause[opIdx:]

		hasE, hasP := parseEffectivePermitted(actions)
		if !hasE || !hasP {
			continue
		}

		for _, capName := range strings.Split(capList, ",") {
			delete(required, strings.ToLower(strings.TrimSpace(capName)))
		}
	}

	return len(required) == 0
}

func parseEffectivePermitted(actions string) (bool, bool) {
	var hasE, hasP bool
	var op byte
	for i := 0; i < len(actions); i++ {
		ch := actions[i]
		switch ch {
		case '+', '=', '-':
			op = ch
		case 'e':
			if op == '+' || op == '=' {
				hasE = true
			} else if op == '-' {
				hasE = false
			}
		case 'p':
			if op == '+' || op == '=' {
				hasP = true
			} else if op == '-' {
				hasP = false
			}
		case 'i':
			// Inheritable flag is allowed alongside effective and permitted.
		default:
			return false, false
		}
	}
	return hasE, hasP
}

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show daemon status",
	Long:  "Show daemon status and the local web UI URL.\n\nSecurity note: the default output includes the #token=... bootstrap fragment, which grants full local control of NARC. Pass --no-token in scripts, logs, or shared terminals.",
	RunE: func(cmd *cobra.Command, args []string) error {
		out := cmd.OutOrStdout()
		dir := resolveConfigDir()
		token, err := auth.ReadToken(dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				fmt.Fprintf(out, "narc is not running (auth token not found in %s)\n", dir)
				return nil
			}
			fmt.Fprintf(out, "narc is not running (cannot read token: %v)\n", err)
			return nil
		}

		port := resolveConfiguredPort(dir)
		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		probe := func(path string) (*http.Response, error) {
			probeURL := fmt.Sprintf("http://127.0.0.1:%d%s", port, path)
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Authorization", "Bearer "+token)
			return statusHTTPClient.Do(req)
		}

		resp, err := probe("/api/health")
		if err != nil {
			fmt.Fprintln(out, "narc is not running")
			return nil
		}
		if resp.StatusCode == http.StatusNotFound {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()

			resp, err = probe("/api/events?limit=1")
			if err != nil {
				fmt.Fprintln(out, "narc is not running")
				return nil
			}
		}
		defer func() {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
		}()

		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			fmt.Fprintf(out, "narc status check unauthorized on port %d (HTTP %d %s); check auth_token\n", port, resp.StatusCode, http.StatusText(resp.StatusCode))
			return nil
		}
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(out, "narc returned unexpected status on port %d (HTTP %d %s)\n", port, resp.StatusCode, http.StatusText(resp.StatusCode))
			return nil
		}

		if statusNoToken {
			fmt.Fprintf(out, "narc is running on http://127.0.0.1:%d\n", port)
			return nil
		}
		fmt.Fprintf(out, "narc is running on %s\n", auth.BootstrapURL(port, token))
		return nil
	},
}

var uiCmd = &cobra.Command{
	Use:   "ui",
	Short: "Open the web UI in default browser",
	Long:  "Open the local web UI in your default browser using the #token=... bootstrap URL.\n\nSecurity note: launching a browser passes the bootstrap URL on the launcher's command line (briefly visible in /proc to same-UID processes). For stronger isolation, run narc as a root-owned service with a root-owned --config-dir.",
	RunE: func(cmd *cobra.Command, args []string) error {
		dir := resolveConfigDir()
		token, err := auth.ReadToken(dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("auth token not found in %s (start the narc daemon first): %w", dir, err)
			}
			return fmt.Errorf("reading auth token: %w", err)
		}

		port := resolveConfiguredPort(dir)
		url := auth.BootstrapURL(port, token)
		switch runtime.GOOS {
		case "linux":
			return openBrowser("xdg-open", url)
		case "darwin":
			return openBrowser("open", url)
		default:
			fmt.Fprintf(cmd.OutOrStdout(), "Open %s in your browser\n", url)
			return nil
		}
	},
}

var stopCmd = &cobra.Command{
	Use:   "stop",
	Short: "Stop the daemon",
	RunE: func(cmd *cobra.Command, args []string) error {
		fmt.Println("Send SIGTERM to the running daemon process to stop it.")
		return nil
	},
}

func resolveConfiguredPort(dir string) int {
	defaultPort := config.Default().Port
	data, err := os.ReadFile(config.ConfigPath(dir))
	if err != nil {
		return defaultPort
	}
	var cfg config.Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return defaultPort
	}
	if cfg.Port > 0 && cfg.Port <= 65535 {
		return cfg.Port
	}
	return defaultPort
}

func resolveConfigDir() string {
	if configDir != "" {
		return configDir
	}
	return filepath.Join(userctx.RealHomeDir(), ".config", "narc")
}

func init() {
	rootCmd.PersistentFlags().StringVar(&configDir, "config-dir", "", "config directory (default ~/.config/narc)")
	startCmd.Flags().StringVar(&verbosity, "verbosity", "INFO", "terminal verbosity (INFO or DEBUG)")
	statusCmd.Flags().BoolVar(&statusNoToken, "no-token", false, "omit the #token=... fragment from the running URL output")
	rootCmd.AddCommand(startCmd)
	rootCmd.AddCommand(statusCmd)
	rootCmd.AddCommand(uiCmd)
	rootCmd.AddCommand(stopCmd)
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}
