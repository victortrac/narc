package main

import (
	"bytes"
	"context"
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

	"github.com/spf13/cobra"
	"github.com/victortrac/narc/internal/auth"
	"github.com/victortrac/narc/internal/daemon"
	"github.com/victortrac/narc/internal/tray"
	"github.com/victortrac/narc/internal/userctx"
)

var configDir string
var verbosity string

const requiredCaps = "cap_bpf,cap_perfmon,cap_sys_admin=ep"

var (
	lookPath           = exec.LookPath
	command            = exec.Command
	execSelf           = syscall.Exec
	stdout   io.Writer = os.Stdout
	stderr   io.Writer = os.Stderr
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
		if err := restoreDumpability(); err != nil {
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

	setcapPath, err := lookPath("setcap")
	if err != nil {
		return fmt.Errorf("finding setcap: %w", err)
	}
	sudoPath, err := lookPath("sudo")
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
	getcapPath, err := lookPath("getcap")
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

	caps := strings.TrimSpace(out.String())
	if caps == "" {
		return false, nil
	}

	required := map[string]struct{}{
		"cap_bpf":       {},
		"cap_perfmon":   {},
		"cap_sys_admin": {},
	}
	line := caps
	if fields := strings.Fields(line); len(fields) >= 2 {
		line = fields[1]
	}
	line = strings.TrimSpace(line)
	line = strings.TrimSuffix(line, "+ep")
	line = strings.TrimSuffix(line, "=ep")
	for _, capName := range strings.Split(line, ",") {
		delete(required, strings.TrimSpace(capName))
	}
	return len(required) == 0, nil
}

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show daemon status",
	RunE: func(cmd *cobra.Command, args []string) error {
		dir := resolveConfigDir()
		token, err := auth.EnsureToken(dir)
		if err != nil {
			fmt.Println("narc is not running (cannot read token)")
			return nil
		}

		req, _ := http.NewRequest("GET", "http://127.0.0.1:8844/api/events", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			fmt.Println("narc is not running")
			return nil
		}
		resp.Body.Close()
		fmt.Printf("narc is running on %s\n", auth.BootstrapURL(8844, token))
		return nil
	},
}

var uiCmd = &cobra.Command{
	Use:   "ui",
	Short: "Open the web UI in default browser",
	RunE: func(cmd *cobra.Command, args []string) error {
		dir := resolveConfigDir()
		token, err := auth.EnsureToken(dir)
		if err != nil {
			return fmt.Errorf("reading auth token: %w", err)
		}

		url := auth.BootstrapURL(8844, token)
		var openCmd *exec.Cmd
		switch runtime.GOOS {
		case "linux":
			openCmd = exec.Command("xdg-open", url)
		case "darwin":
			openCmd = exec.Command("open", url)
		default:
			fmt.Printf("Open %s in your browser\n", url)
			return nil
		}
		return openCmd.Start()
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

func resolveConfigDir() string {
	if configDir != "" {
		return configDir
	}
	return filepath.Join(userctx.RealHomeDir(), ".config", "narc")
}

func init() {
	rootCmd.PersistentFlags().StringVar(&configDir, "config-dir", "", "config directory (default ~/.config/narc)")
	startCmd.Flags().StringVar(&verbosity, "verbosity", "INFO", "terminal verbosity (INFO or DEBUG)")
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
