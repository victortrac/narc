package tray

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"fyne.io/systray"
	"github.com/victortrac/narc/internal/events"
)

const (
	maxMenuEvents  = 5
	maxPathDisplay = 40
)

type trayIconState int

const (
	trayIconNeutral trayIconState = iota
	trayIconPaused
	trayIconAlert
)

// EventSource provides the data the tray needs from the daemon.
type EventSource interface {
	HasUnackedDenies() bool
	RecentDeniedEvents(n int) []events.Event
	Subscribe() <-chan struct{}
	EnforcementPaused() bool
	LastEnforcementChange() string
	ToggleEnforcementPaused() (bool, error)
}

// Config holds tray configuration.
type Config struct {
	DashboardURL string
	Source       EventSource
	OnQuit       func()
}

// HasDisplay returns true if a graphical display is available.
func HasDisplay() bool {
	return hasDisplay(os.Getenv("DISPLAY"), os.Getenv("WAYLAND_DISPLAY"))
}

func hasDisplay(display, wayland string) bool {
	return display != "" || wayland != ""
}

// Run starts the system tray on the main goroutine. It blocks until the tray exits.
// onReady is called once the tray is initialized — start the daemon from here.
func Run(ctx context.Context, cfg Config, onReady func()) {
	systray.Run(func() {
		systray.SetIcon(iconNeutral)
		systray.SetTooltip("NARC")

		statusItem := systray.AddMenuItem("", "")
		statusItem.Hide()

		// Event menu items (initially hidden).
		eventItems := make([]*systray.MenuItem, maxMenuEvents)
		for i := range eventItems {
			eventItems[i] = systray.AddMenuItem("", "")
			eventItems[i].Hide()
		}

		systray.AddSeparator()
		mPause := systray.AddMenuItem(enforcementMenuTitle(cfg.Source != nil && cfg.Source.EnforcementPaused()), "Pause or resume NARC rule enforcement")
		mDashboard := systray.AddMenuItem("Open Dashboard", "Open the NARC web UI")
		systray.AddSeparator()
		mQuit := systray.AddMenuItem("Quit", "Stop NARC")

		if onReady != nil {
			onReady()
		}

		go updateLoop(ctx, cfg, statusItem, eventItems, mPause)

		go func() {
			for {
				select {
				case <-ctx.Done():
					systray.Quit()
					return
				case <-mPause.ClickedCh:
					if cfg.Source == nil {
						continue
					}
					paused, err := cfg.Source.ToggleEnforcementPaused()
					if err != nil {
						log.Printf("warning: toggling enforcement pause: %v", err)
						continue
					}
					mPause.SetTitle(enforcementMenuTitle(paused))
				case <-mDashboard.ClickedCh:
					openURL(cfg.DashboardURL)
				case <-mQuit.ClickedCh:
					if cfg.OnQuit != nil {
						cfg.OnQuit()
					}
					systray.Quit()
					return
				}
			}
		}()

		// Handle event item clicks — all open the dashboard.
		for _, item := range eventItems {
			go func(mi *systray.MenuItem) {
				for {
					select {
					case <-ctx.Done():
						return
					case <-mi.ClickedCh:
						openURL(cfg.DashboardURL)
					}
				}
			}(item)
		}
	}, func() {
		// onExit — nothing to clean up; daemon shutdown is handled via OnQuit/ctx.
	})
}

func updateLoop(ctx context.Context, cfg Config, statusItem *systray.MenuItem, items []*systray.MenuItem, pauseItem *systray.MenuItem) {
	var changeCh <-chan struct{}
	if cfg.Source != nil {
		changeCh = cfg.Source.Subscribe()
	}

	runUpdateLoop(ctx, changeCh, func() {
		update(cfg, statusItem, items, pauseItem)
	})
}

func runUpdateLoop(ctx context.Context, changeCh <-chan struct{}, onUpdate func()) {
	// Run once immediately, then on each change signal.
	onUpdate()
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-changeCh:
			if !ok {
				changeCh = nil
				continue
			}
			onUpdate()
		}
	}
}

func update(cfg Config, statusItem *systray.MenuItem, items []*systray.MenuItem, pauseItem *systray.MenuItem) {
	if cfg.Source == nil {
		return
	}

	if statusItem != nil {
		message := strings.TrimSpace(cfg.Source.LastEnforcementChange())
		if message == "" {
			statusItem.Hide()
		} else {
			statusItem.SetTitle(message)
			statusItem.Show()
		}
	}

	if pauseItem != nil {
		pauseItem.SetTitle(enforcementMenuTitle(cfg.Source.EnforcementPaused()))
	}

	// Update icon state.
	switch currentTrayIconState(cfg.Source.HasUnackedDenies(), cfg.Source.EnforcementPaused()) {
	case trayIconAlert:
		systray.SetIcon(iconAlert)
	case trayIconPaused:
		systray.SetIcon(iconPaused)
	default:
		systray.SetIcon(iconNeutral)
	}

	// Update event menu items.
	recent := cfg.Source.RecentDeniedEvents(maxMenuEvents)
	for i, item := range items {
		if i < len(recent) {
			item.SetTitle(eventSummary(recent[i]))
			item.Show()
		} else {
			item.Hide()
		}
	}
}

func currentTrayIconState(hasUnackedDenies bool, paused bool) trayIconState {
	if hasUnackedDenies {
		return trayIconAlert
	}
	if paused {
		return trayIconPaused
	}
	return trayIconNeutral
}

func enforcementMenuTitle(paused bool) string {
	if paused {
		return "Resume Enforcement"
	}
	return "Pause Enforcement"
}

func eventSummary(e events.Event) string {
	process := filepath.Base(e.Executable)
	if process == "" || process == "." {
		process = e.Comm
	}
	if process == "" {
		process = "process"
	}

	if e.Type == events.NetworkConnect || e.DestinationIP != "" {
		host := e.DestinationHost
		if host == "" {
			host = e.DestinationIP
		}
		return fmt.Sprintf("%s → denied connection to %s:%d", process, host, e.DestinationPort)
	}

	home, _ := os.UserHomeDir()
	return fmt.Sprintf("%s → denied access to %s", process, truncatePath(e.FilePath, home))
}

func truncatePath(p string, home string) string {
	// Replace home directory prefix with ~, respecting path boundaries.
	if home != "" {
		cleanHome := strings.TrimRight(home, "/")
		if cleanHome != "" {
			if p == cleanHome {
				p = "~"
			} else if strings.HasPrefix(p, cleanHome+"/") {
				p = "~" + p[len(cleanHome):]
			}
		}
	}

	if len(p) <= maxPathDisplay {
		return p
	}

	// Keep the last two path components.
	dir := filepath.Dir(p)
	base := filepath.Base(p)
	parentDir := filepath.Base(dir)
	return fmt.Sprintf("…/%s/%s", parentDir, base)
}

func openURL(url string) {
	if url == "" {
		return
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		cmd = exec.Command("xdg-open", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		log.Printf("cannot open URL on %s", runtime.GOOS)
		return
	}
	if err := cmd.Start(); err != nil {
		log.Printf("warning: opening URL: %v", err)
		return
	}
	go cmd.Wait()
}
