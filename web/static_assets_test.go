package web

import (
	"regexp"
	"strings"
	"testing"
)

func readStaticFile(t *testing.T, name string) string {
	t.Helper()

	data, err := StaticFiles.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}

	return string(data)
}

func TestIndexHTMLUsesSinglePageCommandCenterShell(t *testing.T) {
	html := readStaticFile(t, "static/index.html")

	if strings.Contains(html, `id="sidebar"`) {
		t.Fatalf("expected routed sidebar shell to be removed")
	}
	if strings.Contains(html, `data-page="dashboard"`) || strings.Contains(html, `data-page="settings"`) {
		t.Fatalf("expected top-level routed pages to be removed")
	}

	required := []string{
		`id="command-center"`,
		`id="workspace-pane"`,
		`id="live-log-pane"`,
		`data-console-mode="workspace"`,
		`data-mode="policies"`,
		`data-mode="audit"`,
	}
	for _, marker := range required {
		if !strings.Contains(html, marker) {
			t.Fatalf("expected %q in command-center shell", marker)
		}
	}
	if strings.Contains(html, `data-mode="watchlist"`) {
		t.Fatalf("expected standalone watchlist mode to be removed")
	}
}

func TestIndexHTMLAddsConsoleModeTabsAndMonitoringFilters(t *testing.T) {
	html := readStaticFile(t, "static/index.html")

	for _, marker := range []string{
		`class="console-mode-tabs"`,
		`data-console-mode="workspace"`,
		`data-console-mode="monitoring"`,
		`id="live-search"`,
		`id="live-filter-decision"`,
		`Select text to copy`,
	} {
		if !strings.Contains(html, marker) {
			t.Fatalf("expected %q in the dense desktop console shell", marker)
		}
	}
}

func TestIndexHTMLIntegratesMutedAlertsIntoWatchlistWorkspace(t *testing.T) {
	html := readStaticFile(t, "static/index.html")

	if !strings.Contains(html, `id="muted-alerts-panel"`) {
		t.Fatalf("expected muted alerts panel inside the watchlist workspace")
	}
	if !strings.Contains(html, `Unsilence`) {
		t.Fatalf("expected muted alert unsilence action label")
	}
	if !strings.Contains(html, `~/.config/narc/watchlist.yaml`) {
		t.Fatalf("expected watchlist YAML persistence path to be visible")
	}
}

func TestIndexHTMLUsesWatchlistAccordionAndRawTabs(t *testing.T) {
	html := readStaticFile(t, "static/index.html")

	for _, marker := range []string{
		`data-rules-view="watchlist"`,
		`data-rules-view="raw"`,
		`id="wl-accordion"`,
		`id="watchlist-form"`,
	} {
		if !strings.Contains(html, marker) {
			t.Fatalf("expected %q in the watchlist rules library", marker)
		}
	}

	// Old policy/graphical tabs should be gone
	for _, removed := range []string{
		`data-rules-view="policies"`,
		`data-rules-view="graphical"`,
		`id="policies-table"`,
		`id="btn-new-policy"`,
		`id="policy-editor-panel"`,
	} {
		if strings.Contains(html, removed) {
			t.Fatalf("expected old policy element %q to be removed", removed)
		}
	}
}

func TestIndexHTMLKeepsHistoricalAuditMode(t *testing.T) {
	html := readStaticFile(t, "static/index.html")

	if !strings.Contains(html, `Audit Search`) {
		t.Fatalf("expected audit search workspace mode")
	}
	if !strings.Contains(html, `id="audit-table"`) {
		t.Fatalf("expected dedicated audit table markup")
	}
}

func TestIndexHTMLAddsEnforcementToggleBesideConnectionStatus(t *testing.T) {
	html := readStaticFile(t, "static/index.html")

	for _, marker := range []string{
		`id="enforcement-toggle"`,
		`id="enforcement-label"`,
		`id="enforcement-state"`,
		`Enforcement`,
	} {
		if !strings.Contains(html, marker) {
			t.Fatalf("expected %q in header enforcement toggle markup", marker)
		}
	}
}

func TestAppJSUsesFragmentBootstrapTokenAndWorkspaceModes(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	if strings.Contains(js, "window.location.search") {
		t.Fatalf("expected bootstrap token parsing to stop reading query strings")
	}
	if !strings.Contains(js, "history.replaceState") {
		t.Fatalf("expected fragment bootstrap cleanup via history.replaceState")
	}
	if !strings.Contains(js, "#token=") {
		t.Fatalf("expected token bootstrap guidance in app.js")
	}
	if !strings.Contains(js, "setActiveMode") {
		t.Fatalf("expected workspace mode switching support")
	}
	if !strings.Contains(js, "type: 'auth'") || !strings.Contains(js, "token: TOKEN") {
		t.Fatalf("expected websocket auth handshake to remain explicit")
	}
	if !strings.Contains(js, "settings_update") || !strings.Contains(js, "applySettingsSnapshot") {
		t.Fatalf("expected websocket settings snapshot refresh support")
	}
}

func TestAppJSPersistsBootstrapTokenAcrossRefresh(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	if !strings.Contains(js, "sessionStorage") {
		t.Fatalf("expected bootstrap token to persist in sessionStorage for refreshes")
	}
	if !strings.Contains(js, "removeItem") {
		t.Fatalf("expected bootstrap token persistence to clear stale session storage when missing")
	}
}

func TestAppJSSupportsHeaderEnforcementToggle(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	for _, marker := range []string{
		"enforcement_paused",
		"setEnforcementUI",
		"toggleEnforcementPaused",
		"enforcement-toggle",
		"Enforcement: Paused",
		"Enforcement: Active",
	} {
		if !strings.Contains(js, marker) {
			t.Fatalf("expected %q in app.js for header enforcement toggle", marker)
		}
	}
}

func TestAppJSPausedEnforcementTurnsHeaderIconYellow(t *testing.T) {
	js := readStaticFile(t, "static/app.js")
	css := readStaticFile(t, "static/style.css")

	for _, marker := range []string{
		"dot.classList.add('paused')",
		"state.enforcementPaused",
	} {
		if !strings.Contains(js, marker) {
			t.Fatalf("expected %q in app.js for paused enforcement icon state", marker)
		}
	}
	if !strings.Contains(css, "#ws-dot.paused") {
		t.Fatalf("expected paused websocket dot styling in style.css")
	}
}

func TestAppJSSupportsMutedAlertLoadingAndUnsilence(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	if !strings.Contains(js, "/api/muted-alerts") {
		t.Fatalf("expected muted-alert API usage in app.js")
	}
	if !strings.Contains(js, "unsilenceMutedAlert") {
		t.Fatalf("expected unsilence action handler in app.js")
	}
}

func TestAppJSSupportsWatchlistAccordionAndRawView(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	for _, marker := range []string{
		"setRulesView",
		"renderWatchlistAccordion",
		"wl-accordion",
		"watchlist_text",
		"/api/watchlist/",
	} {
		if !strings.Contains(js, marker) {
			t.Fatalf("expected %q in app.js for watchlist accordion UI", marker)
		}
	}

	// Old policy-specific functions should be removed
	for _, removed := range []string{
		"allPolicies",
		"renderPoliciesTable",
		"editPolicy",
		"deletePolicy",
		"undoDeletePolicy",
		"togglePolicy",
		"pendingPolicyDeletes",
	} {
		if strings.Contains(js, removed) {
			t.Fatalf("expected old policy function %q to be removed from app.js", removed)
		}
	}
}

func TestAppJSSupportsPendingDeleteUndoForWatchlistRows(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	for _, marker := range []string{
		"pendingDeletes",
		"PENDING_DELETE_MS = 5000",
		"undoDeleteWatchlistEntry",
		"undoDeleteWatchlistRule",
		"wl-entry-delete-undo",
		"wl-rule-action-btn-undo",
		"wl-entry-row-pending-delete",
		"wl-rule-card-pending-delete",
	} {
		if !strings.Contains(js, marker) {
			t.Fatalf("expected %q in app.js for pending delete undo UI", marker)
		}
	}
}

func TestAppJSDefaultsNewRulesToEnabled(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	if !strings.Contains(js, "var enabledValue = existingRule.enabled !== false;") {
		t.Fatalf("expected new watchlist rules to default enabled state to checked")
	}
	if strings.Contains(js, "var enabledValue = existingRule.enabled !== false && existingRule.enabled !== undefined;") {
		t.Fatalf("expected old unchecked-by-default rule editor logic to be removed")
	}
}

func TestAppJSRefreshesRulesDataOnExternalEventUpdates(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	pattern := regexp.MustCompile(`msg\.type === 'event_update'[\s\S]{0,300}refreshRulesData\(\)`)
	if !pattern.MatchString(js) {
		t.Fatalf("expected event_update websocket messages to refresh the rules data")
	}
}

func TestAppJSLiveEventsDoNotRerenderPolicyEditor(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	pattern := regexp.MustCompile(`ws\.addEventListener\('message',[\s\S]+?ws\.addEventListener\('close',`)
	handler := pattern.FindString(js)
	if handler == "" {
		t.Fatalf("expected to find websocket message handler")
	}
	if strings.Contains(handler, "renderPoliciesWorkspace()") {
		t.Fatalf("expected live websocket events not to rebuild the policy editor")
	}
	if !strings.Contains(handler, "renderPolicyFocusPanel()") {
		t.Fatalf("expected live websocket events to refresh the selected-event inspector")
	}
}

func TestAppJSPreservesRawWatchlistDraftAcrossBackgroundRefreshes(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	for _, marker := range []string{
		"watchlistDraft",
		"watchlistDirty",
		"state.watchlistDraft = watchlistInput.value",
		"state.watchlistDirty = state.watchlistDraft !== state.watchlistText",
	} {
		if !strings.Contains(js, marker) {
			t.Fatalf("expected %q in app.js to preserve unsaved raw watchlist edits", marker)
		}
	}

	pattern := regexp.MustCompile(`function applySettingsSnapshot\(data\) \{[\s\S]{0,500}if \(watchlistInput && !state\.watchlistDirty\) watchlistInput\.value = state\.watchlistDraft;`)
	if !pattern.MatchString(js) {
		t.Fatalf("expected settings snapshots to avoid overwriting a dirty raw watchlist draft")
	}
}

func TestAppJSRendersLiveRowAllowAndDenyActions(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	for _, label := range []string{"Allow Future", "Deny Future", "Mute Alert"} {
		if !strings.Contains(js, label) {
			t.Fatalf("expected live row action label %q", label)
		}
	}
	if !strings.Contains(js, "deny_future") {
		t.Fatalf("expected reviewed deny state handling in app.js")
	}
}

func TestAppJSMuteAlertActionIsLimitedToDeniedReviewRows(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	if strings.Count(js, "renderPillButton('Mute Alert'") != 1 {
		t.Fatalf("expected mute alert action to be rendered in exactly one live-row path")
	}
}

func TestAppJSHidesRedundantFutureActionForDeniedReviewRows(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	patterns := []*regexp.Regexp{
		regexp.MustCompile(`event\.needs_review && decisionLabel\(event\.decision\) === 'deny'[\s\S]*stateValue\.kind !== 'allow'[\s\S]*renderPillButton\('Allow Future'`),
		regexp.MustCompile(`event\.needs_review && decisionLabel\(event\.decision\) === 'deny'[\s\S]*stateValue\.kind !== 'deny'[\s\S]*renderPillButton\('Deny Future'`),
	}

	for _, pattern := range patterns {
		if !pattern.MatchString(js) {
			t.Fatalf("expected denied review rows to hide redundant future action: %s", pattern.String())
		}
	}
}

func TestAppJSPreservesLiveLogTextSelection(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	if !strings.Contains(js, "window.getSelection") {
		t.Fatalf("expected live log selection handling in app.js")
	}
	pattern := regexp.MustCompile(`window\.selectLiveEvent = function \(eventId\) \{[\s\S]{0,220}hasLiveLogTextSelection\(\)`)
	if !pattern.MatchString(js) {
		t.Fatalf("expected selectLiveEvent to skip rerendering while live-log text is selected")
	}
}

func TestAppJSSupportsConsoleModesAndLiveLogFilters(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	for _, marker := range []string{
		"CONSOLE_MODES",
		"consoleMode",
		"setConsoleMode",
		"liveSearchQuery",
		"liveDecisionFilter",
		"live-search",
		"live-filter-decision",
	} {
		if !strings.Contains(js, marker) {
			t.Fatalf("expected %q in app.js for console layout controls", marker)
		}
	}
}

func TestAppJSDisplaysPIDAndNetworkIPDetails(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	for _, marker := range []string{
		"displayEventExecutable",
		"displayEventResource",
		"displayEventSummary",
		" (PID: ",
		" (IP: ",
	} {
		if !strings.Contains(js, marker) {
			t.Fatalf("expected %q in app.js event display formatting", marker)
		}
	}
}

func TestAppJSTreatsPidZeroAsUnavailableInEventDisplay(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	displayPattern := regexp.MustCompile(`function displayEventExecutable\(event\) \{[\s\S]{0,220}pid === 0[\s\S]{0,80}return exe;`)
	if !displayPattern.MatchString(js) {
		t.Fatalf("expected displayEventExecutable to treat pid 0 as unavailable")
	}

	if !strings.Contains(js, "displayEventPid(event)") {
		t.Fatalf("expected focus panel PID chip to treat pid 0 as unavailable")
	}
	pidPattern := regexp.MustCompile(`function displayEventPid\(event\) \{[\s\S]{0,200}pid === 0[\s\S]{0,80}return '';`)
	if !pidPattern.MatchString(js) {
		t.Fatalf("expected shared PID formatter to treat pid 0 as unavailable")
	}

	if !strings.Contains(js, "(pid ? '<span class=\"meta-chip\">PID ' + esc(pid) + '</span>' : '')") {
		t.Fatalf("expected focus panel to omit the PID chip when pid is unavailable")
	}
	if strings.Contains(js, "'<span class=\"meta-chip\">PID ' + esc(displayEventPid(event)) + '</span>'") {
		t.Fatalf("expected focus panel to stop rendering an unconditional PID chip")
	}
}

func TestAppJSRemovesOldLiveLogExecutableResourceInterpolation(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	if strings.Contains(js, "eventExecutable(event) + ' -> ' + resource") {
		t.Fatalf("expected live log to stop using the old executable/resource display format")
	}
}

func TestAppJSSupportsJumpingFromSelectedEventToMatchingWatchlistTargets(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	for _, marker := range []string{
		"jumpToMatchingRuleForSelectedEvent",
		"Show Matching Rule in Watchlist",
		"Show Matching Watch in Watchlist",
		"scrollIntoView",
		"focus-jump-action",
	} {
		if !strings.Contains(js, marker) {
			t.Fatalf("expected %q in app.js for selected-event watchlist jumps", marker)
		}
	}
}

func TestStyleCSSKeepsHiddenViewsHiddenAndUsesSplitShell(t *testing.T) {
	css := readStaticFile(t, "static/style.css")

	if !strings.Contains(css, "[hidden]") || !strings.Contains(css, "display: none") {
		t.Fatalf("expected explicit hidden-state rule in style.css")
	}
	if !strings.Contains(css, "#command-center") {
		t.Fatalf("expected command-center shell styling")
	}
	if !strings.Contains(css, "#live-log-pane") {
		t.Fatalf("expected persistent live log pane styling")
	}
	for _, marker := range []string{
		"#command-center[data-console-mode=\"workspace\"]",
		"#command-center[data-console-mode=\"monitoring\"]",
	} {
		if !strings.Contains(css, marker) {
			t.Fatalf("expected accordion-band shell marker %q", marker)
		}
	}
}

func TestStyleCSSUsesTerminalLikeLiveLogPresentation(t *testing.T) {
	css := readStaticFile(t, "static/style.css")

	if !strings.Contains(css, ".live-log-row") {
		t.Fatalf("expected live log row styling")
	}
	if !strings.Contains(css, "font-family: var(--font-mono);") {
		t.Fatalf("expected monospaced live log presentation")
	}
	if !strings.Contains(css, ".event-action-pill") {
		t.Fatalf("expected compact live row action pill styling")
	}
	if !strings.Contains(css, "user-select: text;") {
		t.Fatalf("expected live log text to remain selectable")
	}
	for _, marker := range []string{
		".live-log-toolbar",
		".console-mode-tabs",
		".inspector-panel",
	} {
		if !strings.Contains(css, marker) {
			t.Fatalf("expected dense console marker %q", marker)
		}
	}
}

func TestStyleCSSIncludesWatchlistAccordionStyles(t *testing.T) {
	css := readStaticFile(t, "static/style.css")

	for _, marker := range []string{
		".wl-section-header",
		".wl-entry-row",
		".wl-entry-row-pending-delete",
		".wl-rules-panel",
		".wl-rule-card",
		".wl-rule-card-pending-delete",
		".wl-entry-delete-undo",
		".wl-rule-action-btn-undo",
		"text-decoration: line-through",
		`data-section="files"`,
		`data-section="network"`,
		`data-section="executables"`,
		"#58a6ff",
		"#bc8cff",
		"#d29922",
		"#3fb950",
		"#f85149",
	} {
		if !strings.Contains(css, marker) {
			t.Fatalf("expected watchlist accordion CSS marker %q", marker)
		}
	}
}

func TestStyleCSSIncludesWatchlistJumpHighlightStyles(t *testing.T) {
	css := readStaticFile(t, "static/style.css")

	for _, marker := range []string{
		".wl-entry-row.wl-jump-highlight",
		".wl-rule-card.wl-jump-highlight",
		".focus-jump-action",
		"@keyframes wl-jump-flash",
	} {
		if !strings.Contains(css, marker) {
			t.Fatalf("expected watchlist jump highlight marker %q", marker)
		}
	}
}

func TestAppJSReadsMutedAlertsFlatResourceSchema(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	for _, marker := range []string{
		"rule.resource_type",
		"rule.resource_value",
		"mutedAlertResource",
		"window.unsilenceMutedAlert",
	} {
		if !strings.Contains(js, marker) {
			t.Fatalf("expected %q in app.js for muted-alerts schema handling", marker)
		}
	}
}

func TestIndexAndAppJSSupportTaintGraphAndUntaintControls(t *testing.T) {
	html := readStaticFile(t, "static/index.html")
	js := readStaticFile(t, "static/app.js")

	for _, marker := range []string{
		`data-mode="taint"`,
		`id="taint-live-badge"`,
		`id="view-taint"`,
		`id="btn-clear-all-taints"`,
		`id="taint-processes-tbody"`,
		`id="taint-files-tbody"`,
		`id="taint-history-tbody"`,
	} {
		if !strings.Contains(html, marker) {
			t.Fatalf("expected %q in index.html for Taint Graph view", marker)
		}
	}

	for _, marker := range []string{
		"WORKSPACE_MODES = ['policies', 'audit', 'taint']",
		"/api/taint",
		"/api/taint/processes/",
		"/api/taint/files?path=",
		"/api/taint/clear",
		"taint_update",
		"loadTaint",
		"untaintProcess",
		"removeDerivedFile",
		"clearAllTaints",
		"trustEventPolicy",
		"allow_trust",
		"Will Allow (Trusted)",
		"Allow &amp; Trust (No Taint)",
		"Untaint PID ",
	} {
		if !strings.Contains(js, marker) {
			t.Fatalf("expected %q in app.js for Taint Graph & untaint controls", marker)
		}
	}

	if strings.Contains(js, "function renderTaintContext") {
		t.Fatalf("expected unused dead renderTaintContext function to be removed")
	}
}

func TestAppJSSupportsNoTaintRuleOptionAndBadge(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	for _, marker := range []string{
		`id="rule-editor-no-taint"`,
		"syncRuleEditorNoTaint",
		"no_taint:",
		`<span class="wl-rule-status">no-taint</span>`,
	} {
		if !strings.Contains(js, marker) {
			t.Fatalf("expected %q in app.js for no_taint rule support", marker)
		}
	}
}

func TestAppJSSupportsWatchPatternGlobAndLaterRulePrecedence(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	for _, marker := range []string{
		"matchesWatchPattern",
		"globToRegExp",
		"splitHostPort",
		"orderB - orderA",
		"b.sortIndex - a.sortIndex",
	} {
		if !strings.Contains(js, marker) {
			t.Fatalf("expected %q in app.js for glob matching and later-rule precedence", marker)
		}
	}
}

func TestAppJSBatchesLiveLogUpdatesWithRequestAnimationFrame(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	if !strings.Contains(js, "scheduleLiveUpdate") {
		t.Fatalf("expected scheduleLiveUpdate helper in app.js")
	}
	pattern := regexp.MustCompile(`function scheduleLiveUpdate\(\) \{[\s\S]{0,400}window\.requestAnimationFrame`)
	if !pattern.MatchString(js) {
		t.Fatalf("expected scheduleLiveUpdate to coalesce renders via window.requestAnimationFrame")
	}
}

func TestStaticAssetsHaveNoInlineEventHandlersOrScripts(t *testing.T) {
	html := readStaticFile(t, "static/index.html")
	js := readStaticFile(t, "static/app.js")

	inlineHandlerRe := regexp.MustCompile(`(?i)\bon(click|change|submit|input|load|error|mouseover|focus|blur|keydown|keyup)\s*=`)
	if match := inlineHandlerRe.FindString(html); match != "" {
		t.Fatalf("index.html contains inline event handler %q (violates CSP script-src 'self')", match)
	}
	if match := inlineHandlerRe.FindString(js); match != "" {
		t.Fatalf("app.js contains inline event handler %q (violates CSP / DOM XSS)", match)
	}

	inlineScriptRe := regexp.MustCompile(`(?is)<script[^>]*>[\s\S]*?\S[\s\S]*?</script>`)
	if match := inlineScriptRe.FindString(html); match != "" {
		t.Fatalf("index.html contains inline script body %q", match)
	}
}

func TestAppJSEscapesHTMLCharsAndCSSSelectors(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	escPattern := regexp.MustCompile(`function esc\(s\) \{[\s\S]{0,300}&amp;[\s\S]{0,100}&lt;[\s\S]{0,100}&gt;[\s\S]{0,100}&quot;[\s\S]{0,100}&#39;`)
	if !escPattern.MatchString(js) {
		t.Fatalf("expected esc(s) to escape &, <, >, \", and '")
	}
	if !strings.Contains(js, "window.CSS.escape") {
		t.Fatalf("expected CSS.escape usage for dynamic selectors")
	}
	if !strings.Contains(js, "cssEscape(target.entryId)") || !strings.Contains(js, "cssEscape(target.ruleId)") {
		t.Fatalf("expected scrollToMatchingWatchTarget to escape entryId and ruleId with cssEscape")
	}
}

func TestAppJSNormalizesDeniedDecisionForReviewRows(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	pattern := regexp.MustCompile(`function decisionLabel\(decision\) \{[\s\S]{0,300}'denied'[\s\S]{0,40}return 'deny'`)
	if !pattern.MatchString(js) {
		t.Fatalf("expected decisionLabel to normalize 'denied' to 'deny' so review actions and .review class render")
	}
	allowPattern := regexp.MustCompile(`function decisionLabel\(decision\) \{[\s\S]{0,300}'allowed'[\s\S]{0,40}return 'allow'`)
	if !allowPattern.MatchString(js) {
		t.Fatalf("expected decisionLabel to normalize 'allowed' to 'allow'")
	}
}

func TestAppJSPreservesRuleOrderAndExpiresOnEditAndUndo(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	editPattern := regexp.MustCompile(`window\.saveRuleEditor = function \(\) \{[\s\S]*?existingRule\.order[\s\S]{0,200}existingRule\.expires`)
	if !editPattern.MatchString(js) {
		t.Fatalf("expected saveRuleEditor to preserve existing order and expires fields")
	}
	buildPattern := regexp.MustCompile(`function buildRuleRequestBody\(section, rule\) \{[\s\S]{0,800}rule\.order[\s\S]{0,200}rule\.expires`)
	if !buildPattern.MatchString(js) {
		t.Fatalf("expected buildRuleRequestBody to preserve order and expires fields for undo helpers")
	}
}

func TestAppJSWebSocketReconnectErrorHandlingAndUIStateFixes(t *testing.T) {
	js := readStaticFile(t, "static/app.js")

	for _, marker := range []string{
		"evt.code === 1008",
		"wsHasConnectedOnce",
		"MAX_STORED_EVENTS = 2000",
		"function HttpError(",
		"function ensureOkResponse(",
		"collapsedSections",
		"pending.deletePromise",
		"!liveDecisionMatches(event, decisionFilter)",
		"appShell.addEventListener('click'",
	} {
		if !strings.Contains(js, marker) {
			t.Fatalf("expected %q in app.js", marker)
		}
	}
}

func TestUIActionSpinnersAndActivityIndicator(t *testing.T) {
	html := readStaticFile(t, "static/index.html")
	css := readStaticFile(t, "static/style.css")
	js := readStaticFile(t, "static/app.js")

	for _, marker := range []string{
		`id="action-activity"`,
		`id="action-activity-label"`,
		`class="btn-spinner"`,
		`id="btn-save-watchlist"`,
	} {
		if !strings.Contains(html, marker) {
			t.Fatalf("expected %q in index.html for action loading feedback", marker)
		}
	}

	for _, marker := range []string{
		"@keyframes narc-spin",
		".btn-spinner",
		".action-activity",
		".btn.is-loading",
		".event-action-pill.is-loading",
	} {
		if !strings.Contains(css, marker) {
			t.Fatalf("expected %q in style.css for action spinners", marker)
		}
	}

	for _, marker := range []string{
		"pendingActions",
		"beginPendingAction",
		"endPendingAction",
		"updateActivityIndicator",
		"setButtonLoading",
		"renderSpinnerHTML",
		"'Allowing future...'",
		"'Updating rule...'",
	} {
		if !strings.Contains(js, marker) {
			t.Fatalf("expected %q in app.js for action loading state", marker)
		}
	}
}
