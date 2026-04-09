(function () {
  'use strict';

  var TOKEN_STORAGE_KEY = 'narc.ui.token';

  function readStoredToken() {
    try {
      if (!window.sessionStorage) return '';
      return window.sessionStorage.getItem(TOKEN_STORAGE_KEY) || '';
    } catch (_err) {
      return '';
    }
  }

  function writeStoredToken(token) {
    try {
      if (!window.sessionStorage) return;
      if (token) {
        window.sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
      } else {
        window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
      }
    } catch (_err) {
      // Ignore storage failures and fall back to hash-based bootstrap only.
    }
  }

  function bootstrapToken() {
    var hash = window.location.hash || '';
    if (hash.indexOf('#token=') !== 0) return readStoredToken();

    var params = new URLSearchParams(hash.slice(1));
    var token = params.get('token') || '';
    var route = params.get('route') || '';
    var nextURL = window.location.pathname + (route ? '#' + route : '');
    writeStoredToken(token);
    if (window.history && typeof window.history.replaceState === 'function') {
      window.history.replaceState(null, document.title, nextURL);
    } else {
      window.location.hash = route ? ('#' + route) : '';
    }
    return token;
  }

  var TOKEN = bootstrapToken();
  var backendState = 'connecting';
  var unauthorizedMessage = 'NARC rejected this browser session. Open the UI with the current #token=... URL from `narc start` or run `./narc ui`.';
  var MAX_LIVE_ROWS = 200;
  var PENDING_DELETE_MS = 5000;
  var PENDING_DELETE_FADE_MS = 400;
  var CONSOLE_MODES = ['workspace', 'monitoring'];
  var WORKSPACE_MODES = ['policies', 'audit'];
  var RULES_VIEWS = ['watchlist', 'raw'];
  var flashTimer = null;
  var watchlistJumpTimer = null;

  var state = {
    consoleMode: 'workspace',
    activeMode: 'policies',
    rulesView: 'watchlist',
    selectedEventId: '',
    allEvents: [],
    mutedAlerts: [],
    watchlist: { files: [], network: [], executables: [] },
    watchlistText: '',
    watchlistDraft: '',
    watchlistDirty: false,
    expandedEntries: {},
    editingRule: null,
    addingEntry: null,
    pendingDeletes: { entries: {}, rules: {} },
    searchQuery: '',
    searchFilter: 'all',
    liveSearchQuery: '',
    liveDecisionFilter: '',
    settingsLoaded: false,
    enforcementPaused: false
  };

  function authHeaders() {
    return { 'Authorization': 'Bearer ' + TOKEN };
  }

  function jsonHeaders() {
    return Object.assign({ 'Content-Type': 'application/json' }, authHeaders());
  }

  var _escEl = document.createElement('span');
  function esc(s) {
    _escEl.textContent = String(s || '');
    return _escEl.innerHTML;
  }

  function modeFromHash(hash) {
    var value = String(hash || '').replace(/^#/, '').trim().toLowerCase();
    if (WORKSPACE_MODES.indexOf(value) !== -1) return value;
    return 'policies';
  }

  function setBackendBanner(message) {
    var banner = document.getElementById('backend-status-banner');
    if (!banner) return;
    if (!message) {
      banner.classList.remove('visible');
      return;
    }
    banner.textContent = message;
    banner.classList.add('visible');
  }

  function setWSStatus(status) {
    var dot = document.getElementById('ws-dot');
    var label = document.getElementById('ws-label');
    dot.className = '';
    if (status === 'connected') {
      if (state.enforcementPaused) {
        dot.classList.add('paused');
      } else {
        dot.classList.add('connected');
      }
      label.textContent = 'Connected';
      return;
    }
    if (status === 'unauthorized') {
      dot.classList.add('unauthorized');
      label.textContent = 'Unauthorized';
      return;
    }
    if (status === 'offline' || status === 'disconnected') {
      dot.classList.add('disconnected');
      label.textContent = 'Offline';
      return;
    }
    label.textContent = 'Connecting...';
  }

  function setBackendState(stateValue, message) {
    backendState = stateValue;
    if (stateValue === 'unauthorized') {
      setBackendBanner(message || unauthorizedMessage);
    } else if (stateValue === 'offline') {
      setBackendBanner(message || 'NARC is offline or unreachable.');
    } else {
      setBackendBanner('');
    }
    setWSStatus(stateValue);
  }

  function setEnforcementUI(paused) {
    var toggle = document.getElementById('enforcement-toggle');
    var label = document.getElementById('enforcement-state');
    if (!toggle || !label) return;

    state.enforcementPaused = !!paused;
    toggle.setAttribute('aria-pressed', state.enforcementPaused ? 'true' : 'false');
    toggle.setAttribute('data-state', state.enforcementPaused ? 'paused' : 'active');
    label.textContent = state.enforcementPaused ? 'Paused' : 'Active';
    toggle.setAttribute('aria-label', state.enforcementPaused ? 'Enforcement: Paused' : 'Enforcement: Active');
    setWSStatus(backendState);
  }

  function handleResponseState(response) {
    if (response && response.status === 401) {
      setBackendState('unauthorized');
      return false;
    }
    setBackendState('connected');
    return true;
  }

  function handleRequestFailure() {
    if (backendState !== 'unauthorized') {
      setBackendState('offline');
    }
  }

  function setWorkspaceFlash(message, tone) {
    var flash = document.getElementById('workspace-flash');
    if (!flash) return;

    if (flashTimer) {
      window.clearTimeout(flashTimer);
      flashTimer = null;
    }

    if (!message) {
      flash.hidden = true;
      flash.textContent = '';
      flash.removeAttribute('data-tone');
      return;
    }

    flash.hidden = false;
    flash.textContent = message;
    if (tone) flash.setAttribute('data-tone', tone);
    else flash.removeAttribute('data-tone');

    flashTimer = window.setTimeout(function () {
      flash.hidden = true;
      flash.textContent = '';
      flash.removeAttribute('data-tone');
    }, 3500);
  }

  function applyHashMode() {
    setActiveMode(modeFromHash(window.location.hash), false);
  }

  function setConsoleMode(mode) {
    if (CONSOLE_MODES.indexOf(mode) === -1) mode = 'workspace';
    state.consoleMode = mode;

    document.querySelectorAll('.console-mode-tab').forEach(function (tab) {
      var active = tab.dataset.consoleMode === mode;
      tab.classList.toggle('active', active);
      tab.setAttribute('aria-pressed', active ? 'true' : 'false');
    });

    var center = document.getElementById('command-center');
    if (center) center.setAttribute('data-console-mode', mode);
  }

  function setActiveMode(mode, updateHash) {
    if (WORKSPACE_MODES.indexOf(mode) === -1) mode = 'policies';
    state.activeMode = mode;

    var tabs = document.querySelectorAll('.mode-tab');
    tabs.forEach(function (tab) {
      tab.classList.toggle('active', tab.dataset.mode === mode);
    });

    document.getElementById('view-policies').hidden = mode !== 'policies';
    document.getElementById('view-audit').hidden = mode !== 'audit';
    if (updateHash !== false && window.location.hash !== '#' + mode) {
      window.location.hash = '#' + mode;
      return;
    }

    renderPoliciesWorkspace();
    renderAuditTable();
  }

  document.querySelectorAll('.console-mode-tab').forEach(function (tab) {
    tab.addEventListener('click', function () {
      setConsoleMode(tab.dataset.consoleMode);
    });
  });

  document.querySelectorAll('.mode-tab').forEach(function (tab) {
    tab.addEventListener('click', function () {
      setActiveMode(tab.dataset.mode, true);
    });
  });

  function setRulesView(view) {
    if (RULES_VIEWS.indexOf(view) === -1) view = 'watchlist';
    state.rulesView = view;

    document.querySelectorAll('.rules-view-tab').forEach(function (tab) {
      tab.classList.toggle('active', tab.dataset.rulesView === view);
    });

    document.getElementById('rules-view-watchlist').hidden = view !== 'watchlist';
    document.getElementById('rules-view-raw').hidden = view !== 'raw';
  }

  document.querySelectorAll('.rules-view-tab').forEach(function (tab) {
    tab.addEventListener('click', function () {
      setRulesView(tab.dataset.rulesView);
    });
  });

  window.addEventListener('hashchange', applyHashMode);

  // ── Event helpers ──

  function eventExecutable(event) {
    return (event && (event.executable || event.comm)) || 'unknown';
  }

  function formatActor(record) {
    if (!record) return '';
    var username = String(record.username || '').trim();
    var uid = typeof record.uid === 'number' || String(record.uid || '') !== '' ? String(record.uid) : '';
    var kind = String(record.user_kind || '').trim();
    if (!username && !uid) return '';

    var text = username || uid;
    if (uid) text += ' (uid ' + uid + ')';
    if (kind === 'root') text += ' root';
    else if (kind === 'system') text += ' system user';
    else if (kind === 'login') text += ' login user';
    return text;
  }

  function eventResource(event) {
    if (!event) return { type: 'file', value: '' };
    if (event.file_path) {
      return { type: 'file', value: event.file_path };
    }
    var host = event.destination_host || event.destination_ip || '';
    if (host && host.indexOf(':') !== -1 && host.charAt(0) !== '[') {
      host = '[' + host + ']';
    }
    if (!host) return { type: 'file', value: '' };
    return {
      type: 'network',
      value: host + ':' + String(event.destination_port || '')
    };
  }

  function formatResource(event) {
    return eventResource(event).value;
  }

  function formatNetworkAddress(value) {
    var text = String(value || '').trim();
    if (!text) return '';
    if (text.indexOf(':') !== -1 && text.charAt(0) !== '[') {
      return '[' + text + ']';
    }
    return text;
  }

  function normalizeNetworkAddress(value) {
    return String(value || '').trim().replace(/^\[|\]$/g, '');
  }

  function displayEventExecutable(event) {
    var exe = eventExecutable(event);
    var pid = event && event.pid;
    if (pid === null || pid === undefined || pid === '' || pid === 0) return exe;
    return exe + ' (PID: ' + String(pid) + ')';
  }

  function displayEventPid(event) {
    var pid = event && event.pid;
    if (pid === null || pid === undefined || pid === '' || pid === 0) return '';
    return String(pid);
  }

  function displayEventResource(event) {
    if (!event) return '';
    if (event.file_path) return event.file_path;

    var host = String(event.destination_host || '').trim();
    var ip = String(event.destination_ip || '').trim();
    var port = String(event.destination_port || '');
    var hostDisplay = formatNetworkAddress(host);
    var ipDisplay = formatNetworkAddress(ip);

    if (host && ip && normalizeNetworkAddress(host) !== normalizeNetworkAddress(ip)) {
      return hostDisplay + ':' + port + ' (IP: ' + ipDisplay + ':' + port + ')';
    }

    return hostDisplay || ipDisplay ? (hostDisplay || ipDisplay) + ':' + port : '';
  }

  function displayEventSummary(event) {
    return displayEventExecutable(event) + ' -> ' + displayEventResource(event);
  }

  function eventKey(event) {
    var resource = eventResource(event);
    return eventExecutable(event) + '|' + resource.type + '|' + resource.value;
  }

  function decisionLabel(decision) {
    if (decision === 1 || decision === '1') return 'allow';
    if (decision === 2 || decision === '2') return 'deny';
    return String(decision || '').toLowerCase();
  }

  function decisionClass(decision) {
    var value = decisionLabel(decision);
    if (value === 'allow' || value === 'allowed') return 'decision-allowed';
    if (value === 'deny' || value === 'denied') return 'decision-denied';
    return 'decision-pending';
  }

  // ── Watchlist rule matching for events ──

  function preferredDecisionForEvent(event) {
    var action = String((event && event.review_action) || '').toLowerCase();
    if (action === 'allow_future') return 'allow';
    if (action === 'deny_future') return 'deny';

    var decision = decisionLabel(event && event.decision);
    if (decision === 'allow' || decision === 'allowed') return 'allow';
    if (decision === 'deny' || decision === 'denied') return 'deny';
    return '';
  }

  function findMatchingWatchTargetForEvent(event) {
    if (!event) return null;

    var exe = eventExecutable(event);
    var res = eventResource(event);
    var sections = [];
    var entryTarget = null;
    var candidates = [];

    if (res.type === 'file') {
      sections.push({ section: 'files', entries: state.watchlist.files || [], matchField: 'path', ruleField: 'executable' });
    } else if (res.type === 'network') {
      sections.push({ section: 'network', entries: state.watchlist.network || [], matchField: 'destination', ruleField: 'executable' });
    }
    // Also check executable entries
    sections.push({ section: 'executables', entries: state.watchlist.executables || [], matchField: 'path', ruleField: 'resource' });

    for (var s = 0; s < sections.length; s++) {
      var sec = sections[s];
      for (var e = 0; e < sec.entries.length; e++) {
        var entry = sec.entries[e];
        var entryKey = entry[sec.matchField] || '';

        // For file/network sections, entry key should match the resource value
        // For executable section, entry key should match the executable
        var keyMatches = false;
        if (sec.matchField === 'path' && sec.ruleField === 'executable') {
          keyMatches = entryKey === res.value;
        } else if (sec.matchField === 'destination') {
          keyMatches = entryKey === res.value;
        } else if (sec.ruleField === 'resource') {
          keyMatches = entryKey === exe;
        }

        if (!keyMatches) continue;
        if (!entryTarget && entry.id) {
          entryTarget = {
            section: sec.section,
            entryId: entry.id,
            ruleId: '',
            entry: entry,
            rule: null
          };
        }

        var rules = entry.rules || [];
        for (var r = 0; r < rules.length; r++) {
          var rule = rules[r];
          if (!rule.enabled && rule.enabled !== undefined && rule.enabled !== null) continue;
          if (rule.expires && new Date(rule.expires).getTime() < Date.now()) continue;

          // Check rule target matches
          var targetMatches = false;
          if (sec.ruleField === 'executable') {
            targetMatches = !rule.executable || rule.executable === '*' || rule.executable === exe;
          } else {
            targetMatches = !rule.resource || rule.resource === '*' || rule.resource === res.value;
          }

          if (targetMatches) {
            candidates.push({
              section: sec.section,
              entryId: entry.id || '',
              ruleId: rule.id || '',
              entry: entry,
              rule: rule,
              sortIndex: candidates.length
            });
          }
        }
      }
    }

    if (!candidates.length) return entryTarget;

    var preferredDecision = preferredDecisionForEvent(event);
    if (preferredDecision) {
      var filtered = candidates.filter(function (candidate) {
        return String((candidate.rule && candidate.rule.decision) || '').toLowerCase() === preferredDecision;
      });
      if (filtered.length) candidates = filtered;
    }

    candidates.sort(function (a, b) {
      var orderA = (a.rule && a.rule.order) || 0;
      var orderB = (b.rule && b.rule.order) || 0;
      if (!orderA && !orderB) return a.sortIndex - b.sortIndex;
      if (!orderA) return 1;
      if (!orderB) return -1;
      if (orderA !== orderB) return orderA - orderB;
      return a.sortIndex - b.sortIndex;
    });

    return candidates[0];
  }

  function findMatchingRuleForEvent(event) {
    var target = findMatchingWatchTargetForEvent(event);
    return target && target.rule ? target.rule : null;
  }

  function mutedAlertForEvent(event) {
    var key = eventKey(event);
    for (var i = 0; i < state.mutedAlerts.length; i++) {
      var rule = state.mutedAlerts[i];
      if (!rule || !rule.resource) continue;
      var ruleKey = String(rule.executable || '') + '|' + rule.resource.type + '|' + rule.resource.value;
      if (ruleKey === key) return rule;
    }
    return null;
  }

  function findEventById(id) {
    for (var i = 0; i < state.allEvents.length; i++) {
      if (state.allEvents[i] && state.allEvents[i].id === id) return state.allEvents[i];
    }
    return null;
  }

  function selectedEvent() {
    return findEventById(state.selectedEventId);
  }

  function upsertEventRecord(event) {
    if (!event || !event.id) return;
    for (var i = 0; i < state.allEvents.length; i++) {
      if (state.allEvents[i] && state.allEvents[i].id === event.id) {
        state.allEvents[i] = event;
        return;
      }
    }
    state.allEvents.unshift(event);
  }

  function markReviewedEvent(eventId, action) {
    var event = findEventById(eventId);
    if (!event) return;
    event.needs_review = false;
    event.review_action = action;
    event.reviewed_at = new Date().toISOString();
  }

  function futureStateForEvent(event) {
    // If the event was explicitly reviewed, show the review action result.
    var reviewAction = String((event && event.review_action) || '').toLowerCase();
    if (reviewAction === 'allow_future') return { kind: 'allow', label: 'Will Allow' };
    if (reviewAction === 'deny_future') return { kind: 'deny', label: 'Will Deny' };
    if (reviewAction === 'ack_silence' || reviewAction === 'silenced_exact_match') return { kind: 'muted', label: 'Muted' };
    if (reviewAction === 'ack') return { kind: 'ack', label: 'Acknowledged' };

    var muted = mutedAlertForEvent(event);
    if (muted) {
      return { kind: 'muted', label: 'Muted', mutedRule: muted };
    }

    // Only apply watchlist rules to events that still need review.
    // Past events with a final decision should not be retroactively
    // relabeled when new rules are added after the fact.
    if (event.needs_review) {
      var matchedRule = findMatchingRuleForEvent(event);
      if (matchedRule) {
        var d = String(matchedRule.decision || '').toLowerCase();
        if (d === 'allow') return { kind: 'allow', label: 'Will Allow', rule: matchedRule };
        if (d === 'deny') return { kind: 'deny', label: 'Will Deny', rule: matchedRule };
      }
    }

    return null;
  }

  function renderFutureStateBadge(event) {
    var stateValue = futureStateForEvent(event);
    if (!stateValue) return '';
    var cls = 'event-state-chip ';
    if (stateValue.kind === 'allow') cls += 'event-state-chip-allow';
    else if (stateValue.kind === 'deny') cls += 'event-state-chip-deny';
    else if (stateValue.kind === 'muted') cls += 'event-state-chip-mute';
    else cls += 'event-state-chip-neutral';
    return '<span class="' + cls + '">' + esc(stateValue.label) + '</span>';
  }

  function renderLiveRowActions(event) {
    var id = event.id || '';
    var actions = [];
    var stateValue = futureStateForEvent(event);

    if (event.needs_review && decisionLabel(event.decision) === 'deny') {
      if (!stateValue || stateValue.kind !== 'allow') {
        actions.push(renderPillButton('Allow Future', 'allow', 'window.allowEventPolicy(\'' + esc(id) + '\')'));
      }
      if (!stateValue || stateValue.kind !== 'deny') {
        actions.push(renderPillButton('Deny Future', 'deny', 'window.denyEventPolicy(\'' + esc(id) + '\')'));
      }
      actions.push(renderPillButton('Ack', 'neutral', 'window.ackEvent(\'' + esc(id) + '\')'));
      actions.push(renderPillButton('Mute Alert', 'mute', 'window.muteEventAlert(\'' + esc(id) + '\')'));
      return actions.join('');
    }

    if (stateValue && stateValue.kind === 'muted') {
      actions.push(renderFutureStateBadge(event));
      if (stateValue.mutedRule && stateValue.mutedRule.id) {
        actions.push(renderPillButton('Unsilence', 'neutral', 'window.unsilenceMutedAlert(\'' + esc(stateValue.mutedRule.id) + '\')'));
      }
      return actions.join('');
    }

    if (stateValue && stateValue.kind === 'allow') {
      actions.push(renderFutureStateBadge(event));
      actions.push(renderPillButton('Deny Future', 'deny', 'window.denyEventPolicy(\'' + esc(id) + '\')'));
      return actions.join('');
    }

    if (stateValue && stateValue.kind === 'deny') {
      actions.push(renderFutureStateBadge(event));
      actions.push(renderPillButton('Allow Future', 'allow', 'window.allowEventPolicy(\'' + esc(id) + '\')'));
      return actions.join('');
    }

    if (stateValue && stateValue.kind === 'ack') {
      actions.push(renderFutureStateBadge(event));
      actions.push(renderPillButton('Allow Future', 'allow', 'window.allowEventPolicy(\'' + esc(id) + '\')'));
      actions.push(renderPillButton('Deny Future', 'deny', 'window.denyEventPolicy(\'' + esc(id) + '\')'));
      return actions.join('');
    }

    // Only show the action that changes the current state.
    var cd = decisionLabel(event.decision);
    var isAllowed = cd === 'allow' || cd === 'allowed';
    var isDenied = cd === 'deny' || cd === 'denied';
    if (!isAllowed) {
      actions.push(renderPillButton('Allow Future', 'allow', 'window.allowEventPolicy(\'' + esc(id) + '\')'));
    }
    if (!isDenied) {
      actions.push(renderPillButton('Deny Future', 'deny', 'window.denyEventPolicy(\'' + esc(id) + '\')'));
    }
    return actions.join('');
  }

  function renderPillButton(label, tone, command) {
    return '<button type="button" class="event-action-pill event-action-pill-' + tone + '" onclick="event.stopPropagation(); ' + command + '">' + esc(label) + '</button>';
  }

  function renderMatchingWatchTargetButton(event) {
    var target = findMatchingWatchTargetForEvent(event);
    if (!target || !target.entryId) return '';
    var label = target.ruleId ? 'Show Matching Rule in Watchlist' : 'Show Matching Watch in Watchlist';
    return '<button type="button" class="btn btn-secondary focus-jump-action" onclick="event.stopPropagation(); window.jumpToMatchingRuleForSelectedEvent()">' + esc(label) + '</button>';
  }

  function clearWatchlistJumpHighlight() {
    if (watchlistJumpTimer) {
      window.clearTimeout(watchlistJumpTimer);
      watchlistJumpTimer = null;
    }
    document.querySelectorAll('.wl-jump-highlight').forEach(function (el) {
      el.classList.remove('wl-jump-highlight');
    });
  }

  function resetWatchlistFiltersForJump() {
    state.searchQuery = '';
    state.searchFilter = 'all';

    var searchInput = document.getElementById('wl-search');
    if (searchInput) searchInput.value = '';

    document.querySelectorAll('.wl-filter-pill').forEach(function (pill) {
      pill.classList.toggle('active', pill.dataset.filter === 'all');
    });
  }

  function scrollToMatchingWatchTarget(target) {
    if (!target || !target.entryId) return;

    clearWatchlistJumpHighlight();

    var selector = '.wl-entry-row[data-entry-id="' + esc(target.entryId) + '"]';
    if (target.ruleId) {
      selector = '.wl-rule-card[data-rule-id="' + esc(target.ruleId) + '"]';
    }

    var el = document.querySelector(selector);
    if (!el) return;

    el.classList.remove('wl-jump-highlight');
    void el.offsetWidth;
    el.classList.add('wl-jump-highlight');
    el.scrollIntoView({ behavior: 'smooth', block: 'center' });
    watchlistJumpTimer = window.setTimeout(function () {
      el.classList.remove('wl-jump-highlight');
      watchlistJumpTimer = null;
    }, 1800);
  }

  // ── Live Log ──

  function hasLiveLogTextSelection() {
    var selection = window.getSelection ? window.getSelection() : null;
    var stream = document.getElementById('events-stream');
    if (!selection || selection.isCollapsed || !stream || !selection.rangeCount) return false;
    return stream.contains(selection.getRangeAt(0).commonAncestorContainer);
  }

  function liveDecisionMatches(event, filter) {
    if (!filter) return true;
    var decision = decisionLabel(event && event.decision);
    if (filter === 'allow' || filter === 'allowed') return decision === 'allow' || decision === 'allowed';
    if (filter === 'deny' || filter === 'denied') return decision === 'deny' || decision === 'denied';
    return decision === filter;
  }

  function matchesLiveLogFilters(event) {
    var query = String(state.liveSearchQuery || '').toLowerCase();
    var decisionFilter = String(state.liveDecisionFilter || '').toLowerCase();
    if (!liveDecisionMatches(event, decisionFilter)) return false;
    if (!query) return true;

    var hay =
      eventExecutable(event) + ' ' +
      formatResource(event) + ' ' +
      String(event.decision || '') + ' ' +
      String(event.taint_reason || '') + ' ' +
      String((event.provider_tags || []).join(' ')) + ' ' +
      String(formatActor(event) || '');
    return hay.toLowerCase().indexOf(query) !== -1;
  }

  function renderLiveLog() {
    var container = document.getElementById('events-stream');
    var filtered = state.allEvents.filter(matchesLiveLogFilters);
    var eventsToRender = filtered.slice(0, MAX_LIVE_ROWS);
    document.getElementById('live-count').textContent = String(eventsToRender.length);

    if (!eventsToRender.length) {
      container.innerHTML = '<div class="empty-state">' + (state.allEvents.length ? 'No live events match the current filters.' : 'Waiting for events...') + '</div>';
      return;
    }

    container.innerHTML = eventsToRender.map(function (event) {
      var taint = event.tainted ? (event.provider_tags && event.provider_tags.length ? event.provider_tags.join(', ') : (event.taint_reason || 'tainted')) : 'clean';
      var rowClass = 'live-log-row';
      if (state.selectedEventId === event.id) rowClass += ' selected';
      if (event.needs_review && decisionLabel(event.decision) === 'deny') rowClass += ' review';

      return (
        '<div class="' + rowClass + '" onclick="window.selectLiveEvent(\'' + esc(event.id || '') + '\')">' +
          '<span>' + esc(event.timestamp ? new Date(event.timestamp).toLocaleTimeString() : '') + '</span>' +
          '<span class="decision ' + decisionClass(event.decision) + '">' + esc(String(event.decision || 'pending').toUpperCase()) + '</span>' +
          '<span class="log-text" title="' + esc(displayEventSummary(event)) + '">' + esc(displayEventSummary(event)) + '</span>' +
          '<span class="log-taint" title="' + esc(taint) + '">' + esc(taint) + '</span>' +
          '<span class="event-actions">' + renderLiveRowActions(event) + '</span>' +
        '</div>'
      );
    }).join('');
  }

  // ── Policies Workspace ──

  function renderPoliciesWorkspace() {
    renderPolicyFocusPanel();
    setRulesView(state.rulesView);
    renderWatchlistAccordion();
    renderMutedAlerts();
  }

  function renderPolicyFocusPanel() {
    var panel = document.getElementById('policy-focus-panel');
    var event = selectedEvent();
    if (!event) {
      panel.innerHTML =
        '<div class="focus-empty">' +
          '<p class="eyebrow">Selected Event</p>' +
          '<h3>No Live Event Selected</h3>' +
          '<p>Choose a row from the live log to allow, deny, mute, or draft a custom rule from that exact event.</p>' +
        '</div>';
      return;
    }

    var actor = formatActor(event);
    var futureState = renderFutureStateBadge(event);
    var controls = renderLiveRowActions(event);
    var watchTargetControl = renderMatchingWatchTargetButton(event);
    var matchingRule = findMatchingRuleForEvent(event);
    var pid = displayEventPid(event);
    var focusActions = [];
    var tags = Array.isArray(event.provider_tags) && event.provider_tags.length ? event.provider_tags.join(', ') : 'tainted';
    if (controls) focusActions.push(controls);
    if (watchTargetControl) focusActions.push(watchTargetControl);
    panel.innerHTML =
      '<div class="focus-summary">' +
        '<div class="focus-header">' +
          '<div>' +
            '<p class="eyebrow">Selected Event</p>' +
            '<h3 class="focus-title">Inspector</h3>' +
            '<p class="panel-copy">Plain click focuses this event. Dragging across the console keeps text selection intact for copying.</p>' +
          '</div>' +
          (futureState ? '<div>' + futureState + '</div>' : '') +
        '</div>' +
        '<div class="focus-topline">' +
          '<div>' +
            '<p class="focus-process">' + esc(displayEventExecutable(event)) + '</p>' +
            '<div class="focus-resource">' + esc(displayEventResource(event)) + '</div>' +
          '</div>' +
        '</div>' +
        '<div class="focus-meta">' +
          (pid ? '<span class="meta-chip">PID ' + esc(pid) + '</span>' : '') +
          (actor ? '<span class="meta-chip">' + esc(actor) + '</span>' : '') +
          (event.tainted ? '<span class="taint-chip">' + esc(event.taint_reason || 'tainted') + '</span>' : '<span class="meta-chip">clean</span>') +
        '</div>' +
        '<div class="focus-actions">' + focusActions.join('') + '</div>' +
        (matchingRule ?
          '<div class="inspector-section">' +
            '<p class="eyebrow">Matched Rule</p>' +
            '<div class="inspector-section-title">' + esc(String(matchingRule.decision || '').toUpperCase()) + '</div>' +
            '<p class="panel-copy">' + esc(matchingRule.executable || matchingRule.resource || 'Rule attached to the selected watch target') + '</p>' +
          '</div>' : '') +
        (event.tainted ?
          '<div class="inspector-section">' +
            '<p class="eyebrow">Why NARC Cared</p>' +
            '<div class="inspector-section-title">' + esc(event.taint_reason || 'Inherited sensitive context') + '</div>' +
            '<p class="panel-copy">' + esc(tags) + '</p>' +
          '</div>' : '') +
      '</div>';
  }

  function renderTaintContext() {
    var panel = document.getElementById('taint-context-panel');
    var content = document.getElementById('taint-context-content');
    var event = selectedEvent();
    if (!event || !event.tainted) {
      panel.hidden = true;
      content.className = 'empty-state';
      content.textContent = 'Select a tainted event to see inherited context.';
      return;
    }

    panel.hidden = false;
    var tags = Array.isArray(event.provider_tags) && event.provider_tags.length ? event.provider_tags.join(', ') : 'tainted';
    content.className = '';
    content.innerHTML =
      '<div class="focus-summary">' +
        '<div><strong>Reason</strong><p class="panel-copy">' + esc(event.taint_reason || 'Inherited sensitive context') + '</p></div>' +
        '<div><strong>Tags</strong><p class="panel-copy">' + esc(tags) + '</p></div>' +
      '</div>';
  }

  // ── Watchlist Accordion ──

  var SECTION_META = {
    files: { icon: '\uD83D\uDCC4', label: 'Files', accent: '#58a6ff', keyField: 'path', placeholder: '~/.ssh/id_ed25519' },
    network: { icon: '\uD83C\uDF10', label: 'Network', accent: '#bc8cff', keyField: 'destination', placeholder: 'api.openai.com:443' },
    executables: { icon: '\u2699\uFE0F', label: 'Executables', accent: '#d29922', keyField: 'path', placeholder: '/usr/bin/curl' }
  };

  function filterEntries(entries, section) {
    var meta = SECTION_META[section];
    var query = state.searchQuery.toLowerCase();
    var filter = state.searchFilter;

    return entries.filter(function (entry) {
      // Apply has-rules / no-rules filter
      var ruleCount = (entry.rules || []).length;
      if (filter === 'has-rules' && ruleCount === 0) return false;
      if (filter === 'no-rules' && ruleCount > 0) return false;

      // Apply text search
      if (!query) return true;
      var key = (entry[meta.keyField] || '').toLowerCase();
      if (key.indexOf(query) !== -1) return true;

      // Search in rules
      var rules = entry.rules || [];
      for (var i = 0; i < rules.length; i++) {
        var r = rules[i];
        var hay = (r.executable || '') + ' ' + (r.resource || '') + ' ' + (r.decision || '');
        if (hay.toLowerCase().indexOf(query) !== -1) return true;
      }
      return false;
    });
  }

  function cloneData(value) {
    return JSON.parse(JSON.stringify(value));
  }

  function entryIdentityValue(section, entry) {
    var meta = SECTION_META[section];
    if (!meta || !entry) return '';
    return String(entry[meta.keyField] || '');
  }

  function entryMatchesCurrentFilter(section, entry) {
    return filterEntries([entry], section).length > 0;
  }

  function findEntryRecord(section, entryId) {
    var entries = state.watchlist[section] || [];
    for (var i = 0; i < entries.length; i++) {
      if (entries[i].id === entryId) {
        return { entry: entries[i], index: i };
      }
    }
    return null;
  }

  function findEntryByIdentity(section, entryLike) {
    var entries = state.watchlist[section] || [];
    var key = entryIdentityValue(section, entryLike);
    for (var i = 0; i < entries.length; i++) {
      if (entryIdentityValue(section, entries[i]) === key) {
        return entries[i];
      }
    }
    return null;
  }

  function findRuleRecord(ruleId) {
    var sections = ['files', 'network', 'executables'];
    for (var s = 0; s < sections.length; s++) {
      var section = sections[s];
      var entries = state.watchlist[section] || [];
      for (var i = 0; i < entries.length; i++) {
        var rules = entries[i].rules || [];
        for (var j = 0; j < rules.length; j++) {
          if (rules[j].id === ruleId) {
            return {
              section: section,
              entry: entries[i],
              entryId: entries[i].id,
              entryIndex: i,
              rule: rules[j],
              ruleIndex: j
            };
          }
        }
      }
    }
    return null;
  }

  function buildEntryRequestBody(section, entry) {
    var meta = SECTION_META[section];
    var body = {};
    body[meta.keyField] = entry[meta.keyField] || '';
    return body;
  }

  function buildRuleRequestBody(section, rule) {
    var body = {
      decision: String(rule.decision || 'allow').toLowerCase(),
      enabled: rule.enabled !== false
    };

    if (section === 'executables') {
      body.resource = rule.resource || '';
      body.type = rule.type || 'file';
    } else {
      body.executable = rule.executable || '';
    }

    return body;
  }

  function clearScheduledPendingDelete(pending) {
    if (!pending) return;
    if (pending.fadeTimer) {
      window.clearTimeout(pending.fadeTimer);
      pending.fadeTimer = null;
    }
    if (pending.removeTimer) {
      window.clearTimeout(pending.removeTimer);
      pending.removeTimer = null;
    }
  }

  function clearPendingEntryDelete(entryId) {
    var pending = state.pendingDeletes.entries[entryId];
    if (!pending) return;
    clearScheduledPendingDelete(pending);
    delete state.pendingDeletes.entries[entryId];
  }

  function clearPendingRuleDelete(ruleId) {
    var pending = state.pendingDeletes.rules[ruleId];
    if (!pending) return;
    clearScheduledPendingDelete(pending);
    delete state.pendingDeletes.rules[ruleId];
  }

  function clearPendingRuleDeletesForEntry(section, entryId) {
    var ruleIds = Object.keys(state.pendingDeletes.rules);
    for (var i = 0; i < ruleIds.length; i++) {
      var pending = state.pendingDeletes.rules[ruleIds[i]];
      if (pending && pending.section === section && pending.entryId === entryId) {
        clearPendingRuleDelete(ruleIds[i]);
      }
    }
  }

  function expirePendingEntryDelete(entryId) {
    var pending = state.pendingDeletes.entries[entryId];
    if (!pending) return;
    clearPendingRuleDeletesForEntry(pending.section, entryId);
    clearPendingEntryDelete(entryId);
    delete state.expandedEntries[entryId];
    renderWatchlistAccordion();
  }

  function expirePendingRuleDelete(ruleId) {
    clearPendingRuleDelete(ruleId);
    renderWatchlistAccordion();
  }

  function schedulePendingDelete(pending, onExpire) {
    clearScheduledPendingDelete(pending);
    pending.isFading = false;
    pending.fadeTimer = window.setTimeout(function () {
      pending.isFading = true;
      renderWatchlistAccordion();
    }, Math.max(PENDING_DELETE_MS - PENDING_DELETE_FADE_MS, 0));
    pending.removeTimer = window.setTimeout(onExpire, PENDING_DELETE_MS);
  }

  function countRulesByDecision(rules) {
    var allow = 0, deny = 0;
    for (var i = 0; i < rules.length; i++) {
      if (rules[i].decision === 'allow') allow++;
      else if (rules[i].decision === 'deny') deny++;
    }
    return { allow: allow, deny: deny };
  }

  function renderRuleBadges(rules) {
    var counts = countRulesByDecision(rules);
    if (!rules.length) {
      return '<span class="wl-no-rules">no rules</span>';
    }
    var html = '';
    if (counts.allow > 0) {
      html += '<span class="wl-rule-badge wl-rule-badge-allow">' + counts.allow + ' allow</span>';
    }
    if (counts.deny > 0) {
      html += '<span class="wl-rule-badge wl-rule-badge-deny">' + counts.deny + ' deny</span>';
    }
    return html;
  }

  function renderRuleEditor(section, entryId, rule) {
    var isExeSection = section === 'executables';
    var existingRule = rule || {};
    var isEdit = !!(existingRule.id);

    var targetLabel = isExeSection ? 'Resource' : 'Executable';
    var targetPlaceholder = isExeSection ? '~/.ssh/* or api.openai.com:443' : '/usr/bin/curl or *';
    var targetValue = isExeSection ? (existingRule.resource || '') : (existingRule.executable || '');
    var decisionValue = existingRule.decision || 'allow';
    var enabledValue = existingRule.enabled !== false;

    var html =
      '<div class="wl-rule-editor" id="rule-editor-active">' +
        '<div class="wl-rule-editor-fields">' +
          '<div class="wl-rule-editor-field">' +
            '<label>' + esc(targetLabel) + '</label>' +
            '<input type="text" id="rule-editor-target" value="' + esc(targetValue) + '" placeholder="' + esc(targetPlaceholder) + '" />' +
          '</div>';

    if (isExeSection) {
      html +=
          '<div class="wl-rule-editor-field" style="flex: 0 0 100px;">' +
            '<label>Type</label>' +
            '<select id="rule-editor-type">' +
              '<option value="file"' + (existingRule.type === 'file' || !existingRule.type ? ' selected' : '') + '>File</option>' +
              '<option value="network"' + (existingRule.type === 'network' ? ' selected' : '') + '>Network</option>' +
            '</select>' +
          '</div>';
    }

    html +=
          '<div class="wl-rule-editor-field" style="flex: 0 0 100px;">' +
            '<label>Decision</label>' +
            '<select id="rule-editor-decision">' +
              '<option value="allow"' + (decisionValue === 'allow' ? ' selected' : '') + '>Allow</option>' +
              '<option value="deny"' + (decisionValue === 'deny' ? ' selected' : '') + '>Deny</option>' +
            '</select>' +
          '</div>' +
          '<div class="wl-rule-editor-field" style="flex: 0 0 80px;">' +
            '<label>Enabled</label>' +
            '<label class="toggle"><input type="checkbox" id="rule-editor-enabled"' + (enabledValue ? ' checked' : '') + ' /><span class="toggle-slider"></span></label>' +
          '</div>' +
        '</div>' +
        '<div class="wl-rule-editor-actions">' +
          '<button type="button" class="btn btn-primary btn-sm" onclick="window.saveRuleEditor()">' + (isEdit ? 'Update' : 'Add Rule') + '</button>' +
          '<button type="button" class="btn btn-secondary btn-sm" onclick="window.cancelRuleEditor()">Cancel</button>' +
        '</div>' +
      '</div>';

    return html;
  }

  function renderRuleCard(section, entryId, rule, index, pendingDelete, entryPendingDelete) {
    var isExeSection = section === 'executables';
    var d = String(rule.decision || 'allow').toLowerCase();
    var target = isExeSection ? (rule.resource || '*') : (rule.executable || '*');
    var isEnabled = rule.enabled !== false;
    var isEditing = !pendingDelete && !entryPendingDelete && state.editingRule && state.editingRule.ruleId === rule.id;
    var cardClass = 'wl-rule-card';

    if (pendingDelete || entryPendingDelete) {
      cardClass += ' wl-rule-card-pending-delete';
    }
    if ((pendingDelete && pendingDelete.isFading) || (entryPendingDelete && entryPendingDelete.isFading)) {
      cardClass += ' wl-pending-delete-fading';
    }

    if (isEditing) {
      return renderRuleEditor(section, entryId, rule);
    }

    var attrs = ' class="' + cardClass + '" data-decision="' + esc(d) + '"';
    if (!pendingDelete && !entryPendingDelete) {
      attrs += ' data-rule-id="' + esc(rule.id) + '" draggable="true"';
    }

    var html =
      '<div' + attrs + '>' +
        '<span class="wl-rule-drag-handle" title="' + esc(pendingDelete || entryPendingDelete ? 'Pending delete' : 'Drag to reorder') + '">&#x2630;</span>' +
        '<span class="wl-rule-order">' + (index + 1) + '</span>' +
        '<span class="wl-rule-decision wl-rule-decision-' + esc(d) + '">' + esc(d.toUpperCase()) + '</span>' +
        '<span class="wl-rule-target" title="' + esc(target) + '">' + esc(target) + '</span>';

    if (isExeSection && rule.type) {
      html += '<span class="wl-rule-status">' + esc(rule.type) + '</span>';
    }

    if (!isEnabled) {
      html += '<span class="wl-rule-status wl-rule-status-disabled">disabled</span>';
    }

    if (!entryPendingDelete) {
      html += '<div class="wl-rule-actions">';
      if (pendingDelete) {
        html += '<button type="button" class="wl-rule-action-btn wl-rule-action-btn-undo" onclick="event.stopPropagation(); window.undoDeleteWatchlistRule(\'' + esc(rule.id) + '\')">Undo</button>';
      } else {
        html += '<button type="button" class="wl-rule-action-btn" onclick="event.stopPropagation(); window.editWatchlistRule(\'' + esc(section) + '\', \'' + esc(entryId) + '\', \'' + esc(rule.id) + '\')">Edit</button>';
        html += '<button type="button" class="wl-rule-action-btn wl-rule-action-btn-delete" onclick="event.stopPropagation(); window.deleteWatchlistRule(\'' + esc(rule.id) + '\')">Del</button>';
      }
      html += '</div>';
    }

    html += '</div>';
    return html;
  }

  function renderRulesPanel(section, entry, entryPendingDelete) {
    var rules = entry.rules || [];
    var entryId = entry.id;
    var html = '<div class="wl-rules-panel" data-section="' + esc(section) + '" data-entry-id="' + esc(entryId) + '">';
    var displayRules = [];
    var actualRuleIDs = {};

    for (var i = 0; i < rules.length; i++) {
      actualRuleIDs[rules[i].id] = true;
      displayRules.push({
        rule: rules[i],
        sortIndex: i,
        pendingDelete: entryPendingDelete ? null : (state.pendingDeletes.rules[rules[i].id] || null)
      });
    }

    if (!entryPendingDelete) {
      var pendingRuleIDs = Object.keys(state.pendingDeletes.rules);
      for (var j = 0; j < pendingRuleIDs.length; j++) {
        var pendingRule = state.pendingDeletes.rules[pendingRuleIDs[j]];
        if (!pendingRule || pendingRule.section !== section || pendingRule.entryId !== entryId || actualRuleIDs[pendingRule.ruleId]) {
          continue;
        }
        displayRules.push({
          rule: pendingRule.snapshot,
          sortIndex: pendingRule.originalIndex,
          pendingDelete: pendingRule
        });
      }
    }

    displayRules.sort(function (a, b) {
      return a.sortIndex - b.sortIndex;
    });

    if (displayRules.length > 1 && !entryPendingDelete) {
      html += '<div class="wl-order-hint">Later rules override earlier ones when both match. Drag to reorder.</div>';
    }

    for (var k = 0; k < displayRules.length; k++) {
      html += renderRuleCard(section, entryId, displayRules[k].rule, k, displayRules[k].pendingDelete, entryPendingDelete);
    }

    if (!entryPendingDelete && state.editingRule && !state.editingRule.ruleId && state.editingRule.section === section && state.editingRule.entryId === entryId) {
      html += renderRuleEditor(section, entryId, null);
    }

    if (!entryPendingDelete) {
      html += '<button type="button" class="wl-add-rule-btn" onclick="event.stopPropagation(); window.addWatchlistRule(\'' + esc(section) + '\', \'' + esc(entryId) + '\')">+ Add Rule</button>';
    }
    html += '</div>';
    return html;
  }

  function renderWatchlistEntry(section, entry, pendingDelete) {
    var meta = SECTION_META[section];
    var entryId = entry.id || '';
    var entryKey = entryIdentityValue(section, entry);
    var rules = entry.rules || [];
    var isExpanded = pendingDelete ? !!pendingDelete.wasExpanded : !!state.expandedEntries[entryId];
    var rowClass = 'wl-entry-row' + (isExpanded ? ' expanded' : '');

    if (pendingDelete) {
      rowClass += ' wl-entry-row-pending-delete';
      if (pendingDelete.isFading) {
        rowClass += ' wl-pending-delete-fading';
      }
    }

    var html = '<div class="' + rowClass + '" data-entry-id="' + esc(entryId) + '"';
    if (!pendingDelete) {
      html += ' onclick="window.toggleWatchlistEntry(\'' + esc(entryId) + '\')"';
    }
    html += '>';
    html += '<span class="wl-entry-arrow">\u25B6</span>';
    html += '<span class="wl-entry-path" title="' + esc(entryKey) + '">' + esc(entryKey) + '</span>';
    html += '<div class="wl-rule-badges">' + renderRuleBadges(rules) + '</div>';

    if (pendingDelete) {
      html += '<button type="button" class="wl-entry-delete wl-entry-delete-undo" onclick="event.stopPropagation(); window.undoDeleteWatchlistEntry(\'' + esc(entryId) + '\')" title="Restore entry">Undo</button>';
    } else {
      html += '<button type="button" class="wl-entry-delete" onclick="event.stopPropagation(); window.deleteWatchlistEntry(\'' + esc(section) + '\', \'' + esc(entryId) + '\')" title="Remove entry">&#x2715;</button>';
    }

    html += '</div>';

    if (isExpanded) {
      html += renderRulesPanel(section, entry, pendingDelete || null);
    }

    return html;
  }

  function renderWatchlistAccordion() {
    var container = document.getElementById('wl-accordion');
    var html = '';

    var sectionOrder = ['files', 'network', 'executables'];
    for (var s = 0; s < sectionOrder.length; s++) {
      var section = sectionOrder[s];
      var meta = SECTION_META[section];
      var entries = state.watchlist[section] || [];
      var displayEntries = [];
      var pendingEntryIDs = Object.keys(state.pendingDeletes.entries);
      var renderedEntryIDs = {};
      var isOpen = true; // sections always open by default

      for (var i = 0; i < entries.length; i++) {
        var entry = entries[i];
        if (!entryMatchesCurrentFilter(section, entry)) continue;
        displayEntries.push({
          entry: entry,
          pendingDelete: state.pendingDeletes.entries[entry.id] || null,
          sortIndex: i
        });
        renderedEntryIDs[entry.id] = true;
      }

      for (var p = 0; p < pendingEntryIDs.length; p++) {
        var pendingEntry = state.pendingDeletes.entries[pendingEntryIDs[p]];
        if (!pendingEntry || pendingEntry.section !== section || renderedEntryIDs[pendingEntry.entryId]) {
          continue;
        }
        if (!entryMatchesCurrentFilter(section, pendingEntry.snapshot)) continue;
        displayEntries.push({
          entry: pendingEntry.snapshot,
          pendingDelete: pendingEntry,
          sortIndex: pendingEntry.originalIndex
        });
      }

      displayEntries.sort(function (a, b) {
        return a.sortIndex - b.sortIndex;
      });

      html += '<div class="wl-section open" data-section="' + esc(section) + '">';
      html += '<div class="wl-section-header" data-section="' + esc(section) + '" onclick="window.toggleWatchlistSection(this)">';
      html += '<span class="wl-section-arrow">\u25B6</span>';
      html += '<span class="wl-section-icon">' + meta.icon + '</span>';
      html += '<span class="wl-section-name">' + esc(meta.label) + '</span>';
      html += '<span class="wl-section-count">' + displayEntries.length + '</span>';
      html += '<button type="button" class="wl-section-add" onclick="event.stopPropagation(); window.beginAddEntry(\'' + esc(section) + '\')">+ Add</button>';
      html += '</div>';

      html += '<div class="wl-section-body">';

      // Show add entry form if active
      if (state.addingEntry === section) {
        html += '<div class="wl-add-entry-form">' +
          '<input type="text" id="add-entry-input-' + esc(section) + '" placeholder="' + esc(meta.placeholder) + '" />' +
          '<button type="button" class="btn btn-primary btn-sm" onclick="window.submitAddEntry(\'' + esc(section) + '\')">Add</button>' +
          '<button type="button" class="btn btn-secondary btn-sm" onclick="window.cancelAddEntry()">Cancel</button>' +
          '</div>';
      }

      if (!displayEntries.length && state.addingEntry !== section) {
        html += '<div class="empty-state" style="padding: 14px;">No entries' + (state.searchQuery ? ' matching search' : '') + '</div>';
      }

      for (var e = 0; e < displayEntries.length; e++) {
        html += renderWatchlistEntry(section, displayEntries[e].entry, displayEntries[e].pendingDelete);
      }

      html += '</div>'; // section-body
      html += '</div>'; // wl-section
    }

    container.innerHTML = html;

    // Auto-focus add entry input if it was just shown
    if (state.addingEntry) {
      var input = document.getElementById('add-entry-input-' + state.addingEntry);
      if (input) input.focus();
    }
  }

  // ── Muted Alerts ──

  function renderMutedAlerts() {
    var container = document.getElementById('muted-alerts-list');
    if (!state.mutedAlerts.length) {
      container.innerHTML = '<div class="empty-state">No muted alerts</div>';
      return;
    }

    container.innerHTML = state.mutedAlerts.map(function (rule) {
      return (
        '<div class="muted-alert-item">' +
          '<div class="muted-alert-copy">' +
            '<strong>' + esc(rule.executable || '') + '</strong>' +
            '<span>' + esc((rule.resource && rule.resource.value) || '') + '</span>' +
          '</div>' +
          '<button type="button" class="btn btn-secondary" onclick="window.unsilenceMutedAlert(\'' + esc(rule.id || '') + '\')">Unsilence</button>' +
        '</div>'
      );
    }).join('');
  }

  // ── Audit Table ──

  function auditStateLabel(event) {
    var stateValue = futureStateForEvent(event);
    if (!stateValue) return '<span class="decision decision-pending">none</span>';
    var cls = 'decision decision-pending';
    if (stateValue.kind === 'allow') cls = 'decision decision-allowed';
    else if (stateValue.kind === 'deny') cls = 'decision decision-denied';
    return '<span class="' + cls + '">' + esc(stateValue.label.toLowerCase()) + '</span>';
  }

  function renderAuditTable() {
    var tbody = document.getElementById('audit-tbody');
    if (!tbody) return;

    var table = document.getElementById('audit-table');
    var empty = document.getElementById('audit-empty');
    var search = String(document.getElementById('audit-search').value || '').toLowerCase();
    var decisionFilter = String(document.getElementById('audit-filter-decision').value || '').toLowerCase();

    var filtered = state.allEvents.filter(function (event) {
      if (decisionFilter && String(event.decision || '').toLowerCase().indexOf(decisionFilter) === -1) return false;
      if (!search) return true;

      var hay =
        eventExecutable(event) + ' ' +
        formatResource(event) + ' ' +
        String(event.decision || '') + ' ' +
        String(event.taint_reason || '') + ' ' +
        String((event.provider_tags || []).join(' ')) + ' ' +
        String(formatActor(event) || '');
      return hay.toLowerCase().indexOf(search) !== -1;
    });

    if (!filtered.length) {
      table.hidden = true;
      empty.hidden = false;
      empty.textContent = state.allEvents.length ? 'No matching historical events' : 'No events recorded yet';
      return;
    }

    table.hidden = false;
    empty.hidden = true;
    tbody.innerHTML = filtered.map(function (event) {
      var taint = event.tainted ? ((event.provider_tags && event.provider_tags.length) ? event.provider_tags.join(', ') : (event.taint_reason || 'tainted')) : 'clean';
      return (
        '<tr>' +
          '<td class="col-time">' + esc(event.timestamp ? new Date(event.timestamp).toLocaleString() : '') + '</td>' +
          '<td class="col-exe" title="' + esc(displayEventExecutable(event)) + '">' + esc(displayEventExecutable(event)) + '</td>' +
          '<td class="col-user">' + esc(formatActor(event)) + '</td>' +
          '<td class="col-resource" title="' + esc(displayEventResource(event)) + '">' + esc(displayEventResource(event)) + '</td>' +
          '<td title="' + esc(taint) + '">' + esc(taint) + '</td>' +
          '<td><span class="decision ' + decisionClass(event.decision) + '">' + esc(String(event.decision || 'pending')) + '</span></td>' +
          '<td>' + auditStateLabel(event) + '</td>' +
          '<td class="audit-row-focus"><button type="button" class="btn btn-secondary" onclick="window.focusAuditEvent(\'' + esc(event.id || '') + '\')">Focus</button></td>' +
        '</tr>'
      );
    }).join('');
  }

  // ── Data loading ──

  function loadEvents() {
    return fetch('/api/events', { headers: authHeaders() })
      .then(function (response) {
        if (!handleResponseState(response)) throw new Error('unauthorized');
        return response.json();
      })
      .then(function (data) {
        state.allEvents = Array.isArray(data) ? data.slice().reverse() : [];
        if (!findEventById(state.selectedEventId)) {
          state.selectedEventId = state.allEvents.length ? state.allEvents[0].id : '';
        }
        renderLiveLog();
        renderPoliciesWorkspace();
        renderAuditTable();
      })
      .catch(function () {
        handleRequestFailure();
        renderLiveLog();
        renderAuditTable();
      });
  }

  function loadMutedAlerts() {
    return fetch('/api/muted-alerts', { headers: authHeaders() })
      .then(function (response) {
        if (!handleResponseState(response)) throw new Error('unauthorized');
        return response.json();
      })
      .then(function (data) {
        state.mutedAlerts = Array.isArray(data) ? data : [];
        renderLiveLog();
        renderPoliciesWorkspace();
        renderAuditTable();
      })
      .catch(function () {
        handleRequestFailure();
        document.getElementById('muted-alerts-list').innerHTML =
          '<div class="empty-state">' + (backendState === 'unauthorized' ? 'Unauthorized. Reopen NARC with the current token.' : 'Failed to load muted alerts') + '</div>';
      });
  }

  function loadSettings() {
    return fetch('/api/settings', { headers: authHeaders() })
      .then(function (response) {
        if (!handleResponseState(response)) throw new Error('unauthorized');
        return response.json();
      })
      .then(applySettingsSnapshot)
      .catch(function () {
        handleRequestFailure();
        setWatchlistStatus(backendState === 'unauthorized' ? 'Unauthorized. Reopen NARC with the current token.' : 'Failed to load watchlist', 'error');
      });
  }

  function applySettingsSnapshot(data) {
    state.settingsLoaded = true;
    state.watchlist = data && data.watchlist ? data.watchlist : { files: [], network: [], executables: [] };
    state.watchlistText = (data && data.watchlist_text) || '';
    setEnforcementUI(!!(data && data.enforcement_paused));
    if (!state.watchlistDirty) state.watchlistDraft = state.watchlistText;
    var watchlistInput = document.getElementById('watchlist-input');
    if (watchlistInput && !state.watchlistDirty) watchlistInput.value = state.watchlistDraft;
    renderWatchlistAccordion();
    renderLiveLog();
    renderAuditTable();
  }

  function refreshRulesData() {
    return Promise.all([loadMutedAlerts(), loadSettings()]);
  }

  // ── WebSocket ──

  function connectWS() {
    if (!TOKEN) {
      setBackendState('unauthorized');
      return;
    }

    setBackendState('connecting');
    var proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
    var url = proto + '://' + window.location.host + '/api/events/ws';
    var ws = new WebSocket(url);
    var opened = false;
    var authenticated = false;

    ws.addEventListener('open', function () {
      opened = true;
      ws.send(JSON.stringify({ type: 'auth', token: TOKEN }));
    });

    ws.addEventListener('message', function (evt) {
      var msg;
      try { msg = JSON.parse(evt.data); } catch (e) { return; }

      if (msg.type === 'auth_ok') {
        authenticated = true;
        setBackendState('connected');
        return;
      }
      if (!authenticated) return;

      if (msg.type === 'prompt' && msg.data && msg.data.event) {
        upsertEventRecord(msg.data.event);
      } else if (msg.type === 'event' && msg.data) {
        upsertEventRecord(msg.data);
      } else if (msg.type === 'event_update' && msg.data) {
        upsertEventRecord(msg.data);
        refreshRulesData();
      } else if (msg.type === 'settings_update' && msg.data) {
        applySettingsSnapshot(msg.data);
      } else {
        return;
      }

      if (!state.selectedEventId && msg.data && msg.data.id) state.selectedEventId = msg.data.id;
      renderLiveLog();
      renderPoliciesWorkspace();
      if (state.activeMode === 'audit') renderAuditTable();
    });

    ws.addEventListener('close', function () {
      if (opened && !authenticated && TOKEN) {
        setBackendState('unauthorized');
        return;
      }
      if (backendState !== 'unauthorized') {
        setBackendState('offline');
        window.setTimeout(connectWS, 2000);
      }
    });

    ws.addEventListener('error', function () {
      if (backendState !== 'unauthorized') {
        setBackendState('offline');
      }
    });
  }

  function setWatchlistStatus(message, tone) {
    var status = document.getElementById('watchlist-status');
    if (!status) return;
    status.textContent = message || '';
    status.className = 'settings-status';
    if (tone) status.classList.add('settings-status-' + tone);
  }

  function toggleEnforcementPaused() {
    var next = !state.enforcementPaused;
    fetch('/api/settings', {
      method: 'PUT',
      headers: jsonHeaders(),
      body: JSON.stringify({ enforcement_paused: next })
    })
      .then(function (response) {
        if (!handleResponseState(response)) throw new Error('unauthorized');
        if (!response.ok) throw new Error('save');
        return response.json();
      })
      .then(function (data) {
        applySettingsSnapshot(data);
        setWorkspaceFlash(next ? 'Enforcement paused. Events still log, but rules are not enforced.' : 'Enforcement resumed.', 'success');
      })
      .catch(function () {
        handleRequestFailure();
        setWorkspaceFlash(backendState === 'unauthorized' ? 'Unauthorized. Reopen NARC with the current token.' : 'Failed to update enforcement state.', 'error');
      });
  }

  // ── Global event handlers ──

  window.selectLiveEvent = function (eventId) {
    if (hasLiveLogTextSelection()) return;
    state.selectedEventId = eventId;
    setConsoleMode('workspace');
    if (state.activeMode !== 'policies') {
      setActiveMode('policies', true);
      return;
    }
    renderLiveLog();
    renderPoliciesWorkspace();
  };

  window.focusAuditEvent = function (eventId) {
    state.selectedEventId = eventId;
    setConsoleMode('workspace');
    setActiveMode('policies', true);
  };

  window.jumpToMatchingRuleForSelectedEvent = function () {
    var event = selectedEvent();
    var target = findMatchingWatchTargetForEvent(event);
    if (!target || !target.entryId) {
      setWorkspaceFlash('No matching watchlist target found for this event.', 'error');
      return;
    }

    resetWatchlistFiltersForJump();
    state.expandedEntries[target.entryId] = true;
    setRulesView('watchlist');

    if (state.activeMode !== 'policies') {
      setActiveMode('policies', false);
    } else {
      renderPoliciesWorkspace();
    }
    setConsoleMode('workspace');

    if (window.location.hash !== '#policies') {
      window.location.hash = '#policies';
    }

    window.requestAnimationFrame(function () {
      scrollToMatchingWatchTarget(target);
    });
  };

  function withEventAction(eventId, path, successMessage, afterSuccess) {
    fetch('/api/events/' + encodeURIComponent(eventId) + path, {
      method: 'POST',
      headers: jsonHeaders(),
      body: JSON.stringify({})
    })
      .then(function (response) {
        if (!handleResponseState(response)) throw new Error('unauthorized');
        if (!response.ok) throw new Error('request');
        setWorkspaceFlash(successMessage, 'success');
        if (afterSuccess) afterSuccess();
      })
      .catch(function () {
        handleRequestFailure();
        setWorkspaceFlash(backendState === 'unauthorized' ? 'Unauthorized. Reopen NARC with the current token.' : 'Action failed.', 'error');
      });
  }

  window.allowEventPolicy = function (eventId) {
    withEventAction(eventId, '/allow', 'Saved allow rule.', function () {
      markReviewedEvent(eventId, 'allow_future');
      refreshRulesData();
      renderLiveLog();
      renderPoliciesWorkspace();
      renderAuditTable();
    });
  };

  window.denyEventPolicy = function (eventId) {
    withEventAction(eventId, '/block', 'Saved deny rule.', function () {
      markReviewedEvent(eventId, 'deny_future');
      refreshRulesData();
      renderLiveLog();
      renderPoliciesWorkspace();
      renderAuditTable();
    });
  };

  window.ackEvent = function (eventId) {
    withEventAction(eventId, '/ack', 'Acknowledged denied event.', function () {
      markReviewedEvent(eventId, 'ack');
      renderLiveLog();
      renderPoliciesWorkspace();
      renderAuditTable();
    });
  };

  window.muteEventAlert = function (eventId) {
    withEventAction(eventId, '/silence', 'Muted future matching alerts.', function () {
      markReviewedEvent(eventId, 'ack_silence');
      loadMutedAlerts();
      renderLiveLog();
      renderPoliciesWorkspace();
      renderAuditTable();
    });
  };

  window.unsilenceMutedAlert = function (ruleId) {
    fetch('/api/muted-alerts?id=' + encodeURIComponent(ruleId), {
      method: 'DELETE',
      headers: authHeaders()
    })
      .then(function (response) {
        if (!handleResponseState(response)) throw new Error('unauthorized');
        if (!response.ok) throw new Error('delete');
        setWorkspaceFlash('Muted alert removed.', 'success');
        loadMutedAlerts();
      })
      .catch(function () {
        handleRequestFailure();
        setWorkspaceFlash(backendState === 'unauthorized' ? 'Unauthorized. Reopen NARC with the current token.' : 'Failed to unsilence muted alert.', 'error');
      });
  };

  // ── Watchlist section/entry/rule interactions ──

  window.toggleWatchlistSection = function (headerEl) {
    var section = headerEl.closest('.wl-section');
    if (section) section.classList.toggle('open');
  };

  window.toggleWatchlistEntry = function (entryId) {
    if (state.expandedEntries[entryId]) {
      delete state.expandedEntries[entryId];
    } else {
      state.expandedEntries[entryId] = true;
    }
    renderWatchlistAccordion();
  };

  window.beginAddEntry = function (section) {
    state.addingEntry = section;
    renderWatchlistAccordion();
  };

  window.cancelAddEntry = function () {
    state.addingEntry = null;
    renderWatchlistAccordion();
  };

  window.submitAddEntry = function (section) {
    var input = document.getElementById('add-entry-input-' + section);
    if (!input) return;
    var value = input.value.trim();
    if (!value) return;

    var meta = SECTION_META[section];
    var body = {};
    body[meta.keyField] = value;

    fetch('/api/watchlist/' + encodeURIComponent(section), {
      method: 'POST',
      headers: jsonHeaders(),
      body: JSON.stringify(body)
    })
      .then(function (response) {
        if (!handleResponseState(response)) throw new Error('unauthorized');
        if (!response.ok) throw new Error('add-entry');
        state.addingEntry = null;
        setWorkspaceFlash('Entry added to ' + meta.label + '.', 'success');
        return loadSettings();
      })
      .catch(function () {
        handleRequestFailure();
        setWorkspaceFlash(backendState === 'unauthorized' ? 'Unauthorized.' : 'Failed to add entry.', 'error');
      });
  };

  window.deleteWatchlistEntry = function (section, entryId) {
    var entryRecord = findEntryRecord(section, entryId);
    if (!entryRecord) return;

    if (state.editingRule && state.editingRule.entryId === entryId) {
      state.editingRule = null;
    }

    state.pendingDeletes.entries[entryId] = {
      section: section,
      entryId: entryId,
      originalIndex: entryRecord.index,
      snapshot: cloneData(entryRecord.entry),
      wasExpanded: !!state.expandedEntries[entryId],
      restoring: false,
      isFading: false
    };
    schedulePendingDelete(state.pendingDeletes.entries[entryId], function () {
      expirePendingEntryDelete(entryId);
    });
    renderWatchlistAccordion();

    fetch('/api/watchlist/' + encodeURIComponent(section) + '/' + encodeURIComponent(entryId), {
      method: 'DELETE',
      headers: authHeaders()
    })
      .then(function (response) {
        if (!handleResponseState(response)) throw new Error('unauthorized');
        if (!response.ok) throw new Error('delete-entry');
        setWorkspaceFlash('Entry removed. Undo available for 5 seconds.', 'success');
        return loadSettings();
      })
      .catch(function () {
        clearPendingEntryDelete(entryId);
        renderWatchlistAccordion();
        handleRequestFailure();
        setWorkspaceFlash(backendState === 'unauthorized' ? 'Unauthorized.' : 'Failed to remove entry.', 'error');
      });
  };

  window.undoDeleteWatchlistEntry = function (entryId) {
    var pending = state.pendingDeletes.entries[entryId];
    if (!pending || pending.restoring) return;

    var section = pending.section;
    var snapshot = cloneData(pending.snapshot);
    var wasExpanded = !!pending.wasExpanded;
    var restoredRuleIDs = [];
    var restoredEntryID = '';

    pending.restoring = true;
    pending.isFading = false;
    clearScheduledPendingDelete(pending);
    renderWatchlistAccordion();

    Promise.resolve()
      .then(function () {
        var existing = findEntryByIdentity(section, snapshot);
        if (existing) {
          restoredEntryID = existing.id;
          return existing;
        }

        return fetch('/api/watchlist/' + encodeURIComponent(section), {
          method: 'POST',
          headers: jsonHeaders(),
          body: JSON.stringify(buildEntryRequestBody(section, snapshot))
        })
          .then(function (response) {
            if (!handleResponseState(response)) throw new Error('unauthorized');
            if (!response.ok) throw new Error('restore-entry');
            return response.json();
          })
          .then(function (createdEntry) {
            restoredEntryID = (createdEntry && createdEntry.id) || '';
            return createdEntry;
          });
      })
      .then(function () {
        var rules = snapshot.rules || [];
        var chain = Promise.resolve();

        for (var i = 0; i < rules.length; i++) {
          (function (ruleSnapshot) {
            chain = chain.then(function () {
              var body = buildRuleRequestBody(section, ruleSnapshot);
              return fetch('/api/watchlist/' + encodeURIComponent(section) + '/' + encodeURIComponent(restoredEntryID) + '/rules', {
                method: 'POST',
                headers: jsonHeaders(),
                body: JSON.stringify(body)
              })
                .then(function (response) {
                  if (!handleResponseState(response)) throw new Error('unauthorized');
                  if (!response.ok) throw new Error('restore-entry-rule');
                  return response.json();
                })
                .then(function (createdRule) {
                  var restoredRuleID = (createdRule && createdRule.id) || '';
                  if (!restoredRuleID) throw new Error('restore-entry-rule-id');
                  restoredRuleIDs.push(restoredRuleID);
                  return fetch('/api/watchlist/rules/' + encodeURIComponent(restoredRuleID), {
                    method: 'PUT',
                    headers: jsonHeaders(),
                    body: JSON.stringify(body)
                  });
                })
                .then(function (response) {
                  if (!handleResponseState(response)) throw new Error('unauthorized');
                  if (!response.ok) throw new Error('restore-entry-rule-sync');
                });
            });
          })(cloneData(rules[i]));
        }

        return chain;
      })
      .then(function () {
        if (restoredRuleIDs.length <= 1) return null;
        return fetch('/api/watchlist/' + encodeURIComponent(section) + '/' + encodeURIComponent(restoredEntryID) + '/rules/reorder', {
          method: 'PUT',
          headers: jsonHeaders(),
          body: JSON.stringify({ rule_ids: restoredRuleIDs })
        })
          .then(function (response) {
            if (!handleResponseState(response)) throw new Error('unauthorized');
            if (!response.ok) throw new Error('restore-entry-reorder');
          });
      })
      .then(function () {
        return loadSettings();
      })
      .then(function () {
        clearPendingRuleDeletesForEntry(section, entryId);
        clearPendingEntryDelete(entryId);
        delete state.expandedEntries[entryId];
        if (wasExpanded) {
          var restoredEntry = findEntryByIdentity(section, snapshot);
          if (restoredEntry) {
            state.expandedEntries[restoredEntry.id] = true;
          }
        }
        renderWatchlistAccordion();
        setWorkspaceFlash('Entry restored.', 'success');
      })
      .catch(function () {
        pending.restoring = false;
        schedulePendingDelete(pending, function () {
          expirePendingEntryDelete(entryId);
        });
        loadSettings()
          .catch(function () {})
          .then(function () {
            renderWatchlistAccordion();
            setWorkspaceFlash(backendState === 'unauthorized' ? 'Unauthorized.' : 'Failed to restore entry.', 'error');
          });
      });
  };

  window.addWatchlistRule = function (section, entryId) {
    state.editingRule = { section: section, entryId: entryId, ruleId: null, rule: null };
    if (!state.expandedEntries[entryId]) state.expandedEntries[entryId] = true;
    renderWatchlistAccordion();
  };

  window.editWatchlistRule = function (section, entryId, ruleId) {
    var ruleRecord = findRuleRecord(ruleId);
    var rule = ruleRecord ? ruleRecord.rule : null;

    state.editingRule = { section: section, entryId: entryId, ruleId: ruleId, rule: rule };
    renderWatchlistAccordion();
  };

  window.cancelRuleEditor = function () {
    state.editingRule = null;
    renderWatchlistAccordion();
  };

  window.saveRuleEditor = function () {
    if (!state.editingRule) return;
    var section = state.editingRule.section;
    var entryId = state.editingRule.entryId;
    var ruleId = state.editingRule.ruleId;
    var isExeSection = section === 'executables';

    var targetInput = document.getElementById('rule-editor-target');
    var decisionInput = document.getElementById('rule-editor-decision');
    var enabledInput = document.getElementById('rule-editor-enabled');
    var typeInput = document.getElementById('rule-editor-type');

    if (!targetInput || !decisionInput) return;

    var target = targetInput.value.trim();
    var decision = decisionInput.value;
    var enabled = enabledInput ? enabledInput.checked : true;

    var body = {
      decision: decision,
      enabled: enabled
    };

    if (isExeSection) {
      body.resource = target;
      if (typeInput) body.type = typeInput.value;
    } else {
      body.executable = target;
    }

    if (ruleId) {
      // Update existing rule
      fetch('/api/watchlist/rules/' + encodeURIComponent(ruleId), {
        method: 'PUT',
        headers: jsonHeaders(),
        body: JSON.stringify(body)
      })
        .then(function (response) {
          if (!handleResponseState(response)) throw new Error('unauthorized');
          if (!response.ok) throw new Error('update-rule');
          state.editingRule = null;
          setWorkspaceFlash('Rule updated.', 'success');
          return loadSettings();
        })
        .catch(function () {
          handleRequestFailure();
          setWorkspaceFlash(backendState === 'unauthorized' ? 'Unauthorized.' : 'Failed to update rule.', 'error');
        });
    } else {
      // Add new rule
      fetch('/api/watchlist/' + encodeURIComponent(section) + '/' + encodeURIComponent(entryId) + '/rules', {
        method: 'POST',
        headers: jsonHeaders(),
        body: JSON.stringify(body)
      })
        .then(function (response) {
          if (!handleResponseState(response)) throw new Error('unauthorized');
          if (!response.ok) throw new Error('add-rule');
          state.editingRule = null;
          setWorkspaceFlash('Rule added.', 'success');
          return loadSettings();
        })
        .catch(function () {
          handleRequestFailure();
          setWorkspaceFlash(backendState === 'unauthorized' ? 'Unauthorized.' : 'Failed to add rule.', 'error');
        });
    }
  };

  window.deleteWatchlistRule = function (ruleId) {
    var ruleRecord = findRuleRecord(ruleId);
    if (!ruleRecord) return;

    if (state.editingRule && state.editingRule.ruleId === ruleId) {
      state.editingRule = null;
    }

    state.pendingDeletes.rules[ruleId] = {
      section: ruleRecord.section,
      entryId: ruleRecord.entryId,
      ruleId: ruleId,
      originalIndex: ruleRecord.ruleIndex,
      snapshot: cloneData(ruleRecord.rule),
      restoring: false,
      isFading: false
    };
    schedulePendingDelete(state.pendingDeletes.rules[ruleId], function () {
      expirePendingRuleDelete(ruleId);
    });
    renderWatchlistAccordion();

    fetch('/api/watchlist/rules/' + encodeURIComponent(ruleId), {
      method: 'DELETE',
      headers: authHeaders()
    })
      .then(function (response) {
        if (!handleResponseState(response)) throw new Error('unauthorized');
        if (!response.ok) throw new Error('delete-rule');
        setWorkspaceFlash('Rule deleted. Undo available for 5 seconds.', 'success');
        return loadSettings();
      })
      .catch(function () {
        clearPendingRuleDelete(ruleId);
        renderWatchlistAccordion();
        handleRequestFailure();
        setWorkspaceFlash(backendState === 'unauthorized' ? 'Unauthorized.' : 'Failed to delete rule.', 'error');
      });
  };

  window.undoDeleteWatchlistRule = function (ruleId) {
    var pending = state.pendingDeletes.rules[ruleId];
    if (!pending || pending.restoring) return;

    var section = pending.section;
    var entryId = pending.entryId;
    var body = buildRuleRequestBody(section, pending.snapshot);
    var restoredRuleID = '';

    pending.restoring = true;
    pending.isFading = false;
    clearScheduledPendingDelete(pending);
    renderWatchlistAccordion();

    fetch('/api/watchlist/' + encodeURIComponent(section) + '/' + encodeURIComponent(entryId) + '/rules', {
      method: 'POST',
      headers: jsonHeaders(),
      body: JSON.stringify(body)
    })
      .then(function (response) {
        if (!handleResponseState(response)) throw new Error('unauthorized');
        if (!response.ok) throw new Error('restore-rule');
        return response.json();
      })
      .then(function (createdRule) {
        restoredRuleID = (createdRule && createdRule.id) || '';
        if (!restoredRuleID) throw new Error('restore-rule-id');
        return fetch('/api/watchlist/rules/' + encodeURIComponent(restoredRuleID), {
          method: 'PUT',
          headers: jsonHeaders(),
          body: JSON.stringify(body)
        });
      })
      .then(function (response) {
        if (!handleResponseState(response)) throw new Error('unauthorized');
        if (!response.ok) throw new Error('restore-rule-sync');
        return loadSettings();
      })
      .then(function () {
        var entryRecord = findEntryRecord(section, entryId);
        if (!entryRecord) throw new Error('restore-rule-entry');

        var ruleIDs = [];
        var rules = entryRecord.entry.rules || [];
        for (var i = 0; i < rules.length; i++) {
          if (rules[i].id !== restoredRuleID) {
            ruleIDs.push(rules[i].id);
          }
        }

        var insertIndex = pending.originalIndex;
        if (insertIndex < 0) insertIndex = 0;
        if (insertIndex > ruleIDs.length) insertIndex = ruleIDs.length;
        ruleIDs.splice(insertIndex, 0, restoredRuleID);

        return fetch('/api/watchlist/' + encodeURIComponent(section) + '/' + encodeURIComponent(entryId) + '/rules/reorder', {
          method: 'PUT',
          headers: jsonHeaders(),
          body: JSON.stringify({ rule_ids: ruleIDs })
        });
      })
      .then(function (response) {
        if (!response) return null;
        if (!handleResponseState(response)) throw new Error('unauthorized');
        if (!response.ok) throw new Error('restore-rule-reorder');
        return loadSettings();
      })
      .then(function () {
        clearPendingRuleDelete(ruleId);
        renderWatchlistAccordion();
        setWorkspaceFlash('Rule restored.', 'success');
      })
      .catch(function () {
        pending.restoring = false;
        schedulePendingDelete(pending, function () {
          expirePendingRuleDelete(ruleId);
        });
        loadSettings()
          .catch(function () {})
          .then(function () {
            renderWatchlistAccordion();
            setWorkspaceFlash(backendState === 'unauthorized' ? 'Unauthorized.' : 'Failed to restore rule.', 'error');
          });
      });
  };

  // ── Rule drag-and-drop reordering ──

  var dragState = { ruleId: null, section: null, entryId: null };

  document.getElementById('wl-accordion').addEventListener('dragstart', function (e) {
    var card = e.target.closest('.wl-rule-card');
    if (!card) return;
    dragState.ruleId = card.dataset.ruleId;
    var panel = card.closest('.wl-rules-panel');
    dragState.section = panel.dataset.section;
    dragState.entryId = panel.dataset.entryId;
    card.classList.add('wl-rule-dragging');
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('text/plain', card.dataset.ruleId);
  });

  document.getElementById('wl-accordion').addEventListener('dragend', function (e) {
    var card = e.target.closest('.wl-rule-card');
    if (card) card.classList.remove('wl-rule-dragging');
    document.querySelectorAll('.wl-rule-drag-over').forEach(function (el) {
      el.classList.remove('wl-rule-drag-over');
    });
    dragState = { ruleId: null, section: null, entryId: null };
  });

  document.getElementById('wl-accordion').addEventListener('dragover', function (e) {
    var card = e.target.closest('.wl-rule-card');
    if (!card || !dragState.ruleId || card.dataset.ruleId === dragState.ruleId) return;
    var panel = card.closest('.wl-rules-panel');
    if (panel.dataset.entryId !== dragState.entryId) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = 'move';

    // Show drop indicator
    document.querySelectorAll('.wl-rule-drag-over').forEach(function (el) {
      el.classList.remove('wl-rule-drag-over');
    });
    card.classList.add('wl-rule-drag-over');
  });

  document.getElementById('wl-accordion').addEventListener('drop', function (e) {
    e.preventDefault();
    var targetCard = e.target.closest('.wl-rule-card');
    if (!targetCard || !dragState.ruleId) return;
    var panel = targetCard.closest('.wl-rules-panel');
    if (panel.dataset.entryId !== dragState.entryId) return;

    var section = dragState.section;
    var entryId = dragState.entryId;

    // Collect current rule order from the DOM
    var cards = panel.querySelectorAll('.wl-rule-card[data-rule-id]');
    var ruleIds = [];
    for (var i = 0; i < cards.length; i++) {
      ruleIds.push(cards[i].dataset.ruleId);
    }

    // Reorder: remove dragged, insert before target
    var dragIdx = ruleIds.indexOf(dragState.ruleId);
    var targetIdx = ruleIds.indexOf(targetCard.dataset.ruleId);
    if (dragIdx === -1 || targetIdx === -1 || dragIdx === targetIdx) return;

    ruleIds.splice(dragIdx, 1);
    var insertIdx = ruleIds.indexOf(targetCard.dataset.ruleId);
    if (dragIdx < targetIdx) {
      ruleIds.splice(insertIdx + 1, 0, dragState.ruleId);
    } else {
      ruleIds.splice(insertIdx, 0, dragState.ruleId);
    }

    // Send reorder to backend
    fetch('/api/watchlist/' + encodeURIComponent(section) + '/' + encodeURIComponent(entryId) + '/rules/reorder', {
      method: 'PUT',
      headers: jsonHeaders(),
      body: JSON.stringify({ rule_ids: ruleIds })
    })
      .then(function (response) {
        if (!handleResponseState(response)) throw new Error('unauthorized');
        if (!response.ok) throw new Error('reorder');
        return loadSettings();
      })
      .catch(function () {
        handleRequestFailure();
        setWorkspaceFlash(backendState === 'unauthorized' ? 'Unauthorized.' : 'Failed to reorder rules.', 'error');
      });
  });

  // ── Search and filter ──

  var searchInput = document.getElementById('wl-search');
  if (searchInput) {
    searchInput.addEventListener('input', function () {
      state.searchQuery = searchInput.value;
      renderWatchlistAccordion();
    });
  }

  document.querySelectorAll('.wl-filter-pill').forEach(function (pill) {
    pill.addEventListener('click', function () {
      state.searchFilter = pill.dataset.filter;
      document.querySelectorAll('.wl-filter-pill').forEach(function (p) {
        p.classList.toggle('active', p.dataset.filter === state.searchFilter);
      });
      renderWatchlistAccordion();
    });
  });

  var liveSearchInput = document.getElementById('live-search');
  if (liveSearchInput) {
    liveSearchInput.addEventListener('input', function () {
      state.liveSearchQuery = liveSearchInput.value;
      renderLiveLog();
    });
  }

  var liveDecisionFilter = document.getElementById('live-filter-decision');
  if (liveDecisionFilter) {
    liveDecisionFilter.addEventListener('change', function () {
      state.liveDecisionFilter = liveDecisionFilter.value;
      renderLiveLog();
    });
  }

  // ── Audit search listeners ──

  document.getElementById('audit-search').addEventListener('input', renderAuditTable);
  document.getElementById('audit-filter-decision').addEventListener('change', renderAuditTable);

  // ── Raw watchlist form ──

  var watchlistInput = document.getElementById('watchlist-input');
  if (watchlistInput) {
    watchlistInput.addEventListener('input', function () {
      state.watchlistDraft = watchlistInput.value;
      state.watchlistDirty = state.watchlistDraft !== state.watchlistText;
    });
  }

  document.getElementById('watchlist-form').addEventListener('submit', function (evt) {
    evt.preventDefault();
    setWatchlistStatus('Saving watchlist...', 'pending');

    fetch('/api/settings', {
      method: 'PUT',
      headers: jsonHeaders(),
      body: JSON.stringify({ watchlist_text: document.getElementById('watchlist-input').value })
    })
      .then(function (response) {
        if (!handleResponseState(response)) throw new Error('unauthorized');
        if (!response.ok) throw new Error('save');
        return response.json();
      })
      .then(function (data) {
        state.watchlist = data && data.watchlist ? data.watchlist : state.watchlist;
        state.watchlistText = (data && data.watchlist_text) || document.getElementById('watchlist-input').value;
        state.watchlistDraft = state.watchlistText;
        state.watchlistDirty = false;
        document.getElementById('watchlist-input').value = state.watchlistText;
        setWatchlistStatus('Watchlist saved and reloaded', 'success');
        setWorkspaceFlash('Watchlist updated.', 'success');
        renderWatchlistAccordion();
        renderLiveLog();
        renderAuditTable();
      })
      .catch(function () {
        handleRequestFailure();
        setWatchlistStatus(backendState === 'unauthorized' ? 'Unauthorized. Reopen NARC with the current token.' : 'Failed to save watchlist', 'error');
      });
  });

  var enforcementToggle = document.getElementById('enforcement-toggle');
  if (enforcementToggle) {
    enforcementToggle.addEventListener('click', toggleEnforcementPaused);
  }

  // ── Init ──

  if (!TOKEN) {
    setBackendState('unauthorized', 'No NARC auth token was provided. Open the UI with the current #token=... URL from `narc start` or run `./narc ui`.');
  } else {
    loadEvents();
    loadMutedAlerts();
    loadSettings();
    connectWS();
  }

  setConsoleMode(state.consoleMode);
  applyHashMode();

})();
