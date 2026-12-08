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
  var MAX_STORED_EVENTS = 2000;
  var AUDIT_PAGE_SIZE = 200;
  var MAX_TAINT_HISTORY_ROWS = 200;
  var MAX_GLOB_CACHE = 1024;
  var SEARCH_DEBOUNCE_MS = 150;
  var PENDING_DELETE_MS = 5000;
  var PENDING_DELETE_FADE_MS = 400;
  var CONSOLE_MODES = ['workspace', 'monitoring'];
  var WORKSPACE_MODES = ['policies', 'audit', 'taint'];
  var RULES_VIEWS = ['watchlist', 'raw'];
  var flashTimer = null;
  var watchlistJumpTimer = null;
  var liveUpdateFrame = 0;
  var liveUpdateFocusDirty = false;
  var liveLogDeferredDuringSelection = false;
  var lastLiveFilterKey = '';
  var wsHasConnectedOnce = false;
  var activeWS = null;
  var reconnectTimer = null;
  var eventsById = new Map();
  var globRegExpCache = new Map();
  var rulesVersion = 0;
  var pendingActionsVersion = 0;
  var inFlightLoads = { events: null, mutedAlerts: null, settings: null, taint: null };

  var timeFormatter = (typeof Intl !== 'undefined' && Intl.DateTimeFormat)
    ? new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit', second: '2-digit' })
    : null;
  var dateTimeFormatter = (typeof Intl !== 'undefined' && Intl.DateTimeFormat)
    ? new Intl.DateTimeFormat(undefined, { year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: '2-digit', second: '2-digit' })
    : null;

  function formatTime(ts) {
    if (!ts) return '';
    var d = new Date(ts);
    if (isNaN(d.getTime())) return String(ts);
    return timeFormatter ? timeFormatter.format(d) : d.toLocaleTimeString();
  }

  function formatDateTime(ts) {
    if (!ts) return '';
    var d = new Date(ts);
    if (isNaN(d.getTime())) return String(ts);
    return dateTimeFormatter ? dateTimeFormatter.format(d) : d.toLocaleString();
  }

  function debounce(fn, delay) {
    var timer = null;
    return function () {
      var args = arguments;
      var ctx = this;
      if (timer) window.clearTimeout(timer);
      timer = window.setTimeout(function () {
        timer = null;
        fn.apply(ctx, args);
      }, delay);
    };
  }

  var state = {
    consoleMode: 'workspace',
    activeMode: 'policies',
    rulesView: 'watchlist',
    selectedEventId: '',
    allEvents: [],
    mutedAlerts: [],
    taint: {
      live_processes: {},
      derived_files: {},
      historical_processes: []
    },
    watchlist: { files: [], network: [], executables: [] },
    watchlistText: '',
    watchlistDraft: '',
    watchlistDirty: false,
    collapsedSections: {},
    expandedEntries: {},
    editingRule: null,
    addingEntry: null,
    pendingActions: {},
    pendingDeletes: { entries: {}, rules: {} },
    searchQuery: '',
    searchFilter: 'all',
    liveSearchQuery: '',
    liveDecisionFilter: '',
    auditVisibleLimit: AUDIT_PAGE_SIZE,
    enforcementPaused: false
  };

  function authHeaders() {
    return { 'Authorization': 'Bearer ' + TOKEN };
  }

  function jsonHeaders() {
    return Object.assign({ 'Content-Type': 'application/json' }, authHeaders());
  }

  function esc(s) {
    if (s === null || s === undefined) return '';
    return String(s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function escAttr(s) {
    return esc(s);
  }

  function cssEscape(value) {
    var str = (value === null || value === undefined) ? '' : String(value);
    if (window.CSS && typeof window.CSS.escape === 'function') {
      return window.CSS.escape(str);
    }
    return str.replace(/([^\w-])/g, '\\$1');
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

  function HttpError(status, message) {
    this.name = 'HttpError';
    this.status = status;
    this.message = message || ('HTTP ' + status);
  }
  HttpError.prototype = Object.create(Error.prototype);
  HttpError.prototype.constructor = HttpError;

  function handleResponseState(response) {
    if (response && response.status === 401) {
      setBackendState('unauthorized');
      return false;
    }
    setBackendState('connected');
    return true;
  }

  function ensureOkResponse(response, fallbackMessage) {
    if (!handleResponseState(response)) {
      return Promise.reject(new HttpError(401, 'Unauthorized. Reopen NARC with the current token.'));
    }
    if (response.ok) return Promise.resolve(response);
    return response.text()
      .catch(function () { return ''; })
      .then(function (text) {
        var msg = String(text || '').trim() || fallbackMessage || ('Request failed (HTTP ' + response.status + ')');
        throw new HttpError(response.status, msg);
      });
  }

  function handleRequestFailure(err) {
    if (err && err.name === 'HttpError') {
      return;
    }
    if (backendState !== 'unauthorized') {
      setBackendState('offline');
    }
  }

  function errorMessageForUser(err, fallback) {
    if (backendState === 'unauthorized' || (err && err.status === 401)) {
      return 'Unauthorized. Reopen NARC with the current token.';
    }
    if (err && err.name === 'HttpError' && err.message) {
      return err.message;
    }
    return fallback;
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

  function actionKey(action, targetId) {
    return String(action || '') + ':' + String(targetId || '');
  }

  function isActionPending(key) {
    return !!state.pendingActions[key];
  }

  function renderSpinnerHTML() {
    return '<span class="btn-spinner" aria-hidden="true"></span>';
  }

  function updateActivityIndicator() {
    var indicator = document.getElementById('action-activity');
    var labelEl = document.getElementById('action-activity-label');
    if (!indicator || !labelEl) return;

    var keys = Object.keys(state.pendingActions);
    if (!keys.length) {
      indicator.hidden = true;
      return;
    }
    var latest = state.pendingActions[keys[keys.length - 1]];
    labelEl.textContent = (latest && latest.label) || 'Working...';
    indicator.hidden = false;
  }

  function beginPendingAction(key, label) {
    state.pendingActions[key] = { label: label || 'Working...' };
    pendingActionsVersion += 1;
    updateActivityIndicator();
  }

  function endPendingAction(key) {
    delete state.pendingActions[key];
    pendingActionsVersion += 1;
    updateActivityIndicator();
  }

  function setButtonLoading(btn, loading) {
    if (!btn) return;
    btn.classList.toggle('is-loading', !!loading);
    btn.disabled = !!loading;
    if (loading) {
      btn.setAttribute('aria-busy', 'true');
      if (!btn.querySelector('.btn-spinner')) {
        var spinner = document.createElement('span');
        spinner.className = 'btn-spinner';
        spinner.setAttribute('aria-hidden', 'true');
        btn.insertBefore(spinner, btn.firstChild);
      }
    } else {
      btn.removeAttribute('aria-busy');
      var existing = btn.querySelector('.btn-spinner');
      if (existing && existing.parentNode === btn) {
        btn.removeChild(existing);
      }
    }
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
    var viewTaint = document.getElementById('view-taint');
    if (viewTaint) viewTaint.hidden = mode !== 'taint';
    if (updateHash !== false && window.location.hash !== '#' + mode) {
      window.location.hash = '#' + mode;
      return;
    }

    if (mode === 'policies') {
      renderPoliciesWorkspace();
    } else if (mode === 'audit') {
      renderAuditTable();
    } else if (mode === 'taint') {
      renderTaintView();
    }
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
    var lower = String(decision || '').toLowerCase();
    if (lower === 'allowed') return 'allow';
    if (lower === 'denied') return 'deny';
    return lower;
  }

  function decisionClass(decision) {
    var value = decisionLabel(decision);
    if (value === 'allow' || value === 'allowed') return 'decision-allowed';
    if (value === 'deny' || value === 'denied') return 'decision-denied';
    return 'decision-pending';
  }

  // ── Watchlist rule matching for events ──

  function splitHostPort(value) {
    var text = String(value || '').trim();
    if (!text) return { host: '', port: '' };
    if (text.charAt(0) === '[') {
      var endBracket = text.indexOf(']');
      if (endBracket !== -1) {
        var hostPart = text.slice(1, endBracket);
        var rest = text.slice(endBracket + 1);
        if (rest.charAt(0) === ':') return { host: hostPart, port: rest.slice(1) };
        return { host: hostPart, port: '' };
      }
    }
    var lastColon = text.lastIndexOf(':');
    if (lastColon !== -1 && text.indexOf(':') === lastColon) {
      return { host: text.slice(0, lastColon), port: text.slice(lastColon + 1) };
    }
    return { host: text, port: '' };
  }

  function globToRegExp(pattern) {
    var p = String(pattern || '');
    if (globRegExpCache.has(p)) {
      return globRegExpCache.get(p);
    }

    var compiled = null;
    if (p === '~') {
      compiled = new RegExp('^(?:/home/[^/]+|/root)$');
    } else {
      var regex = '^';
      var i = 0;
      if (p.indexOf('~/') === 0) {
        regex += '(?:/home/[^/]+|/root)/';
        i = 2;
      }

      while (i < p.length) {
        var ch = p.charAt(i);
        if (ch === '*') {
          if (p.charAt(i + 1) === '*') {
            if (p.charAt(i + 2) === '/') {
              regex += '(?:.*/)?';
              i += 3;
              continue;
            }
            regex += '.*';
            i += 2;
            continue;
          }
          regex += '[^/]*';
          i += 1;
          continue;
        }
        if (ch === '/') {
          if (p.slice(i, i + 4) === '/**/') {
            regex += '/(?:.*/)?';
            i += 4;
            continue;
          }
          if (i + 3 === p.length && p.slice(i) === '/**') {
            regex += '(?:/.*)?';
            i += 3;
            continue;
          }
          regex += '/';
          i += 1;
          continue;
        }
        if (ch === '?') {
          regex += '[^/]';
          i += 1;
          continue;
        }
        if ('\\^$.|+()[]{}'.indexOf(ch) !== -1) {
          regex += '\\' + ch;
        } else {
          regex += ch;
        }
        i += 1;
      }

      regex += '$';
      try {
        compiled = new RegExp(regex);
      } catch (_err) {
        compiled = null;
      }
    }

    if (globRegExpCache.size >= MAX_GLOB_CACHE) {
      globRegExpCache.clear();
    }
    globRegExpCache.set(p, compiled);
    return compiled;
  }

  function matchesWatchPattern(pattern, value) {
    var p = String(pattern || '').trim();
    var v = String(value || '').trim();
    if (!p || !v) return false;
    if (p === '*' || p === v) return true;

    // Port-less network host matching (e.g. github.com matches github.com:443)
    if (p.indexOf('/') === -1 && v.indexOf('/') === -1) {
      var pNet = splitHostPort(p);
      var vNet = splitHostPort(v);
      if (!pNet.port && vNet.port) {
        var hostRe = globToRegExp(pNet.host);
        if (hostRe && hostRe.test(vNet.host)) return true;
      }
    }

    var re = globToRegExp(p);
    return !!(re && re.test(v));
  }

  function preferredDecisionForEvent(event) {
    var action = String((event && event.review_action) || '').toLowerCase();
    if (action === 'allow_future' || action === 'allow_trust') return 'allow';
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
          keyMatches = matchesWatchPattern(entryKey, res.value);
        } else if (sec.matchField === 'destination') {
          keyMatches = matchesWatchPattern(entryKey, res.value);
        } else if (sec.ruleField === 'resource') {
          keyMatches = matchesWatchPattern(entryKey, exe);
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
          if (sec.ruleField === 'resource' && rule.type && rule.type !== res.type) continue;

          // Check rule target matches
          var targetMatches = false;
          if (sec.ruleField === 'executable') {
            targetMatches = !rule.executable || matchesWatchPattern(rule.executable, exe);
          } else {
            targetMatches = !rule.resource || matchesWatchPattern(rule.resource, res.value);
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

    // Later rules override earlier ones when both match
    candidates.sort(function (a, b) {
      var orderA = (a.rule && a.rule.order) || 0;
      var orderB = (b.rule && b.rule.order) || 0;
      if (orderA !== orderB) return orderB - orderA;
      return b.sortIndex - a.sortIndex;
    });

    return candidates[0];
  }

  function findMatchingRuleForEvent(event) {
    var target = findMatchingWatchTargetForEvent(event);
    return target && target.rule ? target.rule : null;
  }

  function mutedAlertResource(rule) {
    if (!rule) return { type: '', value: '' };
    var type = rule.resource_type || (rule.resource && rule.resource.type) || '';
    var value = rule.resource_value || (rule.resource && rule.resource.value) || '';
    return { type: String(type), value: String(value) };
  }

  function mutedAlertForEvent(event) {
    var key = eventKey(event);
    for (var i = 0; i < state.mutedAlerts.length; i++) {
      var rule = state.mutedAlerts[i];
      if (!rule) continue;
      var res = mutedAlertResource(rule);
      if (!res.type && !res.value) continue;
      var ruleKey = String(rule.executable || '') + '|' + res.type + '|' + res.value;
      if (ruleKey === key) return rule;
    }
    return null;
  }

  function findEventById(id) {
    if (!id) return null;
    return eventsById.get(id) || null;
  }

  function selectedEvent() {
    return findEventById(state.selectedEventId);
  }

  function eventSearchText(event) {
    if (!event) return '';
    if (event._searchText === undefined) {
      event._searchText = (
        eventExecutable(event) + ' ' +
        formatResource(event) + ' ' +
        String(event.decision || '') + ' ' +
        String(event.taint_reason || '') + ' ' +
        String((event.provider_tags || []).join(' ')) + ' ' +
        String(formatActor(event) || '')
      ).toLowerCase();
    }
    return event._searchText;
  }

  function rebuildEventIndex() {
    eventsById.clear();
    for (var i = 0; i < state.allEvents.length; i++) {
      var ev = state.allEvents[i];
      if (ev && ev.id) {
        eventsById.set(ev.id, ev);
      }
    }
  }

  function upsertEventRecord(event) {
    if (!event || !event.id) return;
    if (eventsById.has(event.id)) {
      eventsById.set(event.id, event);
      for (var i = 0; i < state.allEvents.length; i++) {
        if (state.allEvents[i] && state.allEvents[i].id === event.id) {
          state.allEvents[i] = event;
          return;
        }
      }
      return;
    }
    eventsById.set(event.id, event);
    state.allEvents.unshift(event);
    while (state.allEvents.length > MAX_STORED_EVENTS) {
      var evicted = state.allEvents.pop();
      if (evicted && evicted.id) {
        eventsById.delete(evicted.id);
      }
    }
  }

  function markReviewedEvent(eventId, action) {
    var event = findEventById(eventId);
    if (!event) return;
    event.needs_review = false;
    event.review_action = action;
    event.reviewed_at = new Date().toISOString();
  }

  function futureStateForEvent(event, matchedTarget) {
    // If the event was explicitly reviewed, show the review action result.
    var reviewAction = String((event && event.review_action) || '').toLowerCase();
    if (reviewAction === 'allow_future') return { kind: 'allow', label: 'Will Allow' };
    if (reviewAction === 'allow_trust') return { kind: 'allow', label: 'Will Allow (Trusted)' };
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
      var matchedRule = matchedTarget !== undefined
        ? (matchedTarget && matchedTarget.rule ? matchedTarget.rule : null)
        : findMatchingRuleForEvent(event);
      if (matchedRule) {
        var d = String(matchedRule.decision || '').toLowerCase();
        if (d === 'allow') return { kind: 'allow', label: matchedRule.no_taint ? 'Will Allow (Trusted)' : 'Will Allow', rule: matchedRule };
        if (d === 'deny') return { kind: 'deny', label: 'Will Deny', rule: matchedRule };
      }
    }

    return null;
  }

  function renderFutureStateBadge(stateValue) {
    if (!stateValue) return '';
    var cls = 'event-state-chip ';
    if (stateValue.kind === 'allow') cls += 'event-state-chip-allow';
    else if (stateValue.kind === 'deny') cls += 'event-state-chip-deny';
    else if (stateValue.kind === 'muted') cls += 'event-state-chip-mute';
    else cls += 'event-state-chip-neutral';
    return '<span class="' + cls + '">' + esc(stateValue.label) + '</span>';
  }

  function renderLiveRowActions(event, precomputedState) {
    var id = event.id || '';
    var actions = [];
    var stateValue = precomputedState !== undefined ? precomputedState : futureStateForEvent(event);

    if (event.needs_review && decisionLabel(event.decision) === 'deny') {
      if (!stateValue || stateValue.kind !== 'allow') {
        actions.push(renderPillButton('Allow Future', 'allow', 'allow-event', id));
      }
      if (!stateValue || stateValue.kind !== 'deny') {
        actions.push(renderPillButton('Deny Future', 'deny', 'deny-event', id));
      }
      actions.push(renderPillButton('Ack', 'neutral', 'ack-event', id));
      actions.push(renderPillButton('Mute Alert', 'mute', 'mute-event', id));
      return actions.join('');
    }

    if (stateValue && stateValue.kind === 'muted') {
      actions.push(renderFutureStateBadge(stateValue));
      if (stateValue.mutedRule && stateValue.mutedRule.id) {
        actions.push(renderPillButton('Unsilence', 'neutral', 'unsilence-muted', stateValue.mutedRule.id));
      }
      return actions.join('');
    }

    if (stateValue && stateValue.kind === 'allow') {
      actions.push(renderFutureStateBadge(stateValue));
      actions.push(renderPillButton('Deny Future', 'deny', 'deny-event', id));
      return actions.join('');
    }

    if (stateValue && stateValue.kind === 'deny') {
      actions.push(renderFutureStateBadge(stateValue));
      actions.push(renderPillButton('Allow Future', 'allow', 'allow-event', id));
      return actions.join('');
    }

    if (stateValue && stateValue.kind === 'ack') {
      actions.push(renderFutureStateBadge(stateValue));
      actions.push(renderPillButton('Allow Future', 'allow', 'allow-event', id));
      actions.push(renderPillButton('Deny Future', 'deny', 'deny-event', id));
      return actions.join('');
    }

    // Only show the action that changes the current state.
    var cd = decisionLabel(event.decision);
    var isAllowed = cd === 'allow' || cd === 'allowed';
    var isDenied = cd === 'deny' || cd === 'denied';
    if (!isAllowed) {
      actions.push(renderPillButton('Allow Future', 'allow', 'allow-event', id));
    }
    if (!isDenied) {
      actions.push(renderPillButton('Deny Future', 'deny', 'deny-event', id));
    }
    return actions.join('');
  }

  function renderPillButton(label, tone, action, targetId) {
    var pending = isActionPending(actionKey(action, targetId));
    var cls = 'event-action-pill event-action-pill-' + escAttr(tone) + (pending ? ' is-loading' : '');
    return '<button type="button" class="' + cls + '" data-action="' + escAttr(action) + '" data-id="' + escAttr(targetId || '') + '"' + (pending ? ' disabled aria-busy="true"' : '') + '>' + (pending ? renderSpinnerHTML() : '') + esc(label) + '</button>';
  }

  function renderMatchingWatchTargetButton(event, precomputedTarget) {
    var target = precomputedTarget !== undefined ? precomputedTarget : findMatchingWatchTargetForEvent(event);
    if (!target || !target.entryId) return '';
    var label = target.ruleId ? 'Show Matching Rule in Watchlist' : 'Show Matching Watch in Watchlist';
    return '<button type="button" class="btn btn-secondary focus-jump-action" data-action="jump-matching-rule">' + esc(label) + '</button>';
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

    var selector = '.wl-entry-row[data-entry-id="' + cssEscape(target.entryId) + '"]';
    if (target.ruleId) {
      selector = '.wl-rule-card[data-rule-id="' + cssEscape(target.ruleId) + '"]';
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

  function matchesLiveLogFilters(event, query, decisionFilter) {
    if (query === undefined) query = String(state.liveSearchQuery || '').toLowerCase();
    if (decisionFilter === undefined) decisionFilter = String(state.liveDecisionFilter || '').toLowerCase();
    if (!liveDecisionMatches(event, decisionFilter)) return false;
    if (!query) return true;
    return eventSearchText(event).indexOf(query) !== -1;
  }

  function liveRowClass(event) {
    var rowClass = 'live-log-row';
    if (state.selectedEventId === event.id) rowClass += ' selected';
    if (event.needs_review && decisionLabel(event.decision) === 'deny') rowClass += ' review';
    return rowClass;
  }

  function liveRowSignature(event) {
    var tags = (event.provider_tags && event.provider_tags.length) ? event.provider_tags.join(',') : '';
    return (
      String(event.timestamp || '') + '|' +
      String(event.decision || '') + '|' +
      String(event.needs_review ? 1 : 0) + '|' +
      String(event.review_action || '') + '|' +
      String(event.tainted ? 1 : 0) + '|' +
      String(event.taint_reason || '') + '|' +
      tags + '|' +
      String(rulesVersion) + '|' +
      String(pendingActionsVersion)
    );
  }

  function renderLiveRowInnerHTML(event) {
    var taint = event.tainted ? (event.provider_tags && event.provider_tags.length ? event.provider_tags.join(', ') : (event.taint_reason || 'tainted')) : 'clean';
    var summary = displayEventSummary(event);
    return (
      '<span>' + esc(formatTime(event.timestamp)) + '</span>' +
      '<span class="decision ' + decisionClass(event.decision) + '">' + esc(String(event.decision || 'pending').toUpperCase()) + '</span>' +
      '<span class="log-text" title="' + escAttr(summary) + '">' + esc(summary) + '</span>' +
      '<span class="log-taint" title="' + escAttr(taint) + '">' + esc(taint) + '</span>' +
      '<span class="event-actions">' + renderLiveRowActions(event) + '</span>'
    );
  }

  function buildLiveRowElement(event, rowClass, sig) {
    var el = document.createElement('div');
    el.className = rowClass;
    el.setAttribute('data-action', 'select-live-event');
    el.setAttribute('data-event-id', event.id || '');
    el.innerHTML = renderLiveRowInnerHTML(event);
    el._renderSig = sig;
    return el;
  }

  function collectLiveEventsToRender(query, decisionFilter) {
    if (!query && !decisionFilter) {
      return state.allEvents.slice(0, MAX_LIVE_ROWS);
    }
    var result = [];
    for (var i = 0; i < state.allEvents.length && result.length < MAX_LIVE_ROWS; i++) {
      var ev = state.allEvents[i];
      if (matchesLiveLogFilters(ev, query, decisionFilter)) {
        result.push(ev);
      }
    }
    return result;
  }

  function renderLiveLog(forceFullRebuild) {
    var container = document.getElementById('events-stream');
    if (!container) return;

    if (!forceFullRebuild && hasLiveLogTextSelection()) {
      liveLogDeferredDuringSelection = true;
      return;
    }
    liveLogDeferredDuringSelection = false;

    var query = String(state.liveSearchQuery || '').toLowerCase();
    var decisionFilter = String(state.liveDecisionFilter || '').toLowerCase();
    var filterKey = query + '\0' + decisionFilter;
    var eventsToRender = collectLiveEventsToRender(query, decisionFilter);
    document.getElementById('live-count').textContent = String(eventsToRender.length);

    if (!eventsToRender.length) {
      lastLiveFilterKey = filterKey;
      container.innerHTML = '<div class="empty-state">' + (state.allEvents.length ? 'No live events match the current filters.' : 'Waiting for events...') + '</div>';
      return;
    }

    var canPatch = !forceFullRebuild && filterKey === lastLiveFilterKey && container.firstElementChild && container.firstElementChild.classList.contains('live-log-row');
    lastLiveFilterKey = filterKey;

    if (!canPatch) {
      var frag = document.createDocumentFragment();
      for (var j = 0; j < eventsToRender.length; j++) {
        var ev = eventsToRender[j];
        frag.appendChild(buildLiveRowElement(ev, liveRowClass(ev), liveRowSignature(ev)));
      }
      container.textContent = '';
      container.appendChild(frag);
      return;
    }

    var existingById = new Map();
    for (var c = 0; c < container.children.length; c++) {
      var child = container.children[c];
      var cid = child.getAttribute('data-event-id');
      if (cid) existingById.set(cid, child);
    }

    for (var i = 0; i < eventsToRender.length; i++) {
      var event = eventsToRender[i];
      var rowClass = liveRowClass(event);
      var sig = liveRowSignature(event);
      var existing = event.id ? existingById.get(event.id) : null;
      var node;

      if (existing) {
        existingById.delete(event.id);
        if (existing.className !== rowClass) {
          existing.className = rowClass;
        }
        if (existing._renderSig !== sig) {
          existing.innerHTML = renderLiveRowInnerHTML(event);
          existing._renderSig = sig;
        }
        node = existing;
      } else {
        node = buildLiveRowElement(event, rowClass, sig);
      }

      var currentAtIndex = container.children[i] || null;
      if (currentAtIndex !== node) {
        container.insertBefore(node, currentAtIndex);
      }
    }

    while (container.children.length > eventsToRender.length) {
      container.removeChild(container.lastChild);
    }
  }

  document.addEventListener('selectionchange', function () {
    if (liveLogDeferredDuringSelection && !hasLiveLogTextSelection()) {
      liveLogDeferredDuringSelection = false;
      scheduleLiveUpdate();
    }
  });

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
    var matchedTarget = findMatchingWatchTargetForEvent(event);
    var futureStateVal = futureStateForEvent(event, matchedTarget);
    var futureState = renderFutureStateBadge(futureStateVal);
    var controls = renderLiveRowActions(event, futureStateVal);
    var watchTargetControl = renderMatchingWatchTargetButton(event, matchedTarget);
    var matchingRule = matchedTarget && matchedTarget.rule ? matchedTarget.rule : null;
    var pid = displayEventPid(event);
    var res = eventResource(event);
    var liveTaintProc = (pid && state.taint && state.taint.live_processes) ? state.taint.live_processes[String(pid)] : null;
    var focusActions = [];
    var tags = Array.isArray(event.provider_tags) && event.provider_tags.length ? event.provider_tags.join(', ') : 'tainted';
    if (controls) focusActions.push(controls);
    if (res.type === 'file' && event.id) {
      var trustPending = isActionPending(actionKey('trust-event', event.id));
      focusActions.push('<button type="button" class="btn btn-primary btn-sm focus-trust-action' + (trustPending ? ' is-loading' : '') + '" data-action="trust-event" data-event-id="' + escAttr(event.id) + '"' + (trustPending ? ' disabled aria-busy="true"' : '') + '>' + (trustPending ? renderSpinnerHTML() : '') + 'Allow &amp; Trust (No Taint)</button>');
    }
    if (liveTaintProc) {
      var untaintPending = isActionPending(actionKey('untaint-process', pid));
      focusActions.push('<button type="button" class="btn btn-secondary btn-sm focus-taint-action' + (untaintPending ? ' is-loading' : '') + '" data-action="untaint-process" data-taint-pid="' + escAttr(pid) + '"' + (untaintPending ? ' disabled aria-busy="true"' : '') + '>' + (untaintPending ? renderSpinnerHTML() : '') + 'Untaint PID ' + esc(pid) + '</button>');
    }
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

  function formatTaintTimestamp(ts) {
    return formatTime(ts);
  }

  function formatTaintTags(tags) {
    return Array.isArray(tags) && tags.length ? tags.join(', ') : '-';
  }

  function updateTaintBadge() {
    var badge = document.getElementById('taint-live-badge');
    if (!badge) return;
    var liveCount = Object.keys((state.taint && state.taint.live_processes) || {}).length;
    var derivedCount = Object.keys((state.taint && state.taint.derived_files) || {}).length;
    var totalLive = liveCount + derivedCount;
    badge.textContent = String(totalLive);
    badge.hidden = totalLive === 0;
  }

  function renderTaintHistory() {
    var historyDetails = document.getElementById('taint-history-details');
    var historyCountEl = document.getElementById('taint-history-count');
    var historyTable = document.getElementById('taint-history-table');
    var historyTbody = document.getElementById('taint-history-tbody');
    var historyEmpty = document.getElementById('taint-history-empty');
    if (!historyTbody) return;

    var rawHistory = Array.isArray(state.taint && state.taint.historical_processes) ? state.taint.historical_processes : [];
    if (historyCountEl) historyCountEl.textContent = String(rawHistory.length);

    if (historyDetails && !historyDetails.open) {
      return;
    }

    if (!rawHistory.length) {
      if (historyTable) historyTable.hidden = true;
      if (historyEmpty) historyEmpty.hidden = false;
      historyTbody.innerHTML = '';
      return;
    }

    var start = Math.max(rawHistory.length - MAX_TAINT_HISTORY_ROWS, 0);
    var rows = [];
    for (var i = rawHistory.length - 1; i >= start; i--) {
      var proc = rawHistory[i];
      var pidVal = proc.pid !== undefined && proc.pid !== null ? proc.pid : '';
      var procLabel = (proc.executable || 'unknown') + (pidVal !== '' ? (' (PID: ' + String(pidVal) + ')') : '');
      var actor = formatActor(proc) || '-';
      var tags = formatTaintTags(proc.provider_tags);
      var reason = proc.taint_reason || '-';
      rows.push(
        '<tr>' +
          '<td class="col-exe mono" title="' + escAttr(procLabel) + '">' + esc(procLabel) + '</td>' +
          '<td class="col-user">' + esc(actor) + '</td>' +
          '<td>' + esc(tags) + '</td>' +
          '<td title="' + escAttr(reason) + '">' + esc(reason) + '</td>' +
          '<td class="col-time">' + esc(formatTaintTimestamp(proc.first_seen_at)) + '</td>' +
          '<td class="col-time">' + esc(formatTaintTimestamp(proc.last_updated_at)) + '</td>' +
        '</tr>'
      );
    }

    if (historyTable) historyTable.hidden = false;
    if (historyEmpty) historyEmpty.hidden = true;
    historyTbody.innerHTML = rows.join('');
  }

  function renderTaintView() {
    if (state.activeMode !== 'taint') return;

    var summaryEl = document.getElementById('taint-summary-counts');
    var clearBtn = document.getElementById('btn-clear-all-taints');
    var procCountEl = document.getElementById('taint-processes-count');
    var procTable = document.getElementById('taint-processes-table');
    var procTbody = document.getElementById('taint-processes-tbody');
    var procEmpty = document.getElementById('taint-processes-empty');
    var filesCountEl = document.getElementById('taint-files-count');
    var filesTable = document.getElementById('taint-files-table');
    var filesTbody = document.getElementById('taint-files-tbody');
    var filesEmpty = document.getElementById('taint-files-empty');

    if (!procTbody || !filesTbody) return;

    var liveMap = (state.taint && state.taint.live_processes) || {};
    var liveKeys = Object.keys(liveMap);
    var liveProcs = new Array(liveKeys.length);
    for (var i = 0; i < liveKeys.length; i++) {
      var lk = liveKeys[i];
      var lp = liveMap[lk] || {};
      liveProcs[i] = {
        key: lk,
        proc: lp,
        ts: Date.parse(lp.last_updated_at || lp.first_seen_at || '') || 0,
        pidNum: Number(lp.pid || lk || 0)
      };
    }
    liveProcs.sort(function (a, b) {
      if (a.ts !== b.ts) return b.ts - a.ts;
      return b.pidNum - a.pidNum;
    });

    var derivedMap = (state.taint && state.taint.derived_files) || {};
    var derivedKeys = Object.keys(derivedMap);
    var derivedFiles = new Array(derivedKeys.length);
    for (var j = 0; j < derivedKeys.length; j++) {
      var dk = derivedKeys[j];
      var df = derivedMap[dk] || {};
      derivedFiles[j] = {
        key: dk,
        file: df,
        ts: Date.parse(df.created_at || '') || 0,
        pathStr: String(df.path || dk || '')
      };
    }
    derivedFiles.sort(function (a, b) {
      if (a.ts !== b.ts) return b.ts - a.ts;
      return a.pathStr.localeCompare(b.pathStr);
    });

    var historyCount = Array.isArray(state.taint && state.taint.historical_processes) ? state.taint.historical_processes.length : 0;

    if (summaryEl) {
      summaryEl.innerHTML =
        '<span class="meta-chip">Live Processes: ' + esc(liveProcs.length) + '</span>' +
        '<span class="meta-chip">Derived Files: ' + esc(derivedFiles.length) + '</span>' +
        '<span class="meta-chip">History: ' + esc(historyCount) + '</span>';
    }
    if (clearBtn) {
      var clearPending = isActionPending('clear-all-taints');
      setButtonLoading(clearBtn, clearPending);
      if (!clearPending) {
        clearBtn.disabled = liveProcs.length === 0 && derivedFiles.length === 0;
      }
    }

    if (procCountEl) procCountEl.textContent = String(liveProcs.length);
    if (!liveProcs.length) {
      if (procTable) procTable.hidden = true;
      if (procEmpty) procEmpty.hidden = false;
      procTbody.innerHTML = '';
    } else {
      if (procTable) procTable.hidden = false;
      if (procEmpty) procEmpty.hidden = true;
      procTbody.innerHTML = liveProcs.map(function (item) {
        var proc = item.proc;
        var pidVal = proc.pid !== undefined && proc.pid !== null ? proc.pid : item.key;
        var procLabel = (proc.executable || 'unknown') + ' (PID: ' + String(pidVal) + ')';
        var actor = formatActor(proc) || '-';
        var tags = formatTaintTags(proc.provider_tags);
        var reason = proc.taint_reason || '-';
        var since = formatTaintTimestamp(proc.first_seen_at || proc.last_updated_at);
        var untaintPending = isActionPending(actionKey('untaint-process', pidVal));
        return (
          '<tr>' +
            '<td class="col-exe mono" title="' + escAttr(procLabel) + '">' + esc(procLabel) + '</td>' +
            '<td class="col-user">' + esc(actor) + '</td>' +
            '<td>' + esc(tags) + '</td>' +
            '<td title="' + escAttr(reason) + '">' + esc(reason) + '</td>' +
            '<td class="col-time">' + esc(since) + '</td>' +
            '<td class="col-actions"><button type="button" class="btn btn-secondary btn-sm' + (untaintPending ? ' is-loading' : '') + '" data-action="untaint-process" data-taint-pid="' + escAttr(pidVal) + '"' + (untaintPending ? ' disabled aria-busy="true"' : '') + '>' + (untaintPending ? renderSpinnerHTML() : '') + 'Untaint</button></td>' +
          '</tr>'
        );
      }).join('');
    }

    if (filesCountEl) filesCountEl.textContent = String(derivedFiles.length);
    if (!derivedFiles.length) {
      if (filesTable) filesTable.hidden = true;
      if (filesEmpty) filesEmpty.hidden = false;
      filesTbody.innerHTML = '';
    } else {
      if (filesTable) filesTable.hidden = false;
      if (filesEmpty) filesEmpty.hidden = true;
      filesTbody.innerHTML = derivedFiles.map(function (item) {
        var file = item.file;
        var filePath = item.pathStr;
        var actor = formatActor({
          uid: file.created_by_uid,
          username: file.created_by_username,
          user_kind: file.created_by_user_kind
        });
        var createdBy = file.created_by_pid ? ('PID ' + String(file.created_by_pid) + (actor ? ' · ' + actor : '')) : (actor || '-');
        var tags = formatTaintTags(file.provider_tags);
        var reason = file.taint_reason || '-';
        var removePending = isActionPending(actionKey('remove-derived-file', filePath));
        return (
          '<tr>' +
            '<td class="col-resource mono" title="' + escAttr(filePath) + '">' + esc(filePath) + '</td>' +
            '<td class="col-user" title="' + escAttr(createdBy) + '">' + esc(createdBy) + '</td>' +
            '<td>' + esc(tags) + '</td>' +
            '<td title="' + escAttr(reason) + '">' + esc(reason) + '</td>' +
            '<td class="col-actions"><button type="button" class="btn btn-secondary btn-sm' + (removePending ? ' is-loading' : '') + '" data-action="remove-derived-file" data-file-path="' + escAttr(filePath) + '"' + (removePending ? ' disabled aria-busy="true"' : '') + '>' + (removePending ? renderSpinnerHTML() : '') + 'Remove</button></td>' +
          '</tr>'
        );
      }).join('');
    }

    renderTaintHistory();
  }

  // ── Watchlist Accordion ──

  var SECTION_META = {
    files: { icon: '\uD83D\uDCC4', label: 'Files', keyField: 'path', placeholder: '~/.ssh/id_ed25519' },
    network: { icon: '\uD83C\uDF10', label: 'Network', keyField: 'destination', placeholder: 'api.openai.com:443' },
    executables: { icon: '\u2699\uFE0F', label: 'Executables', keyField: 'path', placeholder: '/usr/bin/curl' }
  };

  function entryMatchesCurrentFilter(section, entry, query, filter) {
    var meta = SECTION_META[section];
    var q = query !== undefined ? query : state.searchQuery.toLowerCase();
    var f = filter !== undefined ? filter : state.searchFilter;

    var ruleCount = (entry.rules || []).length;
    if (f === 'has-rules' && ruleCount === 0) return false;
    if (f === 'no-rules' && ruleCount > 0) return false;

    if (!q) return true;
    var key = (entry[meta.keyField] || '').toLowerCase();
    if (key.indexOf(q) !== -1) return true;

    var rules = entry.rules || [];
    for (var i = 0; i < rules.length; i++) {
      var r = rules[i];
      var hay = (r.executable || '') + ' ' + (r.resource || '') + ' ' + (r.decision || '');
      if (hay.toLowerCase().indexOf(q) !== -1) return true;
    }
    return false;
  }

  function cloneData(value) {
    return JSON.parse(JSON.stringify(value));
  }

  function entryIdentityValue(section, entry) {
    var meta = SECTION_META[section];
    if (!meta || !entry) return '';
    return String(entry[meta.keyField] || '');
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
    var decision = String(rule.decision || 'allow').toLowerCase();
    var ruleType = section === 'executables' ? (rule.type || 'file') : (section === 'network' ? 'network' : 'file');
    var body = {
      decision: decision,
      enabled: rule.enabled !== false,
      no_taint: !!(rule.no_taint && ruleType === 'file' && decision === 'allow')
    };

    if (section === 'executables') {
      body.resource = rule.resource || '';
      body.type = ruleType;
    } else {
      body.executable = rule.executable || '';
    }

    if (rule.order) {
      body.order = rule.order;
    }
    if (rule.expires) {
      body.expires = rule.expires;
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

  function applyPendingDeleteFadeClass(pending) {
    var container = document.getElementById('wl-accordion');
    if (!container || !pending) return;
    if (pending.ruleId) {
      var ruleCard = container.querySelector('.wl-rule-card[data-pending-rule-id="' + cssEscape(pending.ruleId) + '"]');
      if (ruleCard) ruleCard.classList.add('wl-pending-delete-fading');
      return;
    }
    if (pending.entryId) {
      var row = container.querySelector('.wl-entry-row[data-entry-id="' + cssEscape(pending.entryId) + '"]');
      if (row) {
        row.classList.add('wl-pending-delete-fading');
        var next = row.nextElementSibling;
        if (next && next.classList.contains('wl-rules-panel')) {
          next.querySelectorAll('.wl-rule-card').forEach(function (card) {
            card.classList.add('wl-pending-delete-fading');
          });
        }
      }
    }
  }

  function schedulePendingDelete(pending, onExpire) {
    clearScheduledPendingDelete(pending);
    pending.isFading = false;
    pending.fadeTimer = window.setTimeout(function () {
      pending.isFading = true;
      applyPendingDeleteFadeClass(pending);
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
    var ruleTypeValue = isExeSection ? (existingRule.type || 'file') : (section === 'network' ? 'network' : 'file');
    var noTaintAllowed = ruleTypeValue === 'file' && decisionValue === 'allow';
    var noTaintValue = !!(existingRule.no_taint && noTaintAllowed);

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
            '<select id="rule-editor-type" data-change-action="sync-rule-no-taint">' +
              '<option value="file"' + (existingRule.type === 'file' || !existingRule.type ? ' selected' : '') + '>File</option>' +
              '<option value="network"' + (existingRule.type === 'network' ? ' selected' : '') + '>Network</option>' +
            '</select>' +
          '</div>';
    }

    html +=
          '<div class="wl-rule-editor-field" style="flex: 0 0 100px;">' +
            '<label>Decision</label>' +
            '<select id="rule-editor-decision" data-change-action="sync-rule-no-taint">' +
              '<option value="allow"' + (decisionValue === 'allow' ? ' selected' : '') + '>Allow</option>' +
              '<option value="deny"' + (decisionValue === 'deny' ? ' selected' : '') + '>Deny</option>' +
            '</select>' +
          '</div>' +
          '<div class="wl-rule-editor-field" style="flex: 0 0 80px;">' +
            '<label>Enabled</label>' +
            '<label class="toggle"><input type="checkbox" id="rule-editor-enabled"' + (enabledValue ? ' checked' : '') + ' /><span class="toggle-slider"></span></label>' +
          '</div>' +
          '<div class="wl-rule-editor-field wl-rule-editor-no-taint-field" id="rule-editor-no-taint-wrap" style="flex: 0 0 108px;"' + (noTaintAllowed ? '' : ' hidden') + '>' +
            '<label>Don\'t Taint</label>' +
            '<label class="toggle"><input type="checkbox" id="rule-editor-no-taint"' + (noTaintValue ? ' checked' : '') + (noTaintAllowed ? '' : ' disabled') + ' /><span class="toggle-slider"></span></label>' +
          '</div>' +
        '</div>' +
        '<div class="wl-rule-editor-actions">' +
          '<button type="button" class="btn btn-primary btn-sm" data-action="save-rule-editor">' + (isEdit ? 'Update' : 'Add Rule') + '</button>' +
          '<button type="button" class="btn btn-secondary btn-sm" data-action="cancel-rule-editor">Cancel</button>' +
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
    } else if (pendingDelete) {
      attrs += ' data-pending-rule-id="' + escAttr(rule.id) + '"';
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

    if (rule.no_taint) {
      html += '<span class="wl-rule-status">no-taint</span>';
    }

    if (!isEnabled) {
      html += '<span class="wl-rule-status wl-rule-status-disabled">disabled</span>';
    }

    if (!entryPendingDelete) {
      html += '<div class="wl-rule-actions">';
      if (pendingDelete) {
        var restoringRule = !!pendingDelete.restoring;
        html += '<button type="button" class="wl-rule-action-btn wl-rule-action-btn-undo' + (restoringRule ? ' is-loading' : '') + '" data-action="undo-delete-rule" data-rule-id="' + escAttr(rule.id) + '"' + (restoringRule ? ' disabled aria-busy="true"' : '') + '>' + (restoringRule ? renderSpinnerHTML() : '') + 'Undo</button>';
      } else {
        html += '<button type="button" class="wl-rule-action-btn" data-action="edit-rule" data-section="' + escAttr(section) + '" data-entry-id="' + escAttr(entryId) + '" data-rule-id="' + escAttr(rule.id) + '">Edit</button>';
        html += '<button type="button" class="wl-rule-action-btn wl-rule-action-btn-delete" data-action="delete-rule" data-rule-id="' + escAttr(rule.id) + '">Del</button>';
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
      html += '<button type="button" class="wl-add-rule-btn" data-action="add-rule" data-section="' + escAttr(section) + '" data-entry-id="' + escAttr(entryId) + '">+ Add Rule</button>';
    }
    html += '</div>';
    return html;
  }

  function renderWatchlistEntry(section, entry, pendingDelete) {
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

    var html = '<div class="' + rowClass + '" data-entry-id="' + escAttr(entryId) + '"';
    if (!pendingDelete) {
      html += ' data-action="toggle-entry"';
    }
    html += '>';
    html += '<span class="wl-entry-arrow">\u25B6</span>';
    html += '<span class="wl-entry-path" title="' + escAttr(entryKey) + '">' + esc(entryKey) + '</span>';
    html += '<div class="wl-rule-badges">' + renderRuleBadges(rules) + '</div>';

    if (pendingDelete) {
      var restoringEntry = !!pendingDelete.restoring;
      html += '<button type="button" class="wl-entry-delete wl-entry-delete-undo' + (restoringEntry ? ' is-loading' : '') + '" data-action="undo-delete-entry" data-entry-id="' + escAttr(entryId) + '" title="Restore entry"' + (restoringEntry ? ' disabled aria-busy="true"' : '') + '>' + (restoringEntry ? renderSpinnerHTML() : '') + 'Undo</button>';
    } else {
      html += '<button type="button" class="wl-entry-delete" data-action="delete-entry" data-section="' + escAttr(section) + '" data-entry-id="' + escAttr(entryId) + '" title="Remove entry">&#x2715;</button>';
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
    var searchQueryLower = state.searchQuery.toLowerCase();
    var searchFilter = state.searchFilter;
    var pendingEntryIDs = Object.keys(state.pendingDeletes.entries);
    for (var s = 0; s < sectionOrder.length; s++) {
      var section = sectionOrder[s];
      var meta = SECTION_META[section];
      var entries = state.watchlist[section] || [];
      var displayEntries = [];
      var renderedEntryIDs = {};
      var isOpen = !state.collapsedSections[section];

      for (var i = 0; i < entries.length; i++) {
        var entry = entries[i];
        if (!entryMatchesCurrentFilter(section, entry, searchQueryLower, searchFilter)) continue;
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
        if (!entryMatchesCurrentFilter(section, pendingEntry.snapshot, searchQueryLower, searchFilter)) continue;
        displayEntries.push({
          entry: pendingEntry.snapshot,
          pendingDelete: pendingEntry,
          sortIndex: pendingEntry.originalIndex
        });
      }

      displayEntries.sort(function (a, b) {
        return a.sortIndex - b.sortIndex;
      });

      html += '<div class="wl-section' + (isOpen ? ' open' : '') + '" data-section="' + escAttr(section) + '">';
      html += '<div class="wl-section-header" data-action="toggle-section" data-section="' + escAttr(section) + '">';
      html += '<span class="wl-section-arrow">\u25B6</span>';
      html += '<span class="wl-section-icon">' + meta.icon + '</span>';
      html += '<span class="wl-section-name">' + esc(meta.label) + '</span>';
      html += '<span class="wl-section-count">' + displayEntries.length + '</span>';
      html += '<button type="button" class="wl-section-add" data-action="begin-add-entry" data-section="' + escAttr(section) + '">+ Add</button>';
      html += '</div>';

      html += '<div class="wl-section-body">';

      // Show add entry form if active
      if (state.addingEntry === section) {
        html += '<div class="wl-add-entry-form">' +
          '<input type="text" id="add-entry-input-' + escAttr(section) + '" placeholder="' + escAttr(meta.placeholder) + '" />' +
          '<button type="button" class="btn btn-primary btn-sm" data-action="submit-add-entry" data-section="' + escAttr(section) + '">Add</button>' +
          '<button type="button" class="btn btn-secondary btn-sm" data-action="cancel-add-entry">Cancel</button>' +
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
    if (!container) return;
    if (!state.mutedAlerts.length) {
      container.innerHTML = '<div class="empty-state">No muted alerts</div>';
      return;
    }

    container.innerHTML = state.mutedAlerts.map(function (rule) {
      var res = mutedAlertResource(rule);
      var target = res.value ? ((res.type ? res.type + ': ' : '') + res.value) : '';
      var unsilencePending = isActionPending(actionKey('unsilence-muted', rule.id || ''));
      return (
        '<div class="muted-alert-item">' +
          '<div class="muted-alert-copy">' +
            '<strong>' + esc(rule.executable || '') + '</strong>' +
            '<span>' + esc(target) + '</span>' +
          '</div>' +
          '<button type="button" class="btn btn-secondary' + (unsilencePending ? ' is-loading' : '') + '" data-action="unsilence-muted" data-id="' + escAttr(rule.id || '') + '"' + (unsilencePending ? ' disabled aria-busy="true"' : '') + '>' + (unsilencePending ? renderSpinnerHTML() : '') + 'Unsilence</button>' +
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
    if (state.activeMode !== 'audit') return;

    var tbody = document.getElementById('audit-tbody');
    if (!tbody) return;

    var table = document.getElementById('audit-table');
    var empty = document.getElementById('audit-empty');
    var pagination = document.getElementById('audit-pagination');
    var search = String(document.getElementById('audit-search').value || '').toLowerCase();
    var decisionFilter = String(document.getElementById('audit-filter-decision').value || '').toLowerCase();

    var filtered;
    if (!search && !decisionFilter) {
      filtered = state.allEvents;
    } else {
      filtered = state.allEvents.filter(function (event) {
        if (decisionFilter && !liveDecisionMatches(event, decisionFilter)) return false;
        if (!search) return true;
        return eventSearchText(event).indexOf(search) !== -1;
      });
    }

    if (!filtered.length) {
      table.hidden = true;
      empty.hidden = false;
      empty.textContent = state.allEvents.length ? 'No matching historical events' : 'No events recorded yet';
      if (pagination) pagination.hidden = true;
      tbody.innerHTML = '';
      return;
    }

    var visible = filtered.slice(0, state.auditVisibleLimit);
    table.hidden = false;
    empty.hidden = true;
    tbody.innerHTML = visible.map(function (event) {
      var taint = event.tainted ? ((event.provider_tags && event.provider_tags.length) ? event.provider_tags.join(', ') : (event.taint_reason || 'tainted')) : 'clean';
      var exe = displayEventExecutable(event);
      var res = displayEventResource(event);
      return (
        '<tr>' +
          '<td class="col-time">' + esc(formatDateTime(event.timestamp)) + '</td>' +
          '<td class="col-exe" title="' + escAttr(exe) + '">' + esc(exe) + '</td>' +
          '<td class="col-user">' + esc(formatActor(event)) + '</td>' +
          '<td class="col-resource" title="' + escAttr(res) + '">' + esc(res) + '</td>' +
          '<td title="' + escAttr(taint) + '">' + esc(taint) + '</td>' +
          '<td><span class="decision ' + decisionClass(event.decision) + '">' + esc(String(event.decision || 'pending')) + '</span></td>' +
          '<td>' + auditStateLabel(event) + '</td>' +
          '<td class="audit-row-focus"><button type="button" class="btn btn-secondary" data-action="focus-audit-event" data-event-id="' + escAttr(event.id || '') + '">Focus</button></td>' +
        '</tr>'
      );
    }).join('');

    if (pagination) {
      if (filtered.length > visible.length) {
        var remaining = filtered.length - visible.length;
        var nextBatch = Math.min(AUDIT_PAGE_SIZE, remaining);
        pagination.hidden = false;
        pagination.innerHTML =
          '<span>Showing ' + esc(visible.length) + ' of ' + esc(filtered.length) + ' events</span>' +
          '<button type="button" class="btn btn-secondary btn-sm" data-action="audit-load-more">Load more (+' + esc(nextBatch) + ')</button>';
      } else {
        pagination.hidden = true;
        pagination.innerHTML = '';
      }
    }
  }

  // ── Data loading ──

  function renderAllVisibleViews() {
    renderLiveLog();
    if (state.activeMode === 'policies') {
      renderPoliciesWorkspace();
    } else if (state.activeMode === 'audit') {
      renderAuditTable();
    } else if (state.activeMode === 'taint') {
      renderTaintView();
    }
  }

  function pruneExpandedEntries() {
    var validIDs = {};
    var sections = ['files', 'network', 'executables'];
    for (var s = 0; s < sections.length; s++) {
      var entries = state.watchlist[sections[s]] || [];
      for (var i = 0; i < entries.length; i++) {
        if (entries[i] && entries[i].id) validIDs[entries[i].id] = true;
      }
    }
    var expandedKeys = Object.keys(state.expandedEntries);
    for (var k = 0; k < expandedKeys.length; k++) {
      var id = expandedKeys[k];
      if (!validIDs[id] && !state.pendingDeletes.entries[id]) {
        delete state.expandedEntries[id];
      }
    }
  }

  function loadEvents(opts) {
    var silent = !!(opts && opts.silent);
    if (!inFlightLoads.events) {
      inFlightLoads.events = fetch('/api/events', { headers: authHeaders() })
        .then(function (response) {
          return ensureOkResponse(response, 'Failed to load events.');
        })
        .then(function (response) {
          return response.json();
        })
        .then(function (data) {
          state.allEvents = Array.isArray(data) ? data.slice().reverse().slice(0, MAX_STORED_EVENTS) : [];
          rebuildEventIndex();
          if (!findEventById(state.selectedEventId)) {
            state.selectedEventId = state.allEvents.length ? state.allEvents[0].id : '';
          }
          inFlightLoads.events = null;
          return true;
        })
        .catch(function (err) {
          inFlightLoads.events = null;
          handleRequestFailure(err);
          return false;
        });
    }
    return inFlightLoads.events.then(function (ok) {
      if (!silent) {
        renderLiveLog();
        if (ok && state.activeMode === 'policies') renderPoliciesWorkspace();
        renderAuditTable();
      }
      return ok;
    });
  }

  function loadMutedAlerts(opts) {
    var silent = !!(opts && opts.silent);
    if (!inFlightLoads.mutedAlerts) {
      inFlightLoads.mutedAlerts = fetch('/api/muted-alerts', { headers: authHeaders() })
        .then(function (response) {
          return ensureOkResponse(response, 'Failed to load muted alerts.');
        })
        .then(function (response) {
          return response.json();
        })
        .then(function (data) {
          state.mutedAlerts = Array.isArray(data) ? data : [];
          rulesVersion += 1;
          inFlightLoads.mutedAlerts = null;
          return true;
        })
        .catch(function (err) {
          inFlightLoads.mutedAlerts = null;
          handleRequestFailure(err);
          var list = document.getElementById('muted-alerts-list');
          if (list) {
            list.innerHTML = '<div class="empty-state">' + esc(errorMessageForUser(err, 'Failed to load muted alerts')) + '</div>';
          }
          return false;
        });
    }
    return inFlightLoads.mutedAlerts.then(function (ok) {
      if (!silent && ok) {
        renderLiveLog();
        if (state.activeMode === 'policies') renderPoliciesWorkspace();
        renderAuditTable();
      }
      return ok;
    });
  }

  function loadSettings(opts) {
    var silent = !!(opts && opts.silent);
    if (!inFlightLoads.settings) {
      inFlightLoads.settings = fetch('/api/settings', { headers: authHeaders() })
        .then(function (response) {
          return ensureOkResponse(response, 'Failed to load watchlist.');
        })
        .then(function (response) {
          return response.json();
        })
        .then(function (data) {
          inFlightLoads.settings = null;
          return data;
        })
        .catch(function (err) {
          inFlightLoads.settings = null;
          handleRequestFailure(err);
          setWatchlistStatus(errorMessageForUser(err, 'Failed to load watchlist'), 'error');
          return null;
        });
    }
    return inFlightLoads.settings.then(function (data) {
      if (data) {
        applySettingsSnapshot(data, { silent: silent });
      }
      return data;
    });
  }

  function applySettingsSnapshot(data) {
    var opts = arguments[1];
    var silent = !!(opts && opts.silent);
    state.watchlist = data && data.watchlist ? data.watchlist : { files: [], network: [], executables: [] };
    state.watchlistText = (data && data.watchlist_text) || '';
    setEnforcementUI(!!(data && data.enforcement_paused));
    if (!state.watchlistDirty) state.watchlistDraft = state.watchlistText;
    var watchlistInput = document.getElementById('watchlist-input');
    if (watchlistInput && !state.watchlistDirty) watchlistInput.value = state.watchlistDraft;
    rulesVersion += 1;
    pruneExpandedEntries();
    if (!silent) {
      if (state.activeMode === 'policies') renderWatchlistAccordion();
      renderLiveLog();
      renderAuditTable();
    }
  }

  function refreshRulesData() {
    return Promise.all([loadMutedAlerts(), loadSettings()]);
  }

  function loadTaint(opts) {
    var silent = !!(opts && opts.silent);
    if (!inFlightLoads.taint) {
      inFlightLoads.taint = fetch('/api/taint', { headers: authHeaders() })
        .then(function (response) {
          return ensureOkResponse(response, 'Failed to load taint state.');
        })
        .then(function (response) {
          return response.json();
        })
        .then(function (data) {
          inFlightLoads.taint = null;
          return data;
        })
        .catch(function (err) {
          inFlightLoads.taint = null;
          handleRequestFailure(err);
          return null;
        });
    }
    return inFlightLoads.taint.then(function (data) {
      if (data) {
        applyTaintSnapshot(data, { silent: silent });
      }
      return data;
    });
  }

  function applyTaintSnapshot(data, opts) {
    var silent = !!(opts && opts.silent);
    var next = data && typeof data === 'object' ? data : {};
    state.taint = {
      live_processes: (next.live_processes && typeof next.live_processes === 'object') ? next.live_processes : {},
      derived_files: (next.derived_files && typeof next.derived_files === 'object') ? next.derived_files : {},
      historical_processes: Array.isArray(next.historical_processes) ? next.historical_processes : []
    };
    updateTaintBadge();
    if (!silent) {
      renderTaintView();
      if (state.activeMode === 'policies') renderPolicyFocusPanel();
    }
  }

  function loadInitialData() {
    return Promise.all([
      loadEvents({ silent: true }),
      loadMutedAlerts({ silent: true }),
      loadSettings({ silent: true }),
      loadTaint({ silent: true })
    ]).then(function () {
      renderAllVisibleViews();
    });
  }

  function scheduleLiveUpdate() {
    if (liveUpdateFrame) return;
    if (typeof window.requestAnimationFrame !== 'function') {
      var refreshFocusSync = liveUpdateFocusDirty;
      liveUpdateFocusDirty = false;
      renderLiveLog();
      if (state.activeMode === 'policies' && refreshFocusSync) renderPolicyFocusPanel();
      if (state.activeMode === 'audit') renderAuditTable();
      return;
    }
    liveUpdateFrame = window.requestAnimationFrame(function () {
      liveUpdateFrame = 0;
      var refreshFocus = liveUpdateFocusDirty;
      liveUpdateFocusDirty = false;
      renderLiveLog();
      if (state.activeMode === 'policies' && refreshFocus) renderPolicyFocusPanel();
      if (state.activeMode === 'audit') renderAuditTable();
    });
  }

  // ── WebSocket ──

  function connectWS() {
    if (!TOKEN) {
      setBackendState('unauthorized');
      return;
    }

    if (reconnectTimer) {
      window.clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (activeWS) {
      try { activeWS.close(); } catch (_err) {}
      activeWS = null;
    }

    setBackendState('connecting');
    var proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
    var url = proto + '://' + window.location.host + '/api/events/ws';
    var ws = new WebSocket(url);
    activeWS = ws;
    var opened = false;
    var authenticated = false;

    ws.addEventListener('open', function () {
      if (ws !== activeWS) return;
      opened = true;
      ws.send(JSON.stringify({ type: 'auth', token: TOKEN }));
    });

    ws.addEventListener('message', function (evt) {
      if (ws !== activeWS) return;
      var msg;
      try { msg = JSON.parse(evt.data); } catch (e) { return; }

      if (msg.type === 'auth_ok') {
        authenticated = true;
        setBackendState('connected');
        if (wsHasConnectedOnce) {
          loadInitialData();
        }
        wsHasConnectedOnce = true;
        return;
      }
      if (!authenticated) return;

      function noteIncomingEventSelection(ev) {
        if (!ev || !ev.id) return;
        if (!state.selectedEventId) {
          state.selectedEventId = ev.id;
          liveUpdateFocusDirty = true;
        } else if (ev.id === state.selectedEventId) {
          liveUpdateFocusDirty = true;
        }
      }

      if (msg.type === 'prompt' && msg.data && msg.data.event) {
        upsertEventRecord(msg.data.event);
        noteIncomingEventSelection(msg.data.event);
        scheduleLiveUpdate();
      } else if (msg.type === 'event' && msg.data) {
        upsertEventRecord(msg.data);
        noteIncomingEventSelection(msg.data);
        scheduleLiveUpdate();
      } else if (msg.type === 'event_update' && msg.data) {
        upsertEventRecord(msg.data);
        noteIncomingEventSelection(msg.data);
        refreshRulesData();
        loadTaint();
        scheduleLiveUpdate();
      } else if (msg.type === 'settings_update' && msg.data) {
        applySettingsSnapshot(msg.data);
        if (state.activeMode === 'policies') renderPolicyFocusPanel();
      } else if (msg.type === 'taint_update' && msg.data) {
        applyTaintSnapshot(msg.data);
      }
    });

    ws.addEventListener('close', function (evt) {
      if (ws !== activeWS) return;
      activeWS = null;
      if (opened && !authenticated && TOKEN && evt && evt.code === 1008) {
        setBackendState('unauthorized');
        return;
      }
      if (backendState !== 'unauthorized') {
        setBackendState('offline');
        reconnectTimer = window.setTimeout(connectWS, 2000);
      }
    });

    ws.addEventListener('error', function () {
      if (ws !== activeWS) return;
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
    var key = 'toggle-enforcement';
    if (isActionPending(key)) return;
    var next = !state.enforcementPaused;
    var toggle = document.getElementById('enforcement-toggle');
    beginPendingAction(key, next ? 'Pausing enforcement...' : 'Resuming enforcement...');
    setButtonLoading(toggle, true);

    fetch('/api/settings', {
      method: 'PUT',
      headers: jsonHeaders(),
      body: JSON.stringify({ enforcement_paused: next })
    })
      .then(function (response) {
        return ensureOkResponse(response, 'Failed to update enforcement state.');
      })
      .then(function (response) {
        return response.json();
      })
      .then(function (data) {
        endPendingAction(key);
        setButtonLoading(toggle, false);
        applySettingsSnapshot(data);
        setWorkspaceFlash(next ? 'Enforcement paused. Events still log, but rules are not enforced.' : 'Enforcement resumed.', 'success');
      })
      .catch(function (err) {
        endPendingAction(key);
        setButtonLoading(toggle, false);
        handleRequestFailure(err);
        setWorkspaceFlash(errorMessageForUser(err, 'Failed to update enforcement state.'), 'error');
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
    delete state.collapsedSections[target.section];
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

  function withEventAction(eventId, path, successMessage, afterSuccess, pendingActionName, pendingLabel) {
    var key = actionKey(pendingActionName || path, eventId);
    if (isActionPending(key)) return;
    beginPendingAction(key, pendingLabel || 'Applying action...');
    renderLiveLog();
    renderPolicyFocusPanel();

    fetch('/api/events/' + encodeURIComponent(eventId) + path, {
      method: 'POST',
      headers: jsonHeaders(),
      body: JSON.stringify({})
    })
      .then(function (response) {
        return ensureOkResponse(response, 'Action failed.');
      })
      .then(function () {
        endPendingAction(key);
        setWorkspaceFlash(successMessage, 'success');
        if (afterSuccess) afterSuccess();
      })
      .catch(function (err) {
        endPendingAction(key);
        renderLiveLog();
        renderPolicyFocusPanel();
        handleRequestFailure(err);
        setWorkspaceFlash(errorMessageForUser(err, 'Action failed.'), 'error');
      });
  }

  window.allowEventPolicy = function (eventId) {
    withEventAction(eventId, '/allow', 'Saved allow rule.', function () {
      markReviewedEvent(eventId, 'allow_future');
      refreshRulesData();
      renderLiveLog();
      renderPoliciesWorkspace();
      renderAuditTable();
    }, 'allow-event', 'Allowing future...');
  };

  window.trustEventPolicy = function (eventId) {
    withEventAction(eventId, '/trust', 'Saved allow & trust rule (no taint).', function () {
      markReviewedEvent(eventId, 'allow_trust');
      refreshRulesData();
      loadTaint();
      renderLiveLog();
      renderPoliciesWorkspace();
      renderAuditTable();
    }, 'trust-event', 'Allowing & trusting...');
  };

  window.denyEventPolicy = function (eventId) {
    withEventAction(eventId, '/block', 'Saved deny rule.', function () {
      markReviewedEvent(eventId, 'deny_future');
      refreshRulesData();
      renderLiveLog();
      renderPoliciesWorkspace();
      renderAuditTable();
    }, 'deny-event', 'Denying future...');
  };

  window.untaintProcess = function (pid) {
    var key = actionKey('untaint-process', pid);
    if (isActionPending(key)) return;
    beginPendingAction(key, 'Untainting PID ' + pid + '...');
    renderTaintView();
    renderPolicyFocusPanel();

    fetch('/api/taint/processes/' + encodeURIComponent(pid), {
      method: 'DELETE',
      headers: authHeaders()
    })
      .then(function (response) {
        return ensureOkResponse(response, 'Failed to untaint process.');
      })
      .then(function () {
        endPendingAction(key);
        setWorkspaceFlash('Untainted PID ' + pid + '.', 'success');
        return loadTaint();
      })
      .catch(function (err) {
        endPendingAction(key);
        renderTaintView();
        renderPolicyFocusPanel();
        handleRequestFailure(err);
        setWorkspaceFlash(errorMessageForUser(err, 'Failed to untaint process.'), 'error');
      });
  };

  window.removeDerivedFile = function (path) {
    var key = actionKey('remove-derived-file', path);
    if (isActionPending(key)) return;
    beginPendingAction(key, 'Removing derived file...');
    renderTaintView();

    fetch('/api/taint/files?path=' + encodeURIComponent(path), {
      method: 'DELETE',
      headers: authHeaders()
    })
      .then(function (response) {
        return ensureOkResponse(response, 'Failed to remove derived file.');
      })
      .then(function () {
        endPendingAction(key);
        setWorkspaceFlash('Removed derived watched file.', 'success');
        return loadTaint();
      })
      .catch(function (err) {
        endPendingAction(key);
        renderTaintView();
        handleRequestFailure(err);
        setWorkspaceFlash(errorMessageForUser(err, 'Failed to remove derived file.'), 'error');
      });
  };

  window.clearAllTaints = function () {
    var key = 'clear-all-taints';
    if (isActionPending(key)) return;
    beginPendingAction(key, 'Clearing all taints...');
    renderTaintView();

    fetch('/api/taint/clear', {
      method: 'POST',
      headers: jsonHeaders(),
      body: JSON.stringify({})
    })
      .then(function (response) {
        return ensureOkResponse(response, 'Failed to clear taints.');
      })
      .then(function () {
        endPendingAction(key);
        setWorkspaceFlash('Cleared all live taints and derived files.', 'success');
        return loadTaint();
      })
      .catch(function (err) {
        endPendingAction(key);
        renderTaintView();
        handleRequestFailure(err);
        setWorkspaceFlash(errorMessageForUser(err, 'Failed to clear taints.'), 'error');
      });
  };

  window.ackEvent = function (eventId) {
    withEventAction(eventId, '/ack', 'Acknowledged denied event.', function () {
      markReviewedEvent(eventId, 'ack');
      renderLiveLog();
      renderPoliciesWorkspace();
      renderAuditTable();
    }, 'ack-event', 'Acknowledging...');
  };

  window.muteEventAlert = function (eventId) {
    withEventAction(eventId, '/silence', 'Muted future matching alerts.', function () {
      markReviewedEvent(eventId, 'ack_silence');
      loadMutedAlerts();
      renderLiveLog();
      renderPoliciesWorkspace();
      renderAuditTable();
    }, 'mute-event', 'Muting alert...');
  };

  window.unsilenceMutedAlert = function (ruleId) {
    var key = actionKey('unsilence-muted', ruleId);
    if (isActionPending(key)) return;
    beginPendingAction(key, 'Unsilencing alert...');
    renderLiveLog();
    renderPolicyFocusPanel();
    renderMutedAlerts();

    fetch('/api/muted-alerts?id=' + encodeURIComponent(ruleId), {
      method: 'DELETE',
      headers: authHeaders()
    })
      .then(function (response) {
        return ensureOkResponse(response, 'Failed to unsilence muted alert.');
      })
      .then(function () {
        endPendingAction(key);
        setWorkspaceFlash('Muted alert removed.', 'success');
        loadMutedAlerts();
      })
      .catch(function (err) {
        endPendingAction(key);
        renderLiveLog();
        renderPolicyFocusPanel();
        renderMutedAlerts();
        handleRequestFailure(err);
        setWorkspaceFlash(errorMessageForUser(err, 'Failed to unsilence muted alert.'), 'error');
      });
  };

  // ── Watchlist section/entry/rule interactions ──

  window.toggleWatchlistSection = function (headerEl) {
    var sectionEl = headerEl && headerEl.closest ? headerEl.closest('.wl-section') : null;
    var sectionName = (headerEl && headerEl.dataset && headerEl.dataset.section) || (sectionEl && sectionEl.dataset && sectionEl.dataset.section) || '';
    if (sectionName) {
      state.collapsedSections[sectionName] = !state.collapsedSections[sectionName];
    }
    if (sectionEl) {
      sectionEl.classList.toggle('open', !state.collapsedSections[sectionName]);
    }
  };

  window.toggleWatchlistEntry = function (entryId) {
    var expanding = !state.expandedEntries[entryId];
    if (expanding) {
      state.expandedEntries[entryId] = true;
    } else {
      delete state.expandedEntries[entryId];
    }

    var container = document.getElementById('wl-accordion');
    var row = container ? container.querySelector('.wl-entry-row[data-entry-id="' + cssEscape(entryId) + '"]') : null;
    if (!row) {
      renderWatchlistAccordion();
      return;
    }

    row.classList.toggle('expanded', expanding);
    var existingPanel = row.nextElementSibling;
    if (existingPanel && existingPanel.classList.contains('wl-rules-panel')) {
      existingPanel.parentNode.removeChild(existingPanel);
    }

    if (expanding) {
      var sectionEl = row.closest ? row.closest('.wl-section') : null;
      var section = (sectionEl && sectionEl.dataset && sectionEl.dataset.section) || '';
      var pendingDelete = state.pendingDeletes.entries[entryId] || null;
      var entry = pendingDelete ? pendingDelete.snapshot : null;
      if (!entry && section) {
        var rec = findEntryRecord(section, entryId);
        entry = rec ? rec.entry : null;
      }
      if (section && entry) {
        row.insertAdjacentHTML('afterend', renderRulesPanel(section, entry, pendingDelete));
      } else {
        renderWatchlistAccordion();
      }
    }
  };

  window.beginAddEntry = function (section) {
    delete state.collapsedSections[section];
    state.addingEntry = section;
    renderWatchlistAccordion();
  };

  window.cancelAddEntry = function () {
    state.addingEntry = null;
    renderWatchlistAccordion();
  };

  window.submitAddEntry = function (section) {
    var key = actionKey('submit-add-entry', section);
    if (isActionPending(key)) return;
    var input = document.getElementById('add-entry-input-' + section);
    if (!input) return;
    var value = input.value.trim();
    if (!value) return;

    var meta = SECTION_META[section];
    var body = {};
    body[meta.keyField] = value;

    var submitBtn = document.querySelector('[data-action="submit-add-entry"][data-section="' + cssEscape(section) + '"]');
    beginPendingAction(key, 'Adding entry...');
    setButtonLoading(submitBtn, true);

    fetch('/api/watchlist/' + encodeURIComponent(section), {
      method: 'POST',
      headers: jsonHeaders(),
      body: JSON.stringify(body)
    })
      .then(function (response) {
        return ensureOkResponse(response, 'Failed to add entry.');
      })
      .then(function () {
        endPendingAction(key);
        setButtonLoading(submitBtn, false);
        state.addingEntry = null;
        setWorkspaceFlash('Entry added to ' + meta.label + '.', 'success');
        return loadSettings();
      })
      .catch(function (err) {
        endPendingAction(key);
        setButtonLoading(submitBtn, false);
        handleRequestFailure(err);
        setWorkspaceFlash(errorMessageForUser(err, 'Failed to add entry.'), 'error');
      });
  };

  window.deleteWatchlistEntry = function (section, entryId) {
    var entryRecord = findEntryRecord(section, entryId);
    if (!entryRecord) return;

    if (state.editingRule && state.editingRule.entryId === entryId) {
      state.editingRule = null;
    }

    var pending = {
      section: section,
      entryId: entryId,
      originalIndex: entryRecord.index,
      snapshot: cloneData(entryRecord.entry),
      wasExpanded: !!state.expandedEntries[entryId],
      restoring: false,
      isFading: false,
      deleteFailed: false,
      deletePromise: null
    };
    state.pendingDeletes.entries[entryId] = pending;
    schedulePendingDelete(pending, function () {
      expirePendingEntryDelete(entryId);
    });
    renderWatchlistAccordion();

    pending.deletePromise = fetch('/api/watchlist/' + encodeURIComponent(section) + '/' + encodeURIComponent(entryId), {
      method: 'DELETE',
      headers: authHeaders()
    })
      .then(function (response) {
        return ensureOkResponse(response, 'Failed to remove entry.');
      })
      .then(function () {
        if (!pending.restoring) {
          setWorkspaceFlash('Entry removed. Undo available for 5 seconds.', 'success');
          return loadSettings();
        }
        return null;
      })
      .catch(function (err) {
        pending.deleteFailed = true;
        clearPendingEntryDelete(entryId);
        renderWatchlistAccordion();
        handleRequestFailure(err);
        setWorkspaceFlash(errorMessageForUser(err, 'Failed to remove entry.'), 'error');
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
    var undoKey = actionKey('undo-delete-entry', entryId);
    beginPendingAction(undoKey, 'Restoring entry...');
    renderWatchlistAccordion();

    Promise.resolve(pending.deletePromise)
      .then(function () {
        if (pending.deleteFailed) {
          return { skipped: true };
        }
        return fetch('/api/watchlist/' + encodeURIComponent(section), {
          method: 'POST',
          headers: jsonHeaders(),
          body: JSON.stringify(buildEntryRequestBody(section, snapshot))
        })
          .then(function (response) {
            return ensureOkResponse(response, 'Failed to restore entry.');
          })
          .then(function (response) {
            return response.json();
          })
          .then(function (createdEntry) {
            restoredEntryID = (createdEntry && createdEntry.id) || '';
            return createdEntry;
          });
      })
      .then(function (result) {
        if (result && result.skipped) return result;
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
                  return ensureOkResponse(response, 'Failed to restore entry rule.');
                })
                .then(function (response) {
                  return response.json();
                })
                .then(function (createdRule) {
                  var restoredRuleID = (createdRule && createdRule.id) || '';
                  if (!restoredRuleID) throw new Error('restore-entry-rule-id');
                  restoredRuleIDs.push(restoredRuleID);
                });
            });
          })(cloneData(rules[i]));
        }

        return chain;
      })
      .then(function (result) {
        if (result && result.skipped) return result;
        if (restoredRuleIDs.length <= 1) return null;
        return fetch('/api/watchlist/' + encodeURIComponent(section) + '/' + encodeURIComponent(restoredEntryID) + '/rules/reorder', {
          method: 'PUT',
          headers: jsonHeaders(),
          body: JSON.stringify({ rule_ids: restoredRuleIDs })
        })
          .then(function (response) {
            return ensureOkResponse(response, 'Failed to restore rule order.');
          });
      })
      .then(function (result) {
        if (result && result.skipped) return result;
        return loadSettings();
      })
      .then(function (result) {
        endPendingAction(undoKey);
        if (result && result.skipped) return;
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
      .catch(function (err) {
        endPendingAction(undoKey);
        pending.restoring = false;
        schedulePendingDelete(pending, function () {
          expirePendingEntryDelete(entryId);
        });
        handleRequestFailure(err);
        loadSettings()
          .catch(function () {})
          .then(function () {
            renderWatchlistAccordion();
            setWorkspaceFlash(errorMessageForUser(err, 'Failed to restore entry.'), 'error');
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

  window.syncRuleEditorNoTaint = function () {
    var wrap = document.getElementById('rule-editor-no-taint-wrap');
    var input = document.getElementById('rule-editor-no-taint');
    var decisionInput = document.getElementById('rule-editor-decision');
    var typeInput = document.getElementById('rule-editor-type');
    if (!wrap || !input || !decisionInput || !state.editingRule) return;
    var section = state.editingRule.section;
    var ruleType = section === 'executables' ? (typeInput ? typeInput.value : 'file') : (section === 'network' ? 'network' : 'file');
    var allowed = ruleType === 'file' && decisionInput.value === 'allow';
    wrap.hidden = !allowed;
    input.disabled = !allowed;
    if (!allowed) input.checked = false;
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
    var noTaintInput = document.getElementById('rule-editor-no-taint');

    if (!targetInput || !decisionInput) return;

    var target = targetInput.value.trim();
    var decision = decisionInput.value;
    var enabled = enabledInput ? enabledInput.checked : true;
    var ruleType = isExeSection ? (typeInput ? typeInput.value : 'file') : (section === 'network' ? 'network' : 'file');
    var noTaint = !!(noTaintInput && !noTaintInput.disabled && noTaintInput.checked && ruleType === 'file' && decision === 'allow');

    var body = {
      decision: decision,
      enabled: enabled,
      no_taint: noTaint
    };

    if (isExeSection) {
      body.resource = target;
      if (typeInput) body.type = typeInput.value;
    } else {
      body.executable = target;
    }

    var saveKey = actionKey('save-rule-editor', ruleId || entryId);
    if (isActionPending(saveKey)) return;
    var saveBtn = document.querySelector('#rule-editor-active [data-action="save-rule-editor"]');
    beginPendingAction(saveKey, ruleId ? 'Updating rule...' : 'Adding rule...');
    setButtonLoading(saveBtn, true);

    if (ruleId) {
      var ruleRecord = state.editingRule.rule ? null : findRuleRecord(ruleId);
      var existingRule = state.editingRule.rule || (ruleRecord && ruleRecord.rule) || null;
      if (existingRule) {
        if (existingRule.order) body.order = existingRule.order;
        if (existingRule.expires) body.expires = existingRule.expires;
      }

      // Update existing rule
      fetch('/api/watchlist/rules/' + encodeURIComponent(ruleId), {
        method: 'PUT',
        headers: jsonHeaders(),
        body: JSON.stringify(body)
      })
        .then(function (response) {
          return ensureOkResponse(response, 'Failed to update rule.');
        })
        .then(function () {
          endPendingAction(saveKey);
          setButtonLoading(saveBtn, false);
          state.editingRule = null;
          setWorkspaceFlash('Rule updated.', 'success');
          return loadSettings();
        })
        .catch(function (err) {
          endPendingAction(saveKey);
          setButtonLoading(saveBtn, false);
          handleRequestFailure(err);
          setWorkspaceFlash(errorMessageForUser(err, 'Failed to update rule.'), 'error');
        });
    } else {
      // Add new rule
      fetch('/api/watchlist/' + encodeURIComponent(section) + '/' + encodeURIComponent(entryId) + '/rules', {
        method: 'POST',
        headers: jsonHeaders(),
        body: JSON.stringify(body)
      })
        .then(function (response) {
          return ensureOkResponse(response, 'Failed to add rule.');
        })
        .then(function () {
          endPendingAction(saveKey);
          setButtonLoading(saveBtn, false);
          state.editingRule = null;
          setWorkspaceFlash('Rule added.', 'success');
          return loadSettings();
        })
        .catch(function (err) {
          endPendingAction(saveKey);
          setButtonLoading(saveBtn, false);
          handleRequestFailure(err);
          setWorkspaceFlash(errorMessageForUser(err, 'Failed to add rule.'), 'error');
        });
    }
  };

  window.deleteWatchlistRule = function (ruleId) {
    var ruleRecord = findRuleRecord(ruleId);
    if (!ruleRecord) return;

    if (state.editingRule && state.editingRule.ruleId === ruleId) {
      state.editingRule = null;
    }

    var pending = {
      section: ruleRecord.section,
      entryId: ruleRecord.entryId,
      ruleId: ruleId,
      originalIndex: ruleRecord.ruleIndex,
      snapshot: cloneData(ruleRecord.rule),
      restoring: false,
      isFading: false,
      deleteFailed: false,
      deletePromise: null
    };
    state.pendingDeletes.rules[ruleId] = pending;
    schedulePendingDelete(pending, function () {
      expirePendingRuleDelete(ruleId);
    });
    renderWatchlistAccordion();

    pending.deletePromise = fetch('/api/watchlist/rules/' + encodeURIComponent(ruleId), {
      method: 'DELETE',
      headers: authHeaders()
    })
      .then(function (response) {
        return ensureOkResponse(response, 'Failed to delete rule.');
      })
      .then(function () {
        if (!pending.restoring) {
          setWorkspaceFlash('Rule deleted. Undo available for 5 seconds.', 'success');
          return loadSettings();
        }
        return null;
      })
      .catch(function (err) {
        pending.deleteFailed = true;
        clearPendingRuleDelete(ruleId);
        renderWatchlistAccordion();
        handleRequestFailure(err);
        setWorkspaceFlash(errorMessageForUser(err, 'Failed to delete rule.'), 'error');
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
    var undoRuleKey = actionKey('undo-delete-rule', ruleId);
    beginPendingAction(undoRuleKey, 'Restoring rule...');
    renderWatchlistAccordion();

    Promise.resolve(pending.deletePromise)
      .then(function () {
        if (pending.deleteFailed) {
          return { skipped: true };
        }
        return fetch('/api/watchlist/' + encodeURIComponent(section) + '/' + encodeURIComponent(entryId) + '/rules', {
          method: 'POST',
          headers: jsonHeaders(),
          body: JSON.stringify(body)
        })
          .then(function (response) {
            return ensureOkResponse(response, 'Failed to restore rule.');
          })
          .then(function (response) {
            return response.json();
          })
          .then(function (createdRule) {
            restoredRuleID = (createdRule && createdRule.id) || '';
            if (!restoredRuleID) throw new Error('restore-rule-id');
            return createdRule;
          });
      })
      .then(function (result) {
        if (result && result.skipped) return result;
        var entryRecord = findEntryRecord(section, entryId);
        if (!entryRecord) throw new Error('restore-rule-entry');

        var ruleIDs = [];
        var rules = entryRecord.entry.rules || [];
        for (var i = 0; i < rules.length; i++) {
          if (rules[i].id !== restoredRuleID && rules[i].id !== ruleId) {
            ruleIDs.push(rules[i].id);
          }
        }

        var insertIndex = pending.originalIndex;
        if (insertIndex < 0) insertIndex = 0;
        if (insertIndex > ruleIDs.length) insertIndex = ruleIDs.length;
        ruleIDs.splice(insertIndex, 0, restoredRuleID);

        var reorderPromise = ruleIDs.length > 1
          ? fetch('/api/watchlist/' + encodeURIComponent(section) + '/' + encodeURIComponent(entryId) + '/rules/reorder', {
              method: 'PUT',
              headers: jsonHeaders(),
              body: JSON.stringify({ rule_ids: ruleIDs })
            }).then(function (response) {
              return ensureOkResponse(response, 'Failed to restore rule order.');
            })
          : Promise.resolve();

        return reorderPromise.then(function () {
          return loadSettings();
        });
      })
      .then(function (result) {
        endPendingAction(undoRuleKey);
        if (result && result.skipped) return;
        clearPendingRuleDelete(ruleId);
        renderWatchlistAccordion();
        setWorkspaceFlash('Rule restored.', 'success');
      })
      .catch(function (err) {
        endPendingAction(undoRuleKey);
        pending.restoring = false;
        schedulePendingDelete(pending, function () {
          expirePendingRuleDelete(ruleId);
        });
        handleRequestFailure(err);
        loadSettings()
          .catch(function () {})
          .then(function () {
            renderWatchlistAccordion();
            setWorkspaceFlash(errorMessageForUser(err, 'Failed to restore rule.'), 'error');
          });
      });
  };

  // ── Rule drag-and-drop reordering ──

  var dragState = { ruleId: null, section: null, entryId: null, overCard: null };

  document.getElementById('wl-accordion').addEventListener('dragstart', function (e) {
    var card = e.target.closest('.wl-rule-card');
    if (!card) return;
    dragState.ruleId = card.dataset.ruleId;
    var panel = card.closest('.wl-rules-panel');
    dragState.section = panel.dataset.section;
    dragState.entryId = panel.dataset.entryId;
    dragState.overCard = null;
    card.classList.add('wl-rule-dragging');
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('text/plain', card.dataset.ruleId);
  });

  document.getElementById('wl-accordion').addEventListener('dragend', function (e) {
    var card = e.target.closest('.wl-rule-card');
    if (card) card.classList.remove('wl-rule-dragging');
    if (dragState.overCard) {
      dragState.overCard.classList.remove('wl-rule-drag-over');
    }
    dragState = { ruleId: null, section: null, entryId: null, overCard: null };
  });

  document.getElementById('wl-accordion').addEventListener('dragover', function (e) {
    var card = e.target.closest('.wl-rule-card');
    if (!card || !dragState.ruleId || card.dataset.ruleId === dragState.ruleId) return;
    var panel = card.closest('.wl-rules-panel');
    if (panel.dataset.entryId !== dragState.entryId) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = 'move';

    if (card !== dragState.overCard) {
      if (dragState.overCard) {
        dragState.overCard.classList.remove('wl-rule-drag-over');
      }
      card.classList.add('wl-rule-drag-over');
      dragState.overCard = card;
    }
  });

  document.getElementById('wl-accordion').addEventListener('drop', function (e) {
    e.preventDefault();
    if (dragState.overCard) {
      dragState.overCard.classList.remove('wl-rule-drag-over');
      dragState.overCard = null;
    }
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
    var reorderKey = actionKey('reorder-rules', entryId);
    beginPendingAction(reorderKey, 'Reordering rules...');
    fetch('/api/watchlist/' + encodeURIComponent(section) + '/' + encodeURIComponent(entryId) + '/rules/reorder', {
      method: 'PUT',
      headers: jsonHeaders(),
      body: JSON.stringify({ rule_ids: ruleIds })
    })
      .then(function (response) {
        return ensureOkResponse(response, 'Failed to reorder rules.');
      })
      .then(function () {
        endPendingAction(reorderKey);
        return loadSettings();
      })
      .catch(function (err) {
        endPendingAction(reorderKey);
        handleRequestFailure(err);
        setWorkspaceFlash(errorMessageForUser(err, 'Failed to reorder rules.'), 'error');
      });
  });

  // ── Search and filter ──

  var searchInput = document.getElementById('wl-search');
  if (searchInput) {
    var onWatchlistSearch = debounce(function () {
      state.searchQuery = searchInput.value;
      renderWatchlistAccordion();
    }, SEARCH_DEBOUNCE_MS);
    searchInput.addEventListener('input', onWatchlistSearch);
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
    var onLiveSearch = debounce(function () {
      state.liveSearchQuery = liveSearchInput.value;
      renderLiveLog(true);
    }, SEARCH_DEBOUNCE_MS);
    liveSearchInput.addEventListener('input', onLiveSearch);
  }

  var liveDecisionFilter = document.getElementById('live-filter-decision');
  if (liveDecisionFilter) {
    liveDecisionFilter.addEventListener('change', function () {
      state.liveDecisionFilter = liveDecisionFilter.value;
      renderLiveLog(true);
    });
  }

  // ── Audit search listeners ──

  var onAuditSearch = debounce(function () {
    state.auditVisibleLimit = AUDIT_PAGE_SIZE;
    renderAuditTable();
  }, SEARCH_DEBOUNCE_MS);
  document.getElementById('audit-search').addEventListener('input', onAuditSearch);
  document.getElementById('audit-filter-decision').addEventListener('change', function () {
    state.auditVisibleLimit = AUDIT_PAGE_SIZE;
    renderAuditTable();
  });

  var taintHistoryDetails = document.getElementById('taint-history-details');
  if (taintHistoryDetails) {
    taintHistoryDetails.addEventListener('toggle', function () {
      if (taintHistoryDetails.open && state.activeMode === 'taint') {
        renderTaintHistory();
      }
    });
  }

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
    var saveKey = 'save-raw-watchlist';
    if (isActionPending(saveKey)) return;
    var saveBtn = document.getElementById('btn-save-watchlist');
    beginPendingAction(saveKey, 'Saving watchlist...');
    setButtonLoading(saveBtn, true);
    setWatchlistStatus('Saving watchlist...', 'pending');

    fetch('/api/settings', {
      method: 'PUT',
      headers: jsonHeaders(),
      body: JSON.stringify({ watchlist_text: document.getElementById('watchlist-input').value })
    })
      .then(function (response) {
        return ensureOkResponse(response, 'Failed to save watchlist.');
      })
      .then(function (response) {
        return response.json();
      })
      .then(function (data) {
        endPendingAction(saveKey);
        setButtonLoading(saveBtn, false);
        state.watchlist = data && data.watchlist ? data.watchlist : state.watchlist;
        state.watchlistText = (data && data.watchlist_text) || document.getElementById('watchlist-input').value;
        state.watchlistDraft = state.watchlistText;
        state.watchlistDirty = false;
        document.getElementById('watchlist-input').value = state.watchlistText;
        rulesVersion += 1;
        pruneExpandedEntries();
        setWatchlistStatus('Watchlist saved and reloaded', 'success');
        setWorkspaceFlash('Watchlist updated.', 'success');
        if (state.activeMode === 'policies') renderWatchlistAccordion();
        renderLiveLog();
        renderAuditTable();
      })
      .catch(function (err) {
        endPendingAction(saveKey);
        setButtonLoading(saveBtn, false);
        handleRequestFailure(err);
        setWatchlistStatus(errorMessageForUser(err, 'Failed to save watchlist'), 'error');
      });
  });

  var enforcementToggle = document.getElementById('enforcement-toggle');
  if (enforcementToggle) {
    enforcementToggle.addEventListener('click', toggleEnforcementPaused);
  }

  var clearAllTaintsBtn = document.getElementById('btn-clear-all-taints');
  if (clearAllTaintsBtn) {
    clearAllTaintsBtn.addEventListener('click', function () {
      window.clearAllTaints();
    });
  }

  // ── Delegated action handlers (CSP-safe, no inline onclick/onchange) ──

  var appShell = document.getElementById('app-shell');
  if (appShell) {
    appShell.addEventListener('click', function (evt) {
      var target = evt.target && evt.target.closest ? evt.target.closest('[data-action]') : null;
      if (!target) return;

      var action = target.getAttribute('data-action');
      switch (action) {
        case 'allow-event':
          window.allowEventPolicy(target.getAttribute('data-id') || '');
          break;
        case 'deny-event':
          window.denyEventPolicy(target.getAttribute('data-id') || '');
          break;
        case 'ack-event':
          window.ackEvent(target.getAttribute('data-id') || '');
          break;
        case 'mute-event':
          window.muteEventAlert(target.getAttribute('data-id') || '');
          break;
        case 'unsilence-muted':
          window.unsilenceMutedAlert(target.getAttribute('data-id') || '');
          break;
        case 'trust-event':
          window.trustEventPolicy(target.getAttribute('data-event-id') || '');
          break;
        case 'untaint-process':
          window.untaintProcess(target.getAttribute('data-taint-pid') || '');
          break;
        case 'remove-derived-file':
          window.removeDerivedFile(target.getAttribute('data-file-path') || '');
          break;
        case 'jump-matching-rule':
          window.jumpToMatchingRuleForSelectedEvent();
          break;
        case 'select-live-event':
          window.selectLiveEvent(target.getAttribute('data-event-id') || '');
          break;
        case 'focus-audit-event':
          window.focusAuditEvent(target.getAttribute('data-event-id') || '');
          break;
        case 'audit-load-more':
          state.auditVisibleLimit += AUDIT_PAGE_SIZE;
          renderAuditTable();
          break;
        case 'toggle-section':
          window.toggleWatchlistSection(target);
          break;
        case 'begin-add-entry':
          window.beginAddEntry(target.getAttribute('data-section') || '');
          break;
        case 'submit-add-entry':
          window.submitAddEntry(target.getAttribute('data-section') || '');
          break;
        case 'cancel-add-entry':
          window.cancelAddEntry();
          break;
        case 'toggle-entry':
          window.toggleWatchlistEntry(target.getAttribute('data-entry-id') || '');
          break;
        case 'delete-entry':
          window.deleteWatchlistEntry(target.getAttribute('data-section') || '', target.getAttribute('data-entry-id') || '');
          break;
        case 'undo-delete-entry':
          window.undoDeleteWatchlistEntry(target.getAttribute('data-entry-id') || '');
          break;
        case 'add-rule':
          window.addWatchlistRule(target.getAttribute('data-section') || '', target.getAttribute('data-entry-id') || '');
          break;
        case 'edit-rule':
          window.editWatchlistRule(
            target.getAttribute('data-section') || '',
            target.getAttribute('data-entry-id') || '',
            target.getAttribute('data-rule-id') || ''
          );
          break;
        case 'delete-rule':
          window.deleteWatchlistRule(target.getAttribute('data-rule-id') || '');
          break;
        case 'undo-delete-rule':
          window.undoDeleteWatchlistRule(target.getAttribute('data-rule-id') || '');
          break;
        case 'save-rule-editor':
          window.saveRuleEditor();
          break;
        case 'cancel-rule-editor':
          window.cancelRuleEditor();
          break;
      }
    });

    appShell.addEventListener('change', function (evt) {
      var target = evt.target && evt.target.closest ? evt.target.closest('[data-change-action]') : null;
      if (!target) return;
      if (target.getAttribute('data-change-action') === 'sync-rule-no-taint') {
        window.syncRuleEditorNoTaint();
      }
    });
  }

  // ── Init ──

  setConsoleMode(state.consoleMode);
  applyHashMode();

  if (!TOKEN) {
    setBackendState('unauthorized', 'No NARC auth token was provided. Open the UI with the current #token=... URL from `narc start` or run `./narc ui`.');
  } else {
    loadInitialData();
    connectWS();
  }

})();
