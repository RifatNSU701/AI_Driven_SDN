import 'dart:async';

import 'package:flutter/material.dart';

import 'services/api_client.dart';
import 'tabs/audit_settings_tab.dart';
import 'tabs/firewall_tab.dart';
import 'tabs/history_tab.dart';
import 'tabs/overview_tab.dart';
import 'theme/noc_theme.dart';

void main() {
  runApp(const SdnCyberSocApp());
}

class SdnCyberSocApp extends StatefulWidget {
  const SdnCyberSocApp({
    super.key,
    this.enableAutoSync = true,
  });

  final bool enableAutoSync;

  @override
  State<SdnCyberSocApp> createState() => _SdnCyberSocAppState();
}

class _SdnCyberSocAppState extends State<SdnCyberSocApp> {
  bool _isDark = false;
  bool _orientationDismissed = false;
  String _savedApiBase = NestApiClient.cloudUrl;

  @override
  void initState() {
    super.initState();
    if (widget.enableAutoSync) {
      _loadPreferences();
    }
  }

  Future<void> _loadPreferences() async {
    final prefs = await LocalPrefs.load();
    if (!mounted) return;
    setState(() {
      _isDark = prefs['isDark'] == true;
      _orientationDismissed = prefs['orientationDismissed'] == true;
      final savedUrl = prefs['apiBase']?.toString() ?? '';
      if (savedUrl.isNotEmpty) {
        _savedApiBase = savedUrl;
      }
    });
  }

  void _savePreferences() {
    LocalPrefs.save({
      'isDark': _isDark,
      'orientationDismissed': _orientationDismissed,
      'apiBase': _savedApiBase,
    });
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'NEST - AI Network Intrusion Controller',
      debugShowCheckedModeBanner: false,
      theme: buildNocTheme(Brightness.light),
      darkTheme: buildNocTheme(Brightness.dark),
      themeMode: _isDark ? ThemeMode.dark : ThemeMode.light,
      home: MobileSocShell(
        enableAutoSync: widget.enableAutoSync,
        isDarkTheme: _isDark,
        orientationDismissed: _orientationDismissed,
        initialApiBase: _savedApiBase,
        onToggleTheme: (val) {
          setState(() => _isDark = val);
          _savePreferences();
        },
        onToggleOrientation: (dismissed) {
          setState(() => _orientationDismissed = dismissed);
          _savePreferences();
        },
        onPersistApiBase: (url) {
          setState(() => _savedApiBase = url);
          _savePreferences();
        },
      ),
    );
  }
}

class MobileSocShell extends StatefulWidget {
  const MobileSocShell({
    super.key,
    required this.enableAutoSync,
    required this.isDarkTheme,
    required this.orientationDismissed,
    required this.initialApiBase,
    required this.onToggleTheme,
    required this.onToggleOrientation,
    required this.onPersistApiBase,
  });

  final bool enableAutoSync;
  final bool isDarkTheme;
  final bool orientationDismissed;
  final String initialApiBase;
  final ValueChanged<bool> onToggleTheme;
  final ValueChanged<bool> onToggleOrientation;
  final ValueChanged<String> onPersistApiBase;

  @override
  State<MobileSocShell> createState() => _MobileSocShellState();
}

class _MobileSocShellState extends State<MobileSocShell> {
  static const List<String> _defaultModels = [
    'Ensemble Voting (All 5 Models)',
    'Random Forest',
    'Gradient Boosting',
    'Deep Neural Network (MLP)',
    'Isolation Forest',
    'Baseline Threshold',
  ];

  late final NestApiClient _client;
  int _currentTab = 0;
  bool _isConnected = false;
  bool _isBusy = false;
  Timer? _pollTimer;
  Timer? _searchDebounce;

  String? _username;
  String? _userRole;

  Map<String, dynamic> _runtimeContext = {
    'deployment_mode': 'SANDBOX_SIMULATOR',
    'storage_mode': 'local_sqlite',
    'total_flows': 0,
    'active_quarantines': 0,
    'active_rate_limits': 0,
    'protected_hosts': ['10.10.10.1', '10.0.0.1', '10.0.0.4'],
  };
  Map<String, dynamic> _stats = {
    'total_events': 0,
    'quarantines': 0,
    'rate_limits': 0,
    'avg_latency_ms': 0.11,
    'blocked_ips': <dynamic>[],
    'rate_limited_ips': <dynamic>[],
  };
  String _activeModel = 'Ensemble Voting (All 5 Models)';
  List<String> _availableModels = List<String>.from(_defaultModels);
  List<dynamic> _firewallRules = [];
  List<Map<String, dynamic>> _historyFlows = [];
  int _historyTotal = 0;
  String _historyActionFilter = '';
  String _historySearch = '';
  List<Map<String, dynamic>> _auditLogs = [];
  Map<String, dynamic> _robustness = {};

  @override
  void initState() {
    super.initState();
    _client = NestApiClient(baseUrl: widget.initialApiBase);
    if (widget.enableAutoSync) {
      _refreshAll();
      _pollTimer = Timer.periodic(const Duration(seconds: 4), (_) {
        _refreshAll(silent: true);
      });
    }
  }

  @override
  void didUpdateWidget(covariant MobileSocShell oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.initialApiBase != widget.initialApiBase &&
        _client.baseUrl != widget.initialApiBase) {
      _client.baseUrl = widget.initialApiBase;
    }
  }

  @override
  void dispose() {
    _pollTimer?.cancel();
    _searchDebounce?.cancel();
    super.dispose();
  }

  void _showSnack(String message, {bool isError = false, bool showSignInAction = false}) {
    if (!mounted) return;
    final p = NocPalette.of(context);
    final messenger = ScaffoldMessenger.of(context);
    messenger.hideCurrentSnackBar();
    messenger.showSnackBar(
      SnackBar(
        content: Text(
          message,
          style: const TextStyle(color: Colors.white, fontSize: 12.5),
        ),
        backgroundColor: isError ? p.dangerText : p.textPrimary,
        behavior: SnackBarBehavior.floating,
        duration: const Duration(seconds: 4),
        action: showSignInAction
            ? SnackBarAction(
                label: 'Sign In',
                textColor: Colors.white,
                onPressed: () => setState(() => _currentTab = 3),
              )
            : null,
      ),
    );
  }

  void _handleApiError(Object err, String fallbackMessage) {
    if (err is ApiException) {
      if (err.statusCode == 401) {
        setState(() {
          _client.jwtToken = null;
          _username = null;
          _userRole = null;
        });
        _showSnack(
          'Authentication required (401): Sign in as Admin to modify rules or history.',
          isError: true,
          showSignInAction: true,
        );
      } else if (err.statusCode == 403) {
        _showSnack(
          'RBAC 403 Forbidden: Analyst role is read-only for mutations. Sign in as Admin.',
          isError: true,
          showSignInAction: true,
        );
      } else if (err.statusCode == 400) {
        _showSnack(err.message, isError: true);
      } else {
        _showSnack(err.message, isError: true);
      }
    } else {
      _showSnack(fallbackMessage, isError: true);
    }
  }

  Future<void> _refreshAll({bool silent = false}) async {
    try {
      final results = await Future.wait([
        _client.fetchDashboard(),
        _client.fetchHistoryFlows(
          limit: 60,
          offset: 0,
          action: _historyActionFilter,
          search: _historySearch,
        ),
        _client.fetchAuditHistory(limit: 100),
        _client.fetchRobustness(),
      ]);

      if (!mounted) return;
      final dash = results[0];
      final hist = results[1];
      final audit = results[2];
      final rob = results[3];

      final rawModels = (dash['available_models'] as List?)
              ?.map((e) => e.toString())
              .toList() ??
          _defaultModels;

      setState(() {
        _isConnected = true;
        if (dash['runtime_context'] is Map) {
          _runtimeContext = Map<String, dynamic>.from(dash['runtime_context'] as Map);
        }
        if (dash['stats'] is Map) {
          _stats = Map<String, dynamic>.from(dash['stats'] as Map);
        }
        _activeModel = (dash['active_model'] ?? _activeModel).toString();
        _availableModels = rawModels.isNotEmpty ? rawModels : _defaultModels;
        _firewallRules = (dash['firewall_rules'] as List?) ?? _firewallRules;

        _historyFlows = ((hist['flows'] as List?) ?? const [])
            .whereType<Map>()
            .map((e) => Map<String, dynamic>.from(e))
            .toList();
        _historyTotal = int.tryParse('${hist['total'] ?? _historyFlows.length}') ?? _historyFlows.length;

        _auditLogs = ((audit['logs'] as List?) ?? const [])
            .whereType<Map>()
            .map((e) => Map<String, dynamic>.from(e))
            .toList();

        _robustness = rob;
      });
    } catch (_) {
      // Non-destructive: retain cached state when offline or transient failure occurs.
      if (mounted && _isConnected && !silent) {
        _showSnack('Connection delayed. Displaying last synced data.', isError: true);
      }
      if (mounted) {
        setState(() => _isConnected = false);
      }
    }
  }

  Future<void> _fetchHistoryOnly() async {
    try {
      final hist = await _client.fetchHistoryFlows(
        limit: 60,
        offset: 0,
        action: _historyActionFilter,
        search: _historySearch,
      );
      if (!mounted) return;
      setState(() {
        _historyFlows = ((hist['flows'] as List?) ?? const [])
            .whereType<Map>()
            .map((e) => Map<String, dynamic>.from(e))
            .toList();
        _historyTotal = int.tryParse('${hist['total'] ?? _historyFlows.length}') ?? _historyFlows.length;
      });
    } catch (_) {}
  }

  Future<void> _runSimulation(String scenario) async {
    setState(() => _isBusy = true);
    try {
      final res = await _client.simulateScenario(scenario);
      await _refreshAll(silent: true);
      final threat = (res['threat_type'] ?? 'flow').toString().toUpperCase();
      final action = (res['action'] ?? 'allow').toString().toUpperCase();
      _showSnack('Simulated $threat -> $action');
    } catch (e) {
      _handleApiError(e, 'Unable to reach ${_client.baseUrl}');
    } finally {
      if (mounted) setState(() => _isBusy = false);
    }
  }

  Future<void> _replayPcaps() async {
    setState(() => _isBusy = true);
    try {
      final res = await _client.replaySamplePcaps();
      await _refreshAll(silent: true);
      _showSnack('Replayed ${res['files_processed']} .pcap captures (${res['flows_evaluated']} flows).');
    } catch (e) {
      _handleApiError(e, 'Sample .pcap replay failed.');
    } finally {
      if (mounted) setState(() => _isBusy = false);
    }
  }

  Future<void> _selectModel(String modelName) async {
    try {
      await _client.selectModel(modelName);
      await _refreshAll(silent: true);
      _showSnack('Active detection model set to $modelName');
    } catch (e) {
      _handleApiError(e, 'Failed to switch detection model.');
    }
  }

  Future<void> _applyFirewallRule({
    required String targetIp,
    required String policy,
    int? rateLimitKbps,
    String reason = 'Mobile SOC Policy',
  }) async {
    try {
      final res = await _client.upsertFirewallRule(
        targetIp: targetIp,
        policy: policy,
        rateLimitKbps: rateLimitKbps,
        reason: reason,
      );
      await _refreshAll(silent: true);
      final rule = res['rule'] is Map ? res['rule'] as Map : const {};
      _showSnack('Applied ${rule['policy'] ?? policy} on ${rule['target_ip'] ?? targetIp}');
    } catch (e) {
      _handleApiError(e, 'Failed to apply firewall rule.');
    }
  }

  Future<void> _deleteFirewallRule(String targetIp) async {
    try {
      final res = await _client.deleteFirewallRule(targetIp);
      await _refreshAll(silent: true);
      _showSnack('Unblocked $targetIp (${res['removed_count'] ?? 0} rule removed)');
    } catch (e) {
      _handleApiError(e, 'Failed to remove rule for $targetIp.');
    }
  }

  Future<void> _deleteSingleFlow(int flowId) async {
    try {
      await _client.deleteFlow(flowId);
      await _refreshAll(silent: true);
      _showSnack('Deleted flow entry #$flowId');
    } catch (e) {
      _handleApiError(e, 'Failed to delete flow #$flowId.');
    }
  }

  Future<void> _clearFlowHistory() async {
    try {
      final res = await _client.clearFlowHistory();
      await _refreshAll(silent: true);
      _showSnack('Cleared ${res['deleted_count'] ?? 0} flow records.');
    } catch (e) {
      _handleApiError(e, 'Failed to clear flow history.');
    }
  }

  Future<void> _clearAuditHistory() async {
    try {
      await _client.clearAuditHistory();
      await _refreshAll(silent: true);
      _showSnack('Audit log cleared and reset event recorded.');
    } catch (e) {
      _handleApiError(e, 'Failed to clear audit log.');
    }
  }

  Future<void> _runRobustnessSuite() async {
    setState(() => _isBusy = true);
    try {
      final res = await _client.runRobustnessSuite();
      await _refreshAll(silent: true);
      _showSnack('Robustness suite completed (${res['pass_rate_pct']}% pass).');
    } catch (e) {
      _handleApiError(e, 'Failed to run robustness suite.');
    } finally {
      if (mounted) setState(() => _isBusy = false);
    }
  }

  Future<bool> _login({required String username, required String password}) async {
    try {
      final res = await _client.login(username: username, password: password);
      final user = res['user'] is Map ? Map<String, dynamic>.from(res['user'] as Map) : <String, dynamic>{};
      setState(() {
        _client.jwtToken = res['access_token']?.toString();
        _username = user['username']?.toString() ?? username;
        _userRole = user['role']?.toString() ?? 'analyst';
      });
      await _refreshAll(silent: true);
      _showSnack('Signed in as $_username (${(_userRole ?? '').toUpperCase()})');
      return true;
    } catch (e) {
      _handleApiError(e, 'Sign in failed.');
      return false;
    }
  }

  void _signOut() {
    setState(() {
      _client.jwtToken = null;
      _username = null;
      _userRole = null;
    });
    _showSnack('Signed out to Guest session.');
  }

  Future<void> _updateEndpoint(String rawUrl) async {
    final cleaned = rawUrl.trim().replaceAll(RegExp(r'/+$'), '');
    if (cleaned.isEmpty) {
      _showSnack('Enter a valid server URL.', isError: true);
      return;
    }
    _client.baseUrl = cleaned;
    widget.onPersistApiBase(cleaned);
    await _refreshAll();
    _showSnack('Server endpoint set to $cleaned');
  }

  @override
  Widget build(BuildContext context) {
    final p = NocPalette.of(context);
    final activeQuarantines = int.tryParse('${_runtimeContext['active_quarantines'] ?? 0}') ?? 0;
    final activeRateLimits = int.tryParse('${_runtimeContext['active_rate_limits'] ?? 0}') ?? 0;
    final enforcedTotal = activeQuarantines + activeRateLimits;
    final hasThreat = enforcedTotal > 0;

    final storageMode = (_runtimeContext['storage_mode'] ?? 'local_sqlite').toString();
    final deployMode = (_runtimeContext['deployment_mode'] ?? 'SANDBOX_SIMULATOR').toString();
    final protectedSet = Set<String>.from(
      ((_runtimeContext['protected_hosts'] as List?) ?? const ['10.10.10.1', '10.0.0.1', '10.0.0.4'])
          .map((e) => e.toString()),
    );

    final isLiveSwitch = deployMode == 'LIVE_OPENFLOW';
    final isCloud = storageMode == 'supabase_cloud';

    return Scaffold(
      appBar: AppBar(
        toolbarHeight: 74,
        titleSpacing: 14,
        title: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                ClipRRect(
                  borderRadius: BorderRadius.circular(6),
                  child: Image.asset(
                    'assets/nest_logo.png',
                    width: 24,
                    height: 24,
                    fit: BoxFit.cover,
                  ),
                ),
                const SizedBox(width: 8),
                Text(
                  'NEST',
                  style: TextStyle(
                    fontSize: 15,
                    fontWeight: FontWeight.w700,
                    color: p.textPrimary,
                  ),
                ),
                const SizedBox(width: 6),
                Expanded(
                  child: Text(
                    'AI SDN Controller',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w400,
                      color: p.textMuted,
                    ),
                  ),
                ),
                StatusPill(
                  label: hasThreat ? 'Threat Contained ($enforcedTotal)' : 'Network Healthy',
                  tone: hasThreat ? PillTone.danger : PillTone.healthy,
                  showDot: true,
                ),
              ],
            ),
            const SizedBox(height: 6),
            SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              child: Row(
                children: [
                  StatusPill(
                    label: isCloud ? 'Supabase Cloud' : 'Local SQLite',
                    tone: isCloud ? PillTone.accent : PillTone.warning,
                  ),
                  const SizedBox(width: 6),
                  StatusPill(
                    label: isLiveSwitch ? 'Live Switch' : 'Sandbox Demo',
                    tone: isLiveSwitch ? PillTone.healthy : PillTone.neutral,
                  ),
                  const SizedBox(width: 6),
                  StatusPill(
                    label: _isConnected ? 'Synced' : 'Offline Cache',
                    tone: _isConnected ? PillTone.healthy : PillTone.warning,
                  ),
                  if (_isBusy) ...[
                    const SizedBox(width: 8),
                    SizedBox(
                      width: 12,
                      height: 12,
                      child: CircularProgressIndicator(strokeWidth: 2, color: p.accent),
                    ),
                  ],
                ],
              ),
            ),
          ],
        ),
      ),
      body: IndexedStack(
        index: _currentTab,
        children: [
          OverviewTab(
            runtimeContext: _runtimeContext,
            stats: _stats,
            firewallRules: _firewallRules,
            robustness: _robustness,
            activeModel: _activeModel,
            availableModels: _availableModels,
            orientationDismissed: widget.orientationDismissed,
            isBusy: _isBusy,
            onRefresh: () => _refreshAll(),
            onToggleOrientation: widget.onToggleOrientation,
            onSelectModel: _selectModel,
            onSimulate: _runSimulation,
            onReplayPcaps: _replayPcaps,
            onApplyRule: _applyFirewallRule,
            onUnblockHost: _deleteFirewallRule,
          ),
          HistoryTab(
            flows: _historyFlows,
            totalFlows: _historyTotal,
            selectedAction: _historyActionFilter,
            searchQuery: _historySearch,
            protectedHosts: protectedSet,
            onSearchChanged: (query) {
              _historySearch = query;
              _searchDebounce?.cancel();
              _searchDebounce = Timer(const Duration(milliseconds: 220), _fetchHistoryOnly);
            },
            onActionFilterChanged: (action) {
              setState(() => _historyActionFilter = action);
              _fetchHistoryOnly();
            },
            onRefresh: () => _refreshAll(),
            onClearHistory: _clearFlowHistory,
            onDeleteFlow: _deleteSingleFlow,
            onQuarantineHost: (ip) => _applyFirewallRule(
              targetIp: ip,
              policy: 'QUARANTINE',
              reason: 'Manual Quarantine from Mobile History',
            ),
            onUnblockHost: _deleteFirewallRule,
          ),
          FirewallTab(
            firewallRules: _firewallRules,
            onRefresh: () => _refreshAll(),
            onApplyRule: _applyFirewallRule,
            onDeleteRule: _deleteFirewallRule,
          ),
          AuditSettingsTab(
            apiBase: _client.baseUrl,
            currentUsername: _username,
            currentRole: _userRole,
            isDarkTheme: widget.isDarkTheme,
            auditLogs: _auditLogs,
            robustness: _robustness,
            isBusy: _isBusy,
            onRefresh: () => _refreshAll(),
            onToggleTheme: widget.onToggleTheme,
            onUpdateEndpoint: _updateEndpoint,
            onLogin: _login,
            onSignOut: _signOut,
            onClearAuditLogs: _clearAuditHistory,
            onRunRobustness: _runRobustnessSuite,
          ),
        ],
      ),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _currentTab,
        onDestinationSelected: (idx) => setState(() => _currentTab = idx),
        destinations: const [
          NavigationDestination(
            icon: Icon(Icons.dashboard_outlined),
            selectedIcon: Icon(Icons.dashboard),
            label: 'Overview',
          ),
          NavigationDestination(
            icon: Icon(Icons.timeline_outlined),
            label: 'History',
          ),
          NavigationDestination(
            icon: Icon(Icons.shield_outlined),
            selectedIcon: Icon(Icons.shield),
            label: 'Firewall',
          ),
          NavigationDestination(
            icon: Icon(Icons.tune_outlined),
            label: 'Audit & Settings',
          ),
        ],
      ),
    );
  }
}
