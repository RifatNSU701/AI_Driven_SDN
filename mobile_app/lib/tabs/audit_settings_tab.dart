import 'package:flutter/material.dart';
import '../services/api_client.dart';
import '../theme/noc_theme.dart';

class AuditSettingsTab extends StatefulWidget {
  const AuditSettingsTab({
    super.key,
    required this.apiBase,
    required this.currentUsername,
    required this.currentRole,
    required this.isDarkTheme,
    required this.auditLogs,
    required this.robustness,
    required this.isBusy,
    required this.onRefresh,
    required this.onToggleTheme,
    required this.onUpdateEndpoint,
    required this.onLogin,
    required this.onSignOut,
    required this.onClearAuditLogs,
    required this.onRunRobustness,
  });

  final String apiBase;
  final String? currentUsername;
  final String? currentRole;
  final bool isDarkTheme;
  final List<Map<String, dynamic>> auditLogs;
  final Map<String, dynamic> robustness;
  final bool isBusy;
  final Future<void> Function() onRefresh;
  final ValueChanged<bool> onToggleTheme;
  final Future<void> Function(String url) onUpdateEndpoint;
  final Future<bool> Function({
    required String username,
    required String password,
  }) onLogin;
  final VoidCallback onSignOut;
  final Future<void> Function() onClearAuditLogs;
  final Future<void> Function() onRunRobustness;

  @override
  State<AuditSettingsTab> createState() => _AuditSettingsTabState();
}

class _AuditSettingsTabState extends State<AuditSettingsTab> {
  late final TextEditingController _urlCtrl;
  final TextEditingController _userCtrl = TextEditingController(text: 'admin');
  final TextEditingController _passCtrl = TextEditingController(text: 'Admin@SDN2026');

  @override
  void initState() {
    super.initState();
    _urlCtrl = TextEditingController(text: widget.apiBase);
  }

  @override
  void didUpdateWidget(covariant AuditSettingsTab oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.apiBase != widget.apiBase && _urlCtrl.text != widget.apiBase) {
      _urlCtrl.text = widget.apiBase;
    }
  }

  @override
  void dispose() {
    _urlCtrl.dispose();
    _userCtrl.dispose();
    _passCtrl.dispose();
    super.dispose();
  }

  String _formatTimestamp(dynamic raw) {
    final s = (raw ?? '').toString();
    if (s.isEmpty) return '--';
    final parsed = DateTime.tryParse(s);
    if (parsed == null) return s;
    final local = parsed.toLocal();
    String two(int n) => n.toString().padLeft(2, '0');
    return '${local.year}-${two(local.month)}-${two(local.day)} ${two(local.hour)}:${two(local.minute)}:${two(local.second)}';
  }

  Future<void> _confirmClearAudit(BuildContext context) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogCtx) => AlertDialog(
        title: const Text('Clear Audit Log'),
        content: const Text(
          'Clear existing audit trail records? A fresh entry recording this clear action will be preserved.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogCtx, false),
            child: const Text('Cancel'),
          ),
          ElevatedButton(
            style: ElevatedButton.styleFrom(
              backgroundColor: NocPalette.of(dialogCtx).dangerText,
              foregroundColor: Colors.white,
            ),
            onPressed: () => Navigator.pop(dialogCtx, true),
            child: const Text('Clear Log'),
          ),
        ],
      ),
    );
    if (confirmed == true) {
      await widget.onClearAuditLogs();
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = NocPalette.of(context);
    final isSignedIn = widget.currentUsername != null && widget.currentUsername!.isNotEmpty;
    final roleUpper = (widget.currentRole ?? 'guest').toUpperCase();
    final passRate = widget.robustness['pass_rate_pct'] ?? 100.0;
    final passedCount = widget.robustness['passed_scenarios'] ?? 9;
    final totalCount = widget.robustness['total_scenarios'] ?? 9;
    final throughput = widget.robustness['max_throughput_flows_per_sec'] ?? 0;
    final scenarios = (widget.robustness['scenarios'] as List?) ?? const [];

    return RefreshIndicator(
      onRefresh: widget.onRefresh,
      child: ListView(
        padding: const EdgeInsets.all(14),
        children: [
          // Account & Role Card
          NocCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                NocSectionHeader(
                  title: 'Account & Role Session',
                  subtitle: isSignedIn
                      ? 'Active JWT session for ${widget.currentUsername}'
                      : 'Currently browsing as Guest (read-only for mutations)',
                  trailing: StatusPill(
                    label: isSignedIn ? roleUpper : 'GUEST',
                    tone: roleUpper == 'ADMIN'
                        ? PillTone.accent
                        : (isSignedIn ? PillTone.healthy : PillTone.neutral),
                  ),
                ),
                const SizedBox(height: 12),
                Row(
                  children: [
                    Expanded(
                      child: OutlinedButton(
                        onPressed: () {
                          _userCtrl.text = 'admin';
                          _passCtrl.text = 'Admin@SDN2026';
                        },
                        child: const Text('Fill Admin'),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: OutlinedButton(
                        onPressed: () {
                          _userCtrl.text = 'analyst';
                          _passCtrl.text = 'Analyst@SDN2026';
                        },
                        child: const Text('Fill Analyst'),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _userCtrl,
                  decoration: const InputDecoration(labelText: 'Username'),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _passCtrl,
                  obscureText: true,
                  decoration: const InputDecoration(labelText: 'Password'),
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: ElevatedButton.icon(
                        icon: const Icon(Icons.login_outlined, size: 17),
                        label: Text(isSignedIn ? 'Switch Session' : 'Sign In'),
                        onPressed: () => widget.onLogin(
                          username: _userCtrl.text.trim(),
                          password: _passCtrl.text,
                        ),
                      ),
                    ),
                    if (isSignedIn) ...[
                      const SizedBox(width: 8),
                      OutlinedButton.icon(
                        icon: const Icon(Icons.logout_outlined, size: 16),
                        label: const Text('Sign Out'),
                        onPressed: widget.onSignOut,
                      ),
                    ],
                  ],
                ),
              ],
            ),
          ),
          const SizedBox(height: 14),

          // Server Endpoint & Theme Card
          NocCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const NocSectionHeader(
                  title: 'Server Endpoint & Appearance',
                  subtitle: 'Switch between Vercel cloud backend and local USB controller',
                ),
                const SizedBox(height: 12),
                Row(
                  children: [
                    Expanded(
                      child: OutlinedButton.icon(
                        icon: const Icon(Icons.cloud_outlined, size: 16),
                        label: const Text('Vercel Cloud'),
                        onPressed: () {
                          _urlCtrl.text = NestApiClient.cloudUrl;
                          widget.onUpdateEndpoint(NestApiClient.cloudUrl);
                        },
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: OutlinedButton.icon(
                        icon: const Icon(Icons.usb_outlined, size: 16),
                        label: const Text('Local USB'),
                        onPressed: () {
                          _urlCtrl.text = NestApiClient.localUsbUrl;
                          widget.onUpdateEndpoint(NestApiClient.localUsbUrl);
                        },
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _urlCtrl,
                        style: NocTypography.mono(context, fontSize: 12),
                        decoration: const InputDecoration(labelText: 'Custom Server URL'),
                      ),
                    ),
                    const SizedBox(width: 8),
                    ElevatedButton(
                      onPressed: () => widget.onUpdateEndpoint(_urlCtrl.text.trim()),
                      child: const Text('Apply'),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                const Divider(),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: const Text('Dark Mode', style: TextStyle(fontSize: 13.5, fontWeight: FontWeight.w600)),
                  subtitle: Text(
                    widget.isDarkTheme ? 'Matte slate dark NOC palette' : 'Light Enterprise NOC palette',
                    style: TextStyle(fontSize: 12, color: p.textMuted),
                  ),
                  value: widget.isDarkTheme,
                  onChanged: widget.onToggleTheme,
                ),
              ],
            ),
          ),
          const SizedBox(height: 14),

          // Robustness Benchmark Summary Card
          NocCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                NocSectionHeader(
                  title: 'Robustness & Evasion Verification',
                  subtitle: '$passedCount/$totalCount scenarios passed · $throughput flows/s capacity',
                  trailing: StatusPill(
                    label: '$passRate%',
                    tone: passRate == 100 ? PillTone.healthy : PillTone.warning,
                  ),
                ),
                const SizedBox(height: 10),
                if (scenarios.isNotEmpty)
                  ...scenarios.take(5).map((raw) {
                    final s = raw is Map ? Map<String, dynamic>.from(raw) : <String, dynamic>{};
                    final passed = s['passed'] == true;
                    return Padding(
                      padding: const EdgeInsets.only(bottom: 6),
                      child: Row(
                        children: [
                          Icon(
                            passed ? Icons.check_circle_outline : Icons.error_outline,
                            size: 15,
                            color: passed ? p.healthyText : p.dangerText,
                          ),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              '${s['name'] ?? ''}',
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(fontSize: 12, color: p.textSecondary),
                            ),
                          ),
                          const SizedBox(width: 8),
                          Text(
                            '${s['latency_ms'] ?? '--'} ms',
                            style: NocTypography.mono(context, fontSize: 11, color: p.textMuted),
                          ),
                        ],
                      ),
                    );
                  }),
                const SizedBox(height: 8),
                SizedBox(
                  width: double.infinity,
                  child: OutlinedButton.icon(
                    icon: const Icon(Icons.play_circle_outline, size: 17),
                    label: const Text('Re-Run Verification Suite'),
                    onPressed: widget.isBusy ? null : widget.onRunRobustness,
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 14),

          // Persistent Audit Log
          NocCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                NocSectionHeader(
                  title: 'Persistent Operator Audit Log',
                  subtitle: 'Timestamped record of logins, rules, and deletions',
                  trailing: TextButton.icon(
                    onPressed: () => _confirmClearAudit(context),
                    style: TextButton.styleFrom(
                      foregroundColor: p.dangerText,
                      visualDensity: VisualDensity.compact,
                    ),
                    icon: const Icon(Icons.delete_outline, size: 16),
                    label: const Text('Clear Audit Log'),
                  ),
                ),
                const SizedBox(height: 10),
                if (widget.auditLogs.isEmpty)
                  Text(
                    'No audit events recorded yet.',
                    style: TextStyle(fontSize: 12, color: p.textMuted),
                  )
                else
                  ...widget.auditLogs.take(40).map((item) {
                    final actor = (item['actor'] ?? item['username'] ?? 'system').toString();
                    final role = (item['role'] ?? 'admin').toString().toUpperCase();
                    final action = (item['action'] ?? '').toString();
                    final target = (item['target'] ?? 'system').toString();
                    final details = (item['details'] ?? '').toString();

                    return Container(
                      margin: const EdgeInsets.only(bottom: 8),
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: p.subtle,
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(color: p.border),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              Expanded(
                                child: Text(
                                  action,
                                  style: NocTypography.mono(
                                    context,
                                    fontSize: 12,
                                    fontWeight: FontWeight.w700,
                                  ),
                                ),
                              ),
                              StatusPill(
                                label: '$actor ($role)',
                                tone: role == 'ADMIN' ? PillTone.accent : PillTone.neutral,
                              ),
                            ],
                          ),
                          const SizedBox(height: 4),
                          Text(
                            details,
                            style: TextStyle(fontSize: 12, color: p.textSecondary),
                          ),
                          const SizedBox(height: 4),
                          Row(
                            mainAxisAlignment: MainAxisAlignment.spaceBetween,
                            children: [
                              Text(
                                'Target: $target',
                                style: NocTypography.mono(context, fontSize: 10.5, color: p.textMuted),
                              ),
                              Text(
                                _formatTimestamp(item['timestamp']),
                                style: NocTypography.mono(context, fontSize: 10.5, color: p.textMuted),
                              ),
                            ],
                          ),
                        ],
                      ),
                    );
                  }),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
