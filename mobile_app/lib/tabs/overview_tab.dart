import 'package:flutter/material.dart';
import '../theme/noc_theme.dart';

class HostCatalogEntry {
  const HostCatalogEntry({
    required this.ip,
    required this.name,
    required this.role,
    required this.defaultProtected,
  });

  final String ip;
  final String name;
  final String role;
  final bool defaultProtected;
}

const List<HostCatalogEntry> kManagedHosts = [
  HostCatalogEntry(
    ip: '10.10.10.1',
    name: 'Ryu SDN Controller',
    role: 'OpenFlow 1.3 Control Plane',
    defaultProtected: true,
  ),
  HostCatalogEntry(
    ip: '10.0.0.1',
    name: 'Web Server h1',
    role: 'Primary HTTP Service',
    defaultProtected: true,
  ),
  HostCatalogEntry(
    ip: '10.0.0.4',
    name: 'Database h4',
    role: 'Primary Storage & iperf3 Server',
    defaultProtected: true,
  ),
  HostCatalogEntry(
    ip: '10.0.0.2',
    name: 'Office Client h2',
    role: 'Enterprise Workstation',
    defaultProtected: false,
  ),
  HostCatalogEntry(
    ip: '10.0.0.3',
    name: 'Load Host h3',
    role: 'Monitored Segment Host',
    defaultProtected: false,
  ),
  HostCatalogEntry(
    ip: '10.10.10.2',
    name: 'External / Test Node',
    role: 'Kali Test Segment',
    defaultProtected: false,
  ),
  HostCatalogEntry(
    ip: '10.10.10.3',
    name: 'Mint Desktop',
    role: 'Linux Mint Endpoint VM',
    defaultProtected: false,
  ),
];

class OverviewTab extends StatelessWidget {
  const OverviewTab({
    super.key,
    required this.runtimeContext,
    required this.stats,
    required this.firewallRules,
    required this.robustness,
    required this.activeModel,
    required this.availableModels,
    required this.orientationDismissed,
    required this.isBusy,
    required this.onRefresh,
    required this.onToggleOrientation,
    required this.onSelectModel,
    required this.onSimulate,
    required this.onReplayPcaps,
    required this.onApplyRule,
    required this.onUnblockHost,
  });

  final Map<String, dynamic> runtimeContext;
  final Map<String, dynamic> stats;
  final List<dynamic> firewallRules;
  final Map<String, dynamic> robustness;
  final String activeModel;
  final List<String> availableModels;
  final bool orientationDismissed;
  final bool isBusy;
  final Future<void> Function() onRefresh;
  final ValueChanged<bool> onToggleOrientation;
  final ValueChanged<String> onSelectModel;
  final ValueChanged<String> onSimulate;
  final VoidCallback onReplayPcaps;
  final Future<void> Function({
    required String targetIp,
    required String policy,
    int? rateLimitKbps,
    String reason,
  }) onApplyRule;
  final Future<void> Function(String targetIp) onUnblockHost;

  Map<String, Map<String, dynamic>> _ruleByIp() {
    final map = <String, Map<String, dynamic>>{};
    for (final raw in firewallRules) {
      if (raw is Map) {
        final item = Map<String, dynamic>.from(raw);
        final ip = (item['target_ip'] ?? '').toString();
        if (ip.isNotEmpty && !map.containsKey(ip)) {
          map[ip] = item;
        }
      }
    }
    return map;
  }

  void _openHostSheet(
    BuildContext context,
    HostCatalogEntry host,
    Map<String, dynamic>? rule,
    bool isProtected,
  ) {
    final p = NocPalette.of(context);
    final policy = (rule?['policy'] ?? (isProtected ? 'WHITELIST' : 'ONLINE'))
        .toString()
        .toUpperCase();
    final priority = rule?['priority']?.toString() ?? 'Default';
    final reason = (rule?['reason'] ?? host.role).toString();

    PillTone tone = PillTone.neutral;
    if (policy == 'QUARANTINE') tone = PillTone.danger;
    if (policy == 'RATE_LIMIT') tone = PillTone.warning;
    if (policy == 'WHITELIST' || isProtected) tone = PillTone.healthy;

    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (sheetCtx) {
        return SafeArea(
          child: Padding(
            padding: const EdgeInsets.fromLTRB(16, 16, 16, 20),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            host.name,
                            style: TextStyle(
                              fontSize: 16,
                              fontWeight: FontWeight.w700,
                              color: p.textPrimary,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            host.ip,
                            style: NocTypography.mono(
                              context,
                              fontSize: 13,
                              color: p.textMuted,
                            ),
                          ),
                        ],
                      ),
                    ),
                    StatusPill(
                      label: isProtected ? 'LOCKED' : policy,
                      tone: tone,
                      icon: isProtected ? Icons.lock_outlined : null,
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: p.subtle,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: p.border),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        'Role / Policy Reason',
                        style: TextStyle(fontSize: 11, color: p.textMuted),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        reason,
                        style: TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                          color: p.textPrimary,
                        ),
                      ),
                      const SizedBox(height: 6),
                      Text(
                        'OpenFlow Priority: $priority',
                        style: NocTypography.mono(
                          context,
                          fontSize: 11.5,
                          color: p.textSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
                if (isProtected) ...[
                  const SizedBox(height: 12),
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: p.healthyBg,
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: p.healthyBorder),
                    ),
                    child: Row(
                      children: [
                        Icon(Icons.lock_outlined, size: 16, color: p.healthyText),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            'Protected system infrastructure (is_protected=true). Blocking and deletion are disabled.',
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w500,
                              color: p.healthyText,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ] else ...[
                  const SizedBox(height: 14),
                  Row(
                    children: [
                      Expanded(
                        child: OutlinedButton.icon(
                          style: OutlinedButton.styleFrom(
                            foregroundColor: p.dangerText,
                            side: BorderSide(color: p.dangerBorder),
                            backgroundColor: p.dangerBg,
                          ),
                          icon: const Icon(Icons.block_outlined, size: 16),
                          label: const Text('Quarantine'),
                          onPressed: () {
                            Navigator.pop(sheetCtx);
                            onApplyRule(
                              targetIp: host.ip,
                              policy: 'QUARANTINE',
                              reason: 'Manual Quarantine from Mobile Hosts Grid',
                            );
                          },
                        ),
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: OutlinedButton.icon(
                          style: OutlinedButton.styleFrom(
                            foregroundColor: p.warningText,
                            side: BorderSide(color: p.warningBorder),
                            backgroundColor: p.warningBg,
                          ),
                          icon: const Icon(Icons.speed_outlined, size: 16),
                          label: const Text('Rate-Limit'),
                          onPressed: () {
                            Navigator.pop(sheetCtx);
                            onApplyRule(
                              targetIp: host.ip,
                              policy: 'RATE_LIMIT',
                              rateLimitKbps: 512,
                              reason: 'Manual 512 kbps Policing from Mobile',
                            );
                          },
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  Row(
                    children: [
                      Expanded(
                        child: OutlinedButton.icon(
                          style: OutlinedButton.styleFrom(
                            foregroundColor: p.healthyText,
                            side: BorderSide(color: p.healthyBorder),
                            backgroundColor: p.healthyBg,
                          ),
                          icon: const Icon(Icons.verified_user_outlined, size: 16),
                          label: const Text('Whitelist'),
                          onPressed: () {
                            Navigator.pop(sheetCtx);
                            onApplyRule(
                              targetIp: host.ip,
                              policy: 'WHITELIST',
                              reason: 'Manual Whitelist from Mobile',
                            );
                          },
                        ),
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: OutlinedButton.icon(
                          icon: const Icon(Icons.lock_open_outlined, size: 16),
                          label: const Text('Unblock'),
                          onPressed: rule == null
                              ? null
                              : () {
                                  Navigator.pop(sheetCtx);
                                  onUnblockHost(host.ip);
                                },
                        ),
                      ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        );
      },
    );
  }

  @override
  Widget build(BuildContext context) {
    final p = NocPalette.of(context);
    final rulesByIp = _ruleByIp();
    final protectedSet = Set<String>.from(
      ((runtimeContext['protected_hosts'] as List?) ?? const []).map((e) => e.toString()),
    );

    final activeQuarantines = runtimeContext['active_quarantines'] ?? 0;
    final activeRateLimits = runtimeContext['active_rate_limits'] ?? 0;
    final totalFlows = runtimeContext['total_flows'] ?? stats['total_events'] ?? 0;
    final avgLatency = stats['avg_latency_ms'] ?? '--';
    final passRate = robustness['pass_rate_pct'] ?? 100.0;
    final throughput = robustness['max_throughput_flows_per_sec'] ?? 0;
    final storageMode = (runtimeContext['storage_mode'] ?? 'local_sqlite').toString();

    return RefreshIndicator(
      onRefresh: onRefresh,
      child: ListView(
        padding: const EdgeInsets.all(14),
        children: [
          if (!orientationDismissed)
            _QuickOrientationCard(onDismiss: () => onToggleOrientation(true))
          else
            Align(
              alignment: Alignment.centerLeft,
              child: TextButton.icon(
                onPressed: () => onToggleOrientation(false),
                icon: const Icon(Icons.help_outline, size: 16),
                label: const Text('Show Quick Orientation'),
              ),
            ),
          const SizedBox(height: 12),
          Row(
            children: [
              Expanded(
                child: _KpiCard(
                  label: 'Active Quarantines',
                  value: '$activeQuarantines',
                  subtitle: '$activeRateLimits rate-limited',
                  icon: Icons.shield_outlined,
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: _KpiCard(
                  label: 'Total Saved Flows',
                  value: '$totalFlows',
                  subtitle: storageMode == 'supabase_cloud' ? 'Supabase Cloud' : 'Local SQLite',
                  icon: Icons.analytics_outlined,
                ),
              ),
            ],
          ),
          const SizedBox(height: 10),
          Row(
            children: [
              Expanded(
                child: _KpiCard(
                  label: 'Inference Latency',
                  value: '$avgLatency ms',
                  subtitle: activeModel.split(' ').first,
                  icon: Icons.timer_outlined,
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: _KpiCard(
                  label: 'Robustness Score',
                  value: '$passRate%',
                  subtitle: throughput > 0 ? '$throughput flows/s' : '9-scenario verified',
                  icon: Icons.verified_outlined,
                ),
              ),
            ],
          ),
          const SizedBox(height: 14),
          NocCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const NocSectionHeader(
                  title: 'Monitored & Protected Hosts',
                  subtitle: 'Tap any endpoint to inspect status or enforce manual policies',
                ),
                const SizedBox(height: 12),
                LayoutBuilder(
                  builder: (context, constraints) {
                    final crossCount = constraints.maxWidth > 540 ? 3 : 2;
                    return GridView.builder(
                      itemCount: kManagedHosts.length,
                      shrinkWrap: true,
                      physics: const NeverScrollableScrollPhysics(),
                      gridDelegate: SliverGridDelegateWithFixedCrossAxisCount(
                        crossAxisCount: crossCount,
                        crossAxisSpacing: 8,
                        mainAxisSpacing: 8,
                        mainAxisExtent: 86,
                      ),
                      itemBuilder: (ctx, idx) {
                        final host = kManagedHosts[idx];
                        final rule = rulesByIp[host.ip];
                        final isProt = host.defaultProtected ||
                            protectedSet.contains(host.ip) ||
                            (rule?['is_protected'] == true);
                        final policy = (rule?['policy'] ?? (isProt ? 'LOCKED' : 'ONLINE'))
                            .toString()
                            .toUpperCase();

                        PillTone tone = PillTone.neutral;
                        Color borderColor = p.border;
                        if (policy == 'QUARANTINE') {
                          tone = PillTone.danger;
                          borderColor = p.dangerBorder;
                        } else if (policy == 'RATE_LIMIT') {
                          tone = PillTone.warning;
                          borderColor = p.warningBorder;
                        } else if (policy == 'WHITELIST' || isProt) {
                          tone = PillTone.healthy;
                          borderColor = p.healthyBorder;
                        }

                        return Material(
                          color: p.subtle,
                          shape: RoundedRectangleBorder(
                            borderRadius: BorderRadius.circular(10),
                            side: BorderSide(color: borderColor, width: 1),
                          ),
                          clipBehavior: Clip.antiAlias,
                          child: InkWell(
                            onTap: () => _openHostSheet(context, host, rule, isProt),
                            child: Padding(
                              padding: const EdgeInsets.all(10),
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                                children: [
                                  Row(
                                    children: [
                                      Expanded(
                                        child: Text(
                                          host.name,
                                          maxLines: 1,
                                          overflow: TextOverflow.ellipsis,
                                          style: TextStyle(
                                            fontSize: 12,
                                            fontWeight: FontWeight.w600,
                                            color: p.textPrimary,
                                          ),
                                        ),
                                      ),
                                      if (isProt)
                                        Icon(Icons.lock_outlined, size: 13, color: p.healthyText),
                                    ],
                                  ),
                                  Text(
                                    host.ip,
                                    style: NocTypography.mono(
                                      context,
                                      fontSize: 11,
                                      color: p.textMuted,
                                    ),
                                  ),
                                  StatusPill(
                                    label: isProt ? 'PROTECTED' : policy,
                                    tone: tone,
                                  ),
                                ],
                              ),
                            ),
                          ),
                        );
                      },
                    );
                  },
                ),
              ],
            ),
          ),
          const SizedBox(height: 14),
          NocCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const NocSectionHeader(
                  title: 'Traffic Test Bench',
                  subtitle: 'Safe Simulated Traffic for AI detection and containment',
                  trailing: StatusPill(
                    label: 'Safe Simulated Traffic',
                    tone: PillTone.accent,
                  ),
                ),
                const SizedBox(height: 12),
                DropdownButtonFormField<String>(
                  initialValue: availableModels.contains(activeModel)
                      ? activeModel
                      : availableModels.first,
                  isExpanded: true,
                  decoration: const InputDecoration(labelText: 'Active AI Detection Engine'),
                  items: availableModels
                      .map((m) => DropdownMenuItem(
                            value: m,
                            child: Text(m, style: const TextStyle(fontSize: 12.5)),
                          ))
                      .toList(),
                  onChanged: (val) {
                    if (val != null) onSelectModel(val);
                  },
                ),
                const SizedBox(height: 14),
                Text(
                  'BENIGN TRAFFIC (EXPECTED: ALLOW)',
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w700,
                    letterSpacing: 0.4,
                    color: p.healthyText,
                  ),
                ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    _ScenarioChip(
                      title: 'Normal Web Browsing',
                      subtitle: 'h2 Baseline',
                      isThreat: false,
                      onPressed: isBusy ? null : () => onSimulate('benign'),
                    ),
                    _ScenarioChip(
                      title: 'Desktop Office Session',
                      subtitle: 'Mint VM',
                      isThreat: false,
                      onPressed: isBusy ? null : () => onSimulate('mint_benign'),
                    ),
                    _ScenarioChip(
                      title: 'Large File Transfer',
                      subtitle: 'iperf3 Burst',
                      isThreat: false,
                      onPressed: isBusy ? null : () => onSimulate('high_vol'),
                    ),
                  ],
                ),
                const SizedBox(height: 14),
                Text(
                  'SIMULATED THREATS (EXPECTED: AUTO-DEFENSE)',
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w700,
                    letterSpacing: 0.4,
                    color: p.dangerText,
                  ),
                ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    _ScenarioChip(
                      title: 'Slow Port Probe',
                      subtitle: 'Stealth Scan',
                      isThreat: true,
                      onPressed: isBusy ? null : () => onSimulate('stealth_scan'),
                    ),
                    _ScenarioChip(
                      title: 'Fast Port Sweep',
                      subtitle: 'Nmap Scan',
                      isThreat: true,
                      onPressed: isBusy ? null : () => onSimulate('port_scan'),
                    ),
                    _ScenarioChip(
                      title: 'Connection Flood',
                      subtitle: 'TCP SYN Flood',
                      isThreat: true,
                      onPressed: isBusy ? null : () => onSimulate('syn_flood'),
                    ),
                    _ScenarioChip(
                      title: 'Bandwidth Flood',
                      subtitle: 'UDP Flood',
                      isThreat: true,
                      onPressed: isBusy ? null : () => onSimulate('udp_flood'),
                    ),
                    _ScenarioChip(
                      title: 'Multi-Vector Attack',
                      subtitle: 'Kali Host',
                      isThreat: true,
                      onPressed: isBusy ? null : () => onSimulate('kali_attack'),
                    ),
                  ],
                ),
                const SizedBox(height: 14),
                SizedBox(
                  width: double.infinity,
                  child: ElevatedButton.icon(
                    onPressed: isBusy ? null : onReplayPcaps,
                    icon: const Icon(Icons.play_arrow_outlined, size: 18),
                    label: const Text('Replay 4 Lab Captures (.pcap)'),
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _QuickOrientationCard extends StatelessWidget {
  const _QuickOrientationCard({required this.onDismiss});

  final VoidCallback onDismiss;

  @override
  Widget build(BuildContext context) {
    final p = NocPalette.of(context);
    return NocCard(
      borderColor: p.accentBorder,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(Icons.info_outlined, size: 17, color: p.accent),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  'Quick Orientation',
                  style: TextStyle(
                    fontSize: 13.5,
                    fontWeight: FontWeight.w700,
                    color: p.textPrimary,
                  ),
                ),
              ),
              TextButton(
                onPressed: onDismiss,
                style: TextButton.styleFrom(
                  visualDensity: VisualDensity.compact,
                  padding: const EdgeInsets.symmetric(horizontal: 8),
                ),
                child: const Text('Dismiss'),
              ),
            ],
          ),
          const SizedBox(height: 6),
          Text(
            'NEST monitors network flows in real time with a 5-model AI ensemble to detect port scans and floods and isolate threats automatically. '
            'Safe Sandbox Mode only simulates lab packets and never touches your personal device or Wi-Fi.',
            style: TextStyle(fontSize: 12.5, color: p.textSecondary, height: 1.45),
          ),
        ],
      ),
    );
  }
}

class _KpiCard extends StatelessWidget {
  const _KpiCard({
    required this.label,
    required this.value,
    required this.subtitle,
    required this.icon,
  });

  final String label;
  final String value;
  final String subtitle;
  final IconData icon;

  @override
  Widget build(BuildContext context) {
    final p = NocPalette.of(context);
    return NocCard(
      padding: const EdgeInsets.all(12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Expanded(
                child: Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(fontSize: 11.5, color: p.textMuted, fontWeight: FontWeight.w500),
                ),
              ),
              Icon(icon, size: 15, color: p.textMuted),
            ],
          ),
          const SizedBox(height: 6),
          Text(
            value,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: NocTypography.mono(
              context,
              fontSize: 20,
              fontWeight: FontWeight.w700,
              color: p.textPrimary,
            ),
          ),
          const SizedBox(height: 3),
          Text(
            subtitle,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(fontSize: 11, color: p.textMuted),
          ),
        ],
      ),
    );
  }
}

class _ScenarioChip extends StatelessWidget {
  const _ScenarioChip({
    required this.title,
    required this.subtitle,
    required this.isThreat,
    required this.onPressed,
  });

  final String title;
  final String subtitle;
  final bool isThreat;
  final VoidCallback? onPressed;

  @override
  Widget build(BuildContext context) {
    final p = NocPalette.of(context);
    return OutlinedButton(
      onPressed: onPressed,
      style: OutlinedButton.styleFrom(
        backgroundColor: p.subtle,
        side: BorderSide(color: isThreat ? p.dangerBorder : p.borderStrong),
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        children: [
          Text(
            title,
            style: TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w600,
              color: p.textPrimary,
            ),
          ),
          Text(
            subtitle,
            style: NocTypography.mono(context, fontSize: 10.5, color: p.textMuted),
          ),
        ],
      ),
    );
  }
}
