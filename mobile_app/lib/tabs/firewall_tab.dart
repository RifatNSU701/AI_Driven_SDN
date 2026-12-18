import 'package:flutter/material.dart';
import '../theme/noc_theme.dart';

class FirewallTab extends StatefulWidget {
  const FirewallTab({
    super.key,
    required this.firewallRules,
    required this.onRefresh,
    required this.onApplyRule,
    required this.onDeleteRule,
  });

  final List<dynamic> firewallRules;
  final Future<void> Function() onRefresh;
  final Future<void> Function({
    required String targetIp,
    required String policy,
    int? rateLimitKbps,
    String reason,
  }) onApplyRule;
  final Future<void> Function(String targetIp) onDeleteRule;

  @override
  State<FirewallTab> createState() => _FirewallTabState();
}

class _FirewallTabState extends State<FirewallTab> {
  final TextEditingController _ipCtrl = TextEditingController(text: '10.0.0.3');
  final TextEditingController _rateCtrl = TextEditingController(text: '512');
  final TextEditingController _reasonCtrl = TextEditingController(text: 'Mobile SOC OpenFlow Policy');
  String _selectedPolicy = 'QUARANTINE';

  @override
  void dispose() {
    _ipCtrl.dispose();
    _rateCtrl.dispose();
    _reasonCtrl.dispose();
    super.dispose();
  }

  PillTone _policyTone(String policy) {
    switch (policy.toUpperCase()) {
      case 'QUARANTINE':
        return PillTone.danger;
      case 'RATE_LIMIT':
        return PillTone.warning;
      case 'WHITELIST':
        return PillTone.healthy;
      default:
        return PillTone.neutral;
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = NocPalette.of(context);
    final rules = widget.firewallRules
        .whereType<Map>()
        .map((r) => Map<String, dynamic>.from(r))
        .toList();
    final customRules = rules.where((r) => r['is_protected'] != true).toList();
    final protectedRules = rules.where((r) => r['is_protected'] == true).toList();

    return RefreshIndicator(
      onRefresh: widget.onRefresh,
      child: ListView(
        padding: const EdgeInsets.all(14),
        children: [
          // Zone 1: Manual Rule Builder
          NocCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const NocSectionHeader(
                  title: 'Manual Rule Builder',
                  subtitle: 'Enforce persistent Quarantine, Rate-Limit, or Whitelist policies',
                  trailing: StatusPill(label: 'Admin JWT', tone: PillTone.neutral),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _ipCtrl,
                  style: NocTypography.mono(context, fontSize: 13),
                  decoration: const InputDecoration(
                    labelText: 'Target IP Address',
                    hintText: 'e.g. 10.0.0.3',
                  ),
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      flex: 3,
                      child: DropdownButtonFormField<String>(
                        initialValue: _selectedPolicy,
                        isExpanded: true,
                        decoration: const InputDecoration(labelText: 'Action'),
                        items: const [
                          DropdownMenuItem(value: 'QUARANTINE', child: Text('Quarantine')),
                          DropdownMenuItem(value: 'RATE_LIMIT', child: Text('Rate-Limit')),
                          DropdownMenuItem(value: 'WHITELIST', child: Text('Whitelist')),
                        ],
                        onChanged: (val) {
                          setState(() => _selectedPolicy = val ?? 'QUARANTINE');
                        },
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      flex: 2,
                      child: TextField(
                        controller: _rateCtrl,
                        enabled: _selectedPolicy == 'RATE_LIMIT',
                        keyboardType: TextInputType.number,
                        style: NocTypography.mono(context, fontSize: 13),
                        decoration: const InputDecoration(labelText: 'Rate Limit kbps'),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _reasonCtrl,
                  decoration: const InputDecoration(labelText: 'Reason'),
                ),
                const SizedBox(height: 12),
                SizedBox(
                  width: double.infinity,
                  child: ElevatedButton.icon(
                    icon: const Icon(Icons.gavel_outlined, size: 17),
                    label: const Text('Apply Policy'),
                    onPressed: () {
                      widget.onApplyRule(
                        targetIp: _ipCtrl.text.trim(),
                        policy: _selectedPolicy,
                        rateLimitKbps: _selectedPolicy == 'RATE_LIMIT'
                            ? (int.tryParse(_rateCtrl.text.trim()) ?? 512)
                            : null,
                        reason: _reasonCtrl.text.trim(),
                      );
                    },
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 14),

          // Zone 2: Active Custom Rules
          NocCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                NocSectionHeader(
                  title: 'Active Custom Rules',
                  subtitle: 'Automated or manual overrides active on Open vSwitch s1',
                  trailing: StatusPill(
                    label: '${customRules.length} active',
                    tone: customRules.isEmpty ? PillTone.neutral : PillTone.accent,
                  ),
                ),
                const SizedBox(height: 10),
                if (customRules.isEmpty)
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.symmetric(vertical: 20, horizontal: 12),
                    decoration: BoxDecoration(
                      color: p.subtle,
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: p.border),
                    ),
                    child: Text(
                      'No custom firewall overrides active. Threats contained automatically or applied above appear here.',
                      textAlign: TextAlign.center,
                      style: TextStyle(fontSize: 12, color: p.textMuted),
                    ),
                  )
                else
                  ...customRules.map((rule) {
                    final targetIp = (rule['target_ip'] ?? '').toString();
                    final policy = (rule['policy'] ?? 'QUARANTINE').toString().toUpperCase();
                    final rate = rule['rate_limit_kbps'];
                    final rateText = rate != null ? '$rate kbps · ' : '';

                    return Container(
                      margin: const EdgeInsets.only(bottom: 8),
                      padding: const EdgeInsets.all(11),
                      decoration: BoxDecoration(
                        color: p.subtle,
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(color: p.border),
                      ),
                      child: Row(
                        children: [
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Wrap(
                                  spacing: 8,
                                  runSpacing: 4,
                                  crossAxisAlignment: WrapCrossAlignment.center,
                                  children: [
                                    Text(
                                      targetIp,
                                      style: NocTypography.mono(
                                        context,
                                        fontSize: 13.5,
                                        fontWeight: FontWeight.w700,
                                      ),
                                    ),
                                    StatusPill(label: policy, tone: _policyTone(policy)),
                                  ],
                                ),
                                const SizedBox(height: 4),
                                Text(
                                  '${rateText}Priority ${rule['priority'] ?? 100} · ${rule['reason'] ?? ''}',
                                  style: TextStyle(fontSize: 11.5, color: p.textMuted),
                                ),
                              ],
                            ),
                          ),
                          const SizedBox(width: 8),
                          OutlinedButton(
                            onPressed: () => widget.onDeleteRule(targetIp),
                            child: const Text('Unblock / Remove'),
                          ),
                        ],
                      ),
                    );
                  }),
              ],
            ),
          ),
          const SizedBox(height: 14),

          // Zone 3: Protected System Infrastructure
          NocCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const NocSectionHeader(
                  title: 'Protected System Infrastructure',
                  subtitle: 'Core controller and server endpoints locked against accidental blocking or removal',
                  trailing: StatusPill(
                    label: 'System Locked',
                    tone: PillTone.healthy,
                    icon: Icons.lock_outlined,
                  ),
                ),
                const SizedBox(height: 10),
                if (protectedRules.isEmpty)
                  Text(
                    'No protected hosts returned from backend.',
                    style: TextStyle(fontSize: 12, color: p.textMuted),
                  )
                else
                  ...protectedRules.map((rule) {
                    return Container(
                      margin: const EdgeInsets.only(bottom: 8),
                      padding: const EdgeInsets.all(11),
                      decoration: BoxDecoration(
                        color: p.subtle,
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(color: p.healthyBorder),
                      ),
                      child: Row(
                        children: [
                          Icon(Icons.lock_outlined, size: 17, color: p.healthyText),
                          const SizedBox(width: 10),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  (rule['target_ip'] ?? '').toString(),
                                  style: NocTypography.mono(
                                    context,
                                    fontSize: 13,
                                    fontWeight: FontWeight.w700,
                                  ),
                                ),
                                Text(
                                  'Priority ${rule['priority'] ?? 200} · ${rule['reason'] ?? 'Protected'}',
                                  style: TextStyle(fontSize: 11.5, color: p.textMuted),
                                ),
                              ],
                            ),
                          ),
                          const StatusPill(label: 'WHITELIST', tone: PillTone.healthy),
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
