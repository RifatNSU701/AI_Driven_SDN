import 'package:flutter/material.dart';
import '../theme/noc_theme.dart';

const Map<String, String> kFeaturePlainDescriptions = {
  'syn_ratio': 'Share of incomplete TCP handshakes; spikes during SYN flood attacks.',
  'unique_dst_ports': 'Distinct destination ports contacted by one host in the window.',
  'pkt_rate': 'Packets transmitted per second across active host flows.',
  'byte_rate': 'Total throughput in bytes per second across the monitoring window.',
  'mean_pkt_size': 'Average packet size; small uniform payloads often indicate probes or floods.',
  'flow_count': 'Concurrent session tuples opened by the source host.',
};

class HistoryTab extends StatefulWidget {
  const HistoryTab({
    super.key,
    required this.flows,
    required this.totalFlows,
    required this.selectedAction,
    required this.searchQuery,
    required this.protectedHosts,
    required this.onSearchChanged,
    required this.onActionFilterChanged,
    required this.onRefresh,
    required this.onClearHistory,
    required this.onDeleteFlow,
    required this.onQuarantineHost,
    required this.onUnblockHost,
  });

  final List<Map<String, dynamic>> flows;
  final int totalFlows;
  final String selectedAction;
  final String searchQuery;
  final Set<String> protectedHosts;
  final ValueChanged<String> onSearchChanged;
  final ValueChanged<String> onActionFilterChanged;
  final Future<void> Function() onRefresh;
  final Future<void> Function() onClearHistory;
  final Future<void> Function(int flowId) onDeleteFlow;
  final Future<void> Function(String targetIp) onQuarantineHost;
  final Future<void> Function(String targetIp) onUnblockHost;

  @override
  State<HistoryTab> createState() => _HistoryTabState();
}

class _HistoryTabState extends State<HistoryTab> {
  late final TextEditingController _searchCtrl;

  @override
  void initState() {
    super.initState();
    _searchCtrl = TextEditingController(text: widget.searchQuery);
  }

  @override
  void dispose() {
    _searchCtrl.dispose();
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

  Future<void> _confirmClearHistory(BuildContext context) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogCtx) => AlertDialog(
        title: const Text('Clear Traffic History'),
        content: const Text(
          'Permanently delete all saved flow telemetry records from the backend database? Active firewall rules will remain intact.',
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
            child: const Text('Clear History'),
          ),
        ],
      ),
    );
    if (confirmed == true) {
      await widget.onClearHistory();
    }
  }

  void _openXaiBottomSheet(BuildContext context, Map<String, dynamic> flow) {
    final p = NocPalette.of(context);
    final srcIp = (flow['src_ip'] ?? '').toString();
    final dstIp = (flow['dst_ip'] ?? '').toString();
    final flowId = int.tryParse((flow['id'] ?? '').toString());
    final threatClass = (flow['threat_class'] ?? 'benign').toString();
    final action = (flow['action'] ?? 'allow').toString().toLowerCase();
    final liveRuleStatus = (flow['live_rule_status'] ?? 'NONE').toString().toUpperCase();
    final liveRule = flow['live_rule'] is Map ? Map<String, dynamic>.from(flow['live_rule'] as Map) : null;
    final isProtected = widget.protectedHosts.contains(srcIp) || (liveRule?['is_protected'] == true);

    final rawXai = flow['xai_contributions'];
    final xaiMap = rawXai is Map ? Map<String, dynamic>.from(rawXai) : <String, dynamic>{};
    final sortedEntries = xaiMap.entries.toList()
      ..sort((a, b) => (double.tryParse('${b.value}') ?? 0).compareTo(double.tryParse('${a.value}') ?? 0));

    final rawVotes = flow['model_votes'];
    final votesMap = rawVotes is Map ? Map<String, dynamic>.from(rawVotes) : <String, dynamic>{};

    final driftIndex = flow['drift_index'] ?? 0;
    final explanation = (flow['explanation'] ?? 'No explanation stored for this flow window.').toString();

    PillTone actionTone = PillTone.healthy;
    if (action == 'quarantine') actionTone = PillTone.danger;
    if (action == 'rate_limit') actionTone = PillTone.warning;

    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (sheetCtx) {
        return DraggableScrollableSheet(
          expand: false,
          initialChildSize: 0.78,
          minChildSize: 0.45,
          maxChildSize: 0.94,
          builder: (_, scrollCtrl) {
            return ListView(
              controller: scrollCtrl,
              padding: const EdgeInsets.fromLTRB(16, 16, 16, 24),
              children: [
                Row(
                  children: [
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            '$srcIp -> $dstIp',
                            style: NocTypography.mono(
                              context,
                              fontSize: 15,
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            '${threatClass.toUpperCase()} · Drift Z: $driftIndex · ${_formatTimestamp(flow['timestamp'])}',
                            style: TextStyle(fontSize: 12, color: p.textMuted),
                          ),
                        ],
                      ),
                    ),
                    StatusPill(label: action.toUpperCase(), tone: actionTone),
                  ],
                ),
                const SizedBox(height: 12),
                Container(
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: p.subtle,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: p.border),
                  ),
                  child: Text(
                    explanation,
                    style: TextStyle(fontSize: 12.5, color: p.textSecondary, height: 1.4),
                  ),
                ),
                const SizedBox(height: 14),
                Text(
                  'Per-Feature Attribution Weights',
                  style: TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w700,
                    color: p.textPrimary,
                  ),
                ),
                const SizedBox(height: 8),
                if (sortedEntries.isEmpty)
                  Text(
                    'No feature attribution weights attached to this record.',
                    style: TextStyle(fontSize: 12, color: p.textMuted),
                  )
                else
                  ...sortedEntries.map((entry) {
                    final pct = (double.tryParse('${entry.value}') ?? 0.0).clamp(0.0, 100.0);
                    final desc = kFeaturePlainDescriptions[entry.key] ??
                        'Telemetry feature contribution to anomaly confidence.';
                    return Padding(
                      padding: const EdgeInsets.only(bottom: 10),
                      child: Container(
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
                              mainAxisAlignment: MainAxisAlignment.spaceBetween,
                              children: [
                                Text(
                                  entry.key,
                                  style: NocTypography.mono(
                                    context,
                                    fontSize: 12,
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                                Text(
                                  '${pct.toStringAsFixed(1)}%',
                                  style: NocTypography.mono(
                                    context,
                                    fontSize: 12,
                                    fontWeight: FontWeight.w700,
                                    color: p.accent,
                                  ),
                                ),
                              ],
                            ),
                            const SizedBox(height: 5),
                            ClipRRect(
                              borderRadius: BorderRadius.circular(4),
                              child: LinearProgressIndicator(
                                value: pct / 100.0,
                                minHeight: 6,
                                backgroundColor: p.border,
                                color: p.accent,
                              ),
                            ),
                            const SizedBox(height: 5),
                            Text(
                              desc,
                              style: TextStyle(fontSize: 11.5, color: p.textMuted),
                            ),
                          ],
                        ),
                      ),
                    );
                  }),
                if (votesMap.isNotEmpty) ...[
                  const SizedBox(height: 6),
                  Text(
                    '5-Model Consensus Votes',
                    style: TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w700,
                      color: p.textPrimary,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: votesMap.entries.map((v) {
                      final flagged = v.value == 1 || v.value == true;
                      return StatusPill(
                        label: '${v.key}: ${flagged ? 'Anomaly (1)' : 'Normal (0)'}',
                        tone: flagged ? PillTone.danger : PillTone.healthy,
                      );
                    }).toList(),
                  ),
                ],
                const SizedBox(height: 16),
                const Divider(),
                const SizedBox(height: 12),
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
                        label: const Text('Quarantine Host'),
                        onPressed: isProtected
                            ? null
                            : () {
                                Navigator.pop(sheetCtx);
                                widget.onQuarantineHost(srcIp);
                              },
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: OutlinedButton.icon(
                        icon: const Icon(Icons.lock_open_outlined, size: 16),
                        label: const Text('Unblock Host'),
                        onPressed: isProtected || liveRuleStatus == 'NONE'
                            ? null
                            : () {
                                Navigator.pop(sheetCtx);
                                widget.onUnblockHost(srcIp);
                              },
                      ),
                    ),
                  ],
                ),
                if (flowId != null) ...[
                  const SizedBox(height: 8),
                  SizedBox(
                    width: double.infinity,
                    child: OutlinedButton.icon(
                      style: OutlinedButton.styleFrom(
                        foregroundColor: p.dangerText,
                        side: BorderSide(color: p.dangerBorder),
                      ),
                      icon: const Icon(Icons.delete_outline, size: 16),
                      label: const Text('Delete Entry'),
                      onPressed: () {
                        Navigator.pop(sheetCtx);
                        widget.onDeleteFlow(flowId);
                      },
                    ),
                  ),
                ],
              ],
            );
          },
        );
      },
    );
  }

  @override
  Widget build(BuildContext context) {
    final p = NocPalette.of(context);
    final filters = <Map<String, String>>[
      {'label': 'All', 'value': ''},
      {'label': 'Allowed', 'value': 'allow'},
      {'label': 'Quarantined', 'value': 'quarantine'},
      {'label': 'Rate-Limited', 'value': 'rate_limit'},
    ];

    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(14, 14, 14, 8),
          child: NocCard(
            padding: const EdgeInsets.all(12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: Text(
                        'Persistent Flow History (${widget.totalFlows})',
                        style: TextStyle(
                          fontSize: 13.5,
                          fontWeight: FontWeight.w700,
                          color: p.textPrimary,
                        ),
                      ),
                    ),
                    TextButton.icon(
                      onPressed: () => _confirmClearHistory(context),
                      style: TextButton.styleFrom(
                        foregroundColor: p.dangerText,
                        visualDensity: VisualDensity.compact,
                      ),
                      icon: const Icon(Icons.delete_sweep_outlined, size: 16),
                      label: const Text('Clear History'),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _searchCtrl,
                  onChanged: widget.onSearchChanged,
                  decoration: InputDecoration(
                    hintText: 'Search IP, scenario, or threat class...',
                    prefixIcon: const Icon(Icons.search_outlined, size: 18),
                    suffixIcon: _searchCtrl.text.isNotEmpty
                        ? IconButton(
                            icon: const Icon(Icons.close, size: 16),
                            onPressed: () {
                              _searchCtrl.clear();
                              widget.onSearchChanged('');
                            },
                          )
                        : null,
                  ),
                ),
                const SizedBox(height: 10),
                SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  child: Row(
                    children: filters.map((item) {
                      final active = widget.selectedAction == item['value'];
                      return Padding(
                        padding: const EdgeInsets.only(right: 6),
                        child: FilterChip(
                          label: Text(item['label']!),
                          selected: active,
                          showCheckmark: false,
                          selectedColor: p.accentTint,
                          side: BorderSide(color: active ? p.accentBorder : p.border),
                          labelStyle: TextStyle(
                            fontSize: 12,
                            fontWeight: active ? FontWeight.w600 : FontWeight.w500,
                            color: active ? p.accent : p.textSecondary,
                          ),
                          onSelected: (_) => widget.onActionFilterChanged(item['value']!),
                        ),
                      );
                    }).toList(),
                  ),
                ),
              ],
            ),
          ),
        ),
        Expanded(
          child: RefreshIndicator(
            onRefresh: widget.onRefresh,
            child: widget.flows.isEmpty
                ? ListView(
                    padding: const EdgeInsets.all(24),
                    children: [
                      NocCard(
                        child: Padding(
                          padding: const EdgeInsets.symmetric(vertical: 28),
                          child: Column(
                            children: [
                              Icon(Icons.inbox_outlined, size: 32, color: p.textMuted),
                              const SizedBox(height: 8),
                              Text(
                                'No flow records match this filter.',
                                style: TextStyle(fontSize: 13, color: p.textMuted),
                              ),
                            ],
                          ),
                        ),
                      ),
                    ],
                  )
                : ListView.separated(
                    padding: const EdgeInsets.fromLTRB(14, 4, 14, 16),
                    itemCount: widget.flows.length,
                    separatorBuilder: (_, idx) => const SizedBox(height: 8),
                    itemBuilder: (ctx, idx) {
                      final flow = widget.flows[idx];
                      final action = (flow['action'] ?? 'allow').toString().toLowerCase();
                      final liveRule = (flow['live_rule_status'] ?? 'NONE').toString().toUpperCase();
                      final confPct = ((double.tryParse('${flow['confidence']}') ?? 0) * 100).toStringAsFixed(0);
                      final srcIp = (flow['src_ip'] ?? '').toString();
                      final dstIp = (flow['dst_ip'] ?? '').toString();

                      PillTone actionTone = PillTone.healthy;
                      if (action == 'quarantine') actionTone = PillTone.danger;
                      if (action == 'rate_limit') actionTone = PillTone.warning;

                      PillTone ruleTone = PillTone.neutral;
                      if (liveRule == 'QUARANTINE') ruleTone = PillTone.danger;
                      if (liveRule == 'RATE_LIMIT') ruleTone = PillTone.warning;
                      if (liveRule == 'WHITELIST') ruleTone = PillTone.healthy;

                      return NocCard(
                        padding: const EdgeInsets.all(12),
                        onTap: () => _openXaiBottomSheet(context, flow),
                        child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Row(
                                children: [
                                  Expanded(
                                    child: Text(
                                      '$srcIp -> $dstIp',
                                      style: NocTypography.mono(
                                        context,
                                        fontSize: 13,
                                        fontWeight: FontWeight.w700,
                                      ),
                                    ),
                                  ),
                                  StatusPill(label: action.toUpperCase(), tone: actionTone),
                                ],
                              ),
                              const SizedBox(height: 5),
                              Row(
                                children: [
                                  Expanded(
                                    child: Text(
                                      '${flow['threat_class'] ?? 'benign'} · ${flow['scenario_label'] ?? 'Live Flow'} ($confPct%)',
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: TextStyle(
                                        fontSize: 12,
                                        fontWeight: FontWeight.w500,
                                        color: p.textSecondary,
                                      ),
                                    ),
                                  ),
                                  const SizedBox(width: 8),
                                  StatusPill(label: 'Rule: $liveRule', tone: ruleTone),
                                ],
                              ),
                              const SizedBox(height: 6),
                              Row(
                                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                                children: [
                                  Text(
                                    '${flow['pkt_rate'] ?? 0} p/s · ${flow['unique_dst_ports'] ?? 0} ports',
                                    style: NocTypography.mono(context, fontSize: 11, color: p.textMuted),
                                  ),
                                  Text(
                                    _formatTimestamp(flow['timestamp']),
                                    style: NocTypography.mono(context, fontSize: 11, color: p.textMuted),
                                  ),
                                ],
                              ),
                            ],
                          ),
                      );
                    },
                  ),
          ),
        ),
      ],
    );
  }
}
