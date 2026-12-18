import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:http/http.dart' as http;

class ApiException implements Exception {
  ApiException(this.statusCode, this.message);

  final int statusCode;
  final String message;

  @override
  String toString() => 'HTTP $statusCode: $message';
}

class LocalPrefs {
  static File? _resolveFile() {
    if (kIsWeb) return null;
    try {
      final parent = Directory.systemTemp.parent;
      final candidate = File('${parent.path}${Platform.pathSeparator}nest_noc_prefs.json');
      return candidate;
    } catch (_) {
      try {
        return File('${Directory.systemTemp.path}${Platform.pathSeparator}nest_noc_prefs.json');
      } catch (_) {
        return null;
      }
    }
  }

  static Future<Map<String, dynamic>> load() async {
    try {
      final file = _resolveFile();
      if (file == null || !await file.exists()) return {};
      final raw = await file.readAsString();
      final decoded = jsonDecode(raw);
      return decoded is Map<String, dynamic> ? decoded : {};
    } catch (_) {
      return {};
    }
  }

  static Future<void> save(Map<String, dynamic> values) async {
    try {
      final file = _resolveFile();
      if (file == null) return;
      await file.writeAsString(jsonEncode(values));
    } catch (_) {
      // Ignore read-only environments such as widget tests.
    }
  }
}

class NestApiClient {
  NestApiClient({
    required this.baseUrl,
    this.jwtToken,
  });

  static const String cloudUrl = 'https://ai-driven-sdn.vercel.app';
  static const String localUsbUrl = 'http://127.0.0.1:8000';

  String baseUrl;
  String? jwtToken;

  Map<String, String> _headers() {
    final headers = <String, String>{'Content-Type': 'application/json'};
    final token = jwtToken;
    if (token != null && token.isNotEmpty) {
      headers['Authorization'] = 'Bearer $token';
    }
    return headers;
  }

  dynamic _decodeResponse(http.Response res) {
    dynamic decoded;
    try {
      decoded = jsonDecode(res.body);
    } catch (_) {
      decoded = res.body;
    }

    if (res.statusCode >= 200 && res.statusCode < 300) {
      return decoded;
    }

    final detail = decoded is Map<String, dynamic> && decoded['detail'] != null
        ? decoded['detail'].toString()
        : 'Request failed (HTTP ${res.statusCode})';
    throw ApiException(res.statusCode, detail);
  }

  Future<Map<String, dynamic>> fetchDashboard() async {
    final res = await http
        .get(Uri.parse('$baseUrl/api/dashboard'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    return Map<String, dynamic>.from(_decodeResponse(res) as Map);
  }

  Future<Map<String, dynamic>> fetchHistoryFlows({
    int limit = 50,
    int offset = 0,
    String action = '',
    String search = '',
  }) async {
    final uri = Uri.parse('$baseUrl/api/history/flows').replace(
      queryParameters: {
        'limit': '$limit',
        'offset': '$offset',
        'action': action,
        'search': search,
      },
    );
    final res = await http.get(uri, headers: _headers()).timeout(const Duration(seconds: 8));
    return Map<String, dynamic>.from(_decodeResponse(res) as Map);
  }

  Future<Map<String, dynamic>> deleteFlow(int flowId) async {
    final res = await http
        .delete(Uri.parse('$baseUrl/api/history/flows/$flowId'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    return Map<String, dynamic>.from(_decodeResponse(res) as Map);
  }

  Future<Map<String, dynamic>> clearFlowHistory() async {
    final res = await http
        .delete(Uri.parse('$baseUrl/api/history/flows'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    return Map<String, dynamic>.from(_decodeResponse(res) as Map);
  }

  Future<Map<String, dynamic>> upsertFirewallRule({
    required String targetIp,
    required String policy,
    int? rateLimitKbps,
    String protocolMatch = 'Any IPv4',
    String reason = 'Mobile SOC Policy',
  }) async {
    final body = <String, dynamic>{
      'target_ip': targetIp.trim(),
      'policy': policy.toUpperCase(),
      'protocol_match': protocolMatch,
      'reason': reason.trim().isEmpty ? 'Mobile SOC Policy' : reason.trim(),
    };
    if (policy.toUpperCase() == 'RATE_LIMIT') {
      body['rate_limit_kbps'] = rateLimitKbps ?? 512;
    }
    final res = await http
        .post(
          Uri.parse('$baseUrl/api/firewall/rule'),
          headers: _headers(),
          body: jsonEncode(body),
        )
        .timeout(const Duration(seconds: 8));
    return Map<String, dynamic>.from(_decodeResponse(res) as Map);
  }

  Future<Map<String, dynamic>> deleteFirewallRule(String targetIp) async {
    final encodedIp = Uri.encodeComponent(targetIp.trim());
    final res = await http
        .delete(Uri.parse('$baseUrl/api/firewall/rule/$encodedIp'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    return Map<String, dynamic>.from(_decodeResponse(res) as Map);
  }

  Future<Map<String, dynamic>> fetchAuditHistory({int limit = 100}) async {
    final uri = Uri.parse('$baseUrl/api/history/audit').replace(
      queryParameters: {'limit': '$limit'},
    );
    final res = await http.get(uri, headers: _headers()).timeout(const Duration(seconds: 8));
    return Map<String, dynamic>.from(_decodeResponse(res) as Map);
  }

  Future<Map<String, dynamic>> clearAuditHistory() async {
    final res = await http
        .delete(Uri.parse('$baseUrl/api/history/audit'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    return Map<String, dynamic>.from(_decodeResponse(res) as Map);
  }

  Future<Map<String, dynamic>> simulateScenario(String scenario) async {
    final res = await http
        .post(
          Uri.parse('$baseUrl/api/simulate'),
          headers: _headers(),
          body: jsonEncode({'scenario': scenario}),
        )
        .timeout(const Duration(seconds: 10));
    return Map<String, dynamic>.from(_decodeResponse(res) as Map);
  }

  Future<Map<String, dynamic>> replaySamplePcaps() async {
    final res = await http
        .post(Uri.parse('$baseUrl/api/pcap/analyze_samples'), headers: _headers())
        .timeout(const Duration(seconds: 18));
    return Map<String, dynamic>.from(_decodeResponse(res) as Map);
  }

  Future<Map<String, dynamic>> fetchModels() async {
    final res = await http
        .get(Uri.parse('$baseUrl/api/models'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    return Map<String, dynamic>.from(_decodeResponse(res) as Map);
  }

  Future<Map<String, dynamic>> selectModel(String modelName) async {
    final res = await http
        .post(
          Uri.parse('$baseUrl/api/models/select'),
          headers: _headers(),
          body: jsonEncode({'model_name': modelName}),
        )
        .timeout(const Duration(seconds: 8));
    return Map<String, dynamic>.from(_decodeResponse(res) as Map);
  }

  Future<Map<String, dynamic>> fetchRobustness() async {
    final res = await http
        .get(Uri.parse('$baseUrl/api/robustness'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    return Map<String, dynamic>.from(_decodeResponse(res) as Map);
  }

  Future<Map<String, dynamic>> runRobustnessSuite() async {
    final res = await http
        .post(Uri.parse('$baseUrl/api/robustness/run'), headers: _headers())
        .timeout(const Duration(seconds: 15));
    return Map<String, dynamic>.from(_decodeResponse(res) as Map);
  }

  Future<Map<String, dynamic>> login({
    required String username,
    required String password,
  }) async {
    final res = await http
        .post(
          Uri.parse('$baseUrl/api/auth/login'),
          headers: {'Content-Type': 'application/json'},
          body: jsonEncode({
            'username': username.trim(),
            'password': password,
          }),
        )
        .timeout(const Duration(seconds: 8));
    return Map<String, dynamic>.from(_decodeResponse(res) as Map);
  }

  Future<Map<String, dynamic>> fetchCurrentUser() async {
    final res = await http
        .get(Uri.parse('$baseUrl/api/auth/me'), headers: _headers())
        .timeout(const Duration(seconds: 6));
    return Map<String, dynamic>.from(_decodeResponse(res) as Map);
  }
}
