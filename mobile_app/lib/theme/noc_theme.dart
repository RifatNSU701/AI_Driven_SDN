import 'package:flutter/material.dart';

/// Enterprise NOC color tokens matching Ubiquiti UniFi / Cloudflare / Tailscale.
class NocPalette {
  const NocPalette({
    required this.canvas,
    required this.surface,
    required this.subtle,
    required this.border,
    required this.borderStrong,
    required this.textPrimary,
    required this.textSecondary,
    required this.textMuted,
    required this.accent,
    required this.accentTint,
    required this.accentBorder,
    required this.healthyText,
    required this.healthyBg,
    required this.healthyBorder,
    required this.warningText,
    required this.warningBg,
    required this.warningBorder,
    required this.dangerText,
    required this.dangerBg,
    required this.dangerBorder,
  });

  final Color canvas;
  final Color surface;
  final Color subtle;
  final Color border;
  final Color borderStrong;
  final Color textPrimary;
  final Color textSecondary;
  final Color textMuted;
  final Color accent;
  final Color accentTint;
  final Color accentBorder;
  final Color healthyText;
  final Color healthyBg;
  final Color healthyBorder;
  final Color warningText;
  final Color warningBg;
  final Color warningBorder;
  final Color dangerText;
  final Color dangerBg;
  final Color dangerBorder;

  static const light = NocPalette(
    canvas: Color(0xFFF6F8FA),
    surface: Color(0xFFFFFFFF),
    subtle: Color(0xFFF8FAFC),
    border: Color(0xFFE2E8F0),
    borderStrong: Color(0xFFCBD5E1),
    textPrimary: Color(0xFF0F172A),
    textSecondary: Color(0xFF334155),
    textMuted: Color(0xFF64748B),
    accent: Color(0xFF1D4ED8),
    accentTint: Color(0xFFEFF6FF),
    accentBorder: Color(0xFFBFDBFE),
    healthyText: Color(0xFF059669),
    healthyBg: Color(0xFFECFDF5),
    healthyBorder: Color(0xFFA7F3D0),
    warningText: Color(0xFFB45309),
    warningBg: Color(0xFFFFFBEB),
    warningBorder: Color(0xFFFDE68A),
    dangerText: Color(0xFFDC2626),
    dangerBg: Color(0xFFFEF2F2),
    dangerBorder: Color(0xFFFECACA),
  );

  static const dark = NocPalette(
    canvas: Color(0xFF0B1120),
    surface: Color(0xFF111827),
    subtle: Color(0xFF161F31),
    border: Color(0xFF1F2937),
    borderStrong: Color(0xFF334155),
    textPrimary: Color(0xFFF1F5F9),
    textSecondary: Color(0xFFCBD5E1),
    textMuted: Color(0xFF94A3B8),
    accent: Color(0xFF3B82F6),
    accentTint: Color(0xFF172554),
    accentBorder: Color(0xFF1D4ED8),
    healthyText: Color(0xFF34D399),
    healthyBg: Color(0xFF064E3B),
    healthyBorder: Color(0xFF059669),
    warningText: Color(0xFFFBBF24),
    warningBg: Color(0xFF451A03),
    warningBorder: Color(0xFFB45309),
    dangerText: Color(0xFFF87171),
    dangerBg: Color(0xFF450A0A),
    dangerBorder: Color(0xFFDC2626),
  );

  static NocPalette of(BuildContext context) {
    return Theme.of(context).brightness == Brightness.dark ? dark : light;
  }
}

class NocTypography {
  static TextStyle mono(
    BuildContext context, {
    double fontSize = 12,
    FontWeight fontWeight = FontWeight.w500,
    Color? color,
  }) {
    final p = NocPalette.of(context);
    return TextStyle(
      fontFamily: 'monospace',
      fontFeatures: const [FontFeature.tabularFigures()],
      fontSize: fontSize,
      fontWeight: fontWeight,
      color: color ?? p.textPrimary,
    );
  }
}

ThemeData buildNocTheme(Brightness brightness) {
  final p = brightness == Brightness.dark ? NocPalette.dark : NocPalette.light;
  final baseScheme = ColorScheme.fromSeed(
    seedColor: p.accent,
    brightness: brightness,
  );

  return ThemeData(
    useMaterial3: true,
    brightness: brightness,
    scaffoldBackgroundColor: p.canvas,
    colorScheme: baseScheme.copyWith(
      primary: p.accent,
      onPrimary: Colors.white,
      surface: p.surface,
      onSurface: p.textPrimary,
      error: p.dangerText,
      outline: p.border,
    ),
    appBarTheme: AppBarTheme(
      backgroundColor: p.surface,
      foregroundColor: p.textPrimary,
      elevation: 0,
      scrolledUnderElevation: 0,
      surfaceTintColor: Colors.transparent,
      shape: Border(bottom: BorderSide(color: p.border, width: 1)),
    ),
    cardTheme: CardThemeData(
      color: p.surface,
      elevation: 0,
      surfaceTintColor: Colors.transparent,
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(color: p.border, width: 1),
      ),
    ),
    navigationBarTheme: NavigationBarThemeData(
      backgroundColor: p.surface,
      surfaceTintColor: Colors.transparent,
      elevation: 0,
      indicatorColor: p.accentTint,
      labelTextStyle: WidgetStateProperty.resolveWith((states) {
        final selected = states.contains(WidgetState.selected);
        return TextStyle(
          fontSize: 11.5,
          fontWeight: selected ? FontWeight.w600 : FontWeight.w500,
          color: selected ? p.accent : p.textMuted,
        );
      }),
      iconTheme: WidgetStateProperty.resolveWith((states) {
        final selected = states.contains(WidgetState.selected);
        return IconThemeData(
          size: 21,
          color: selected ? p.accent : p.textMuted,
        );
      }),
    ),
    dividerTheme: DividerThemeData(color: p.border, thickness: 1, space: 1),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: p.surface,
      isDense: true,
      contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 11),
      border: OutlineInputBorder(
        borderRadius: BorderRadius.circular(8),
        borderSide: BorderSide(color: p.borderStrong),
      ),
      enabledBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(8),
        borderSide: BorderSide(color: p.borderStrong),
      ),
      focusedBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(8),
        borderSide: BorderSide(color: p.accent, width: 1.5),
      ),
      labelStyle: TextStyle(fontSize: 12.5, color: p.textMuted),
      hintStyle: TextStyle(fontSize: 12.5, color: p.textMuted),
    ),
    elevatedButtonTheme: ElevatedButtonThemeData(
      style: ElevatedButton.styleFrom(
        backgroundColor: p.accent,
        foregroundColor: Colors.white,
        elevation: 0,
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 11),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
        textStyle: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        foregroundColor: p.textPrimary,
        side: BorderSide(color: p.borderStrong),
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
        textStyle: const TextStyle(fontSize: 12, fontWeight: FontWeight.w500),
      ),
    ),
    bottomSheetTheme: BottomSheetThemeData(
      backgroundColor: p.surface,
      surfaceTintColor: Colors.transparent,
      elevation: 0,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(16)),
      ),
    ),
    dialogTheme: DialogThemeData(
      backgroundColor: p.surface,
      surfaceTintColor: Colors.transparent,
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: p.border),
      ),
    ),
  );
}

enum PillTone { healthy, warning, danger, accent, neutral }

class StatusPill extends StatelessWidget {
  const StatusPill({
    super.key,
    required this.label,
    required this.tone,
    this.icon,
    this.showDot = false,
  });

  final String label;
  final PillTone tone;
  final IconData? icon;
  final bool showDot;

  @override
  Widget build(BuildContext context) {
    final p = NocPalette.of(context);
    late final Color fg;
    late final Color bg;
    late final Color border;

    switch (tone) {
      case PillTone.healthy:
        fg = p.healthyText;
        bg = p.healthyBg;
        border = p.healthyBorder;
      case PillTone.warning:
        fg = p.warningText;
        bg = p.warningBg;
        border = p.warningBorder;
      case PillTone.danger:
        fg = p.dangerText;
        bg = p.dangerBg;
        border = p.dangerBorder;
      case PillTone.accent:
        fg = p.accent;
        bg = p.accentTint;
        border = p.accentBorder;
      case PillTone.neutral:
        fg = p.textSecondary;
        bg = p.subtle;
        border = p.border;
    }

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3.5),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: border, width: 1),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (showDot) ...[
            Container(
              width: 6,
              height: 6,
              decoration: BoxDecoration(color: fg, shape: BoxShape.circle),
            ),
            const SizedBox(width: 5),
          ],
          if (icon != null) ...[
            Icon(icon, size: 12, color: fg),
            const SizedBox(width: 4),
          ],
          Text(
            label,
            style: TextStyle(
              fontSize: 11,
              fontWeight: FontWeight.w600,
              color: fg,
              height: 1.1,
            ),
          ),
        ],
      ),
    );
  }
}

class NocCard extends StatelessWidget {
  const NocCard({
    super.key,
    required this.child,
    this.padding = const EdgeInsets.all(14),
    this.borderColor,
    this.onTap,
  });

  final Widget child;
  final EdgeInsetsGeometry padding;
  final Color? borderColor;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    final p = NocPalette.of(context);
    final content = Padding(
      padding: padding,
      child: child,
    );
    return Material(
      color: p.surface,
      surfaceTintColor: Colors.transparent,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(color: borderColor ?? p.border, width: 1),
      ),
      clipBehavior: Clip.antiAlias,
      child: onTap != null
          ? InkWell(onTap: onTap, child: content)
          : content,
    );
  }
}

class NocSectionHeader extends StatelessWidget {
  const NocSectionHeader({
    super.key,
    required this.title,
    this.subtitle,
    this.trailing,
  });

  final String title;
  final String? subtitle;
  final Widget? trailing;

  @override
  Widget build(BuildContext context) {
    final p = NocPalette.of(context);
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                title,
                style: TextStyle(
                  fontSize: 14,
                  fontWeight: FontWeight.w700,
                  color: p.textPrimary,
                ),
              ),
              if (subtitle != null) ...[
                const SizedBox(height: 2),
                Text(
                  subtitle!,
                  style: TextStyle(fontSize: 12, color: p.textMuted),
                ),
              ],
            ],
          ),
        ),
        if (trailing != null) ...[
          const SizedBox(width: 8),
          trailing!,
        ],
      ],
    );
  }
}
