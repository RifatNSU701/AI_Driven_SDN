import 'package:flutter_test/flutter_test.dart';
import 'package:sdn_threat_mobile/main.dart';

void main() {
  testWidgets('NEST mobile shell renders 4 NOC navigation tabs cleanly', (WidgetTester tester) async {
    await tester.pumpWidget(const SdnCyberSocApp(enableAutoSync: false));

    expect(find.text('NEST'), findsOneWidget);
    expect(find.text('Overview'), findsOneWidget);
    expect(find.text('History'), findsOneWidget);
    expect(find.text('Firewall'), findsOneWidget);
    expect(find.text('Audit & Settings'), findsOneWidget);
    expect(find.text('Quick Orientation'), findsOneWidget);

    await tester.tap(find.text('History'));
    await tester.pump();
    expect(find.text('Persistent Flow History (0)'), findsOneWidget);

    await tester.tap(find.text('Firewall'));
    await tester.pump();
    expect(find.text('Manual Rule Builder'), findsOneWidget);

    await tester.tap(find.text('Audit & Settings'));
    await tester.pump();
    expect(find.text('Account & Role Session'), findsOneWidget);
  });
}
