import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/desktop/widgets/quick_support_setup_button.dart';
import 'package:flutter_test/flutter_test.dart';

String response(String result, [String detail = '']) =>
    jsonEncode({'result': result, 'detail': detail});

Widget setupButton({
  required bool available,
  Future<String> Function()? open,
}) =>
    MaterialApp(
      home: Scaffold(
        body: QuickSupportSetupButton(
          available: () => available,
          open: open ?? () async => response('opened'),
          translateText: (name) => name,
        ),
      ),
    );

void main() {
  testWidgets('unavailable renders nothing', (tester) async {
    var opened = 0;
    await tester.pumpWidget(setupButton(
      available: false,
      open: () async {
        opened++;
        return response('opened');
      },
    ));

    expect(find.text('Quick Support setup'), findsNothing);
    expect(find.byType(TextButton), findsNothing);
    expect(opened, 0);
  });

  testWidgets('available renders the setup button', (tester) async {
    await tester.pumpWidget(setupButton(available: true));

    expect(find.text('Quick Support setup'), findsOneWidget);
  });

  testWidgets('taps while an open is pending are ignored', (tester) async {
    var calls = 0;
    final pending = Completer<String>();
    await tester.pumpWidget(setupButton(
      available: true,
      open: () {
        calls++;
        return pending.future;
      },
    ));

    await tester.tap(find.text('Quick Support setup'));
    await tester.pump();
    await tester.tap(find.text('Quick Support setup'));
    await tester.pump();
    expect(calls, 1);

    pending.complete(response('opened'));
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);

    await tester.tap(find.text('Quick Support setup'));
    await tester.pumpAndSettle();
    expect(calls, 2);
  });

  testWidgets('failed shows a dialog with the detail', (tester) async {
    await tester.pumpWidget(setupButton(
      available: true,
      open: () async => response('failed', 'TaskDialog creation failed'),
    ));

    await tester.tap(find.text('Quick Support setup'));
    await tester.pumpAndSettle();

    expect(find.byType(AlertDialog), findsOneWidget);
    expect(find.text('TaskDialog creation failed'), findsOneWidget);

    await tester.tap(find.text('OK'));
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
  });

  for (final result in ['opened', 'opening', 'focused', 'already_open']) {
    testWidgets('$result shows no dialog', (tester) async {
      await tester.pumpWidget(setupButton(
        available: true,
        open: () async => response(result, 'ignored detail'),
      ));

      await tester.tap(find.text('Quick Support setup'));
      await tester.pumpAndSettle();

      expect(find.byType(AlertDialog), findsNothing);
      expect(find.text('ignored detail'), findsNothing);
    });
  }

  for (final malformed in [
    'not json',
    '[]',
    '{"result":"surprise","detail":"x"}',
    '{"detail":"x"}',
  ]) {
    testWidgets('malformed response "$malformed" shows the failure dialog',
        (tester) async {
      await tester.pumpWidget(setupButton(
        available: true,
        open: () async => malformed,
      ));

      await tester.tap(find.text('Quick Support setup'));
      await tester.pumpAndSettle();

      expect(find.byType(AlertDialog), findsOneWidget);
      expect(find.text('Quick Support setup could not be opened.'),
          findsOneWidget);
    });
  }

  testWidgets('a throwing open shows the failure dialog', (tester) async {
    await tester.pumpWidget(setupButton(
      available: true,
      open: () => Future<String>.error(StateError('bridge failure')),
    ));

    await tester.tap(find.text('Quick Support setup'));
    await tester.pumpAndSettle();

    expect(find.byType(AlertDialog), findsOneWidget);
    expect(
        find.text('Quick Support setup could not be opened.'), findsOneWidget);
  });
}
