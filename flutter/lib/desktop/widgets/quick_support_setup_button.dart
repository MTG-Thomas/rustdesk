import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/models/platform_model.dart';

const String _genericFailure = 'Quick Support setup could not be opened.';

/// Desktop title bar button that opens the native Quick Support setup window.
///
/// Renders nothing when [available] returns false. Only a `failed` result
/// from [open] is surfaced to the user; every other result means the window
/// is open, opening, or already shown.
class QuickSupportSetupButton extends StatefulWidget {
  final bool Function()? available;
  final Future<String> Function()? open;
  final String Function(String name)? translateText;

  const QuickSupportSetupButton({
    Key? key,
    this.available,
    this.open,
    this.translateText,
  }) : super(key: key);

  @override
  State<QuickSupportSetupButton> createState() =>
      _QuickSupportSetupButtonState();
}

class _QuickSupportSetupButtonState extends State<QuickSupportSetupButton> {
  late final bool _available =
      (widget.available ?? () => bind.quickSupportSetupAvailable())();
  bool _opening = false;

  String _translate(String name) => (widget.translateText ?? translate)(name);

  Future<void> _onTap() async {
    if (_opening) return;
    _opening = true;
    String? failure;
    try {
      final open = widget.open ?? () => bind.quickSupportSetupOpen();
      failure = _failureDetail(await open());
    } catch (_) {
      failure = _genericFailure;
    } finally {
      _opening = false;
    }
    if (failure == null || !mounted) return;
    final String detail = failure;
    await showDialog<void>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(_translate('Error')),
        content: Text(detail),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(),
            child: Text(_translate('OK')),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    if (!_available) return const SizedBox.shrink();
    return TextButton(
      onPressed: _onTap,
      style: TextButton.styleFrom(
        minimumSize: const Size(0, 28),
        padding: const EdgeInsets.symmetric(horizontal: 8),
        tapTargetSize: MaterialTapTargetSize.shrinkWrap,
      ),
      child: Text(_translate('Quick Support setup')),
    );
  }
}

/// Returns the detail to show for a `failed` (or unparseable) result, or
/// null when the result needs no user-visible message.
String? _failureDetail(String response) {
  final Object? decoded;
  try {
    decoded = jsonDecode(response);
  } on FormatException {
    return _genericFailure;
  }
  if (decoded is! Map) return _genericFailure;
  final detail = decoded['detail'];
  switch (decoded['result']) {
    case 'opened':
    case 'opening':
    case 'focused':
    case 'already_open':
      return null;
    case 'failed':
      return detail is String && detail.isNotEmpty ? detail : _genericFailure;
    default:
      return _genericFailure;
  }
}
