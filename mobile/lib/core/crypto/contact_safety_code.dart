import 'dart:convert';

import 'package:cryptography/cryptography.dart';

/// Contact security code: one code per pair of users, shown on both screens
/// and encoded in a QR the other side can scan.
///
/// The digest commits to every device of both users as a full
/// `deviceId|identityKey|publicKey` tuple, so a matching code vouches for
/// exactly the keys a verification pins, and it changes whenever either side
/// adds a device or any key changes.
///
/// Must stay byte-for-byte identical to web/src/lib/contactSafetyCode.ts;
/// both are checked against test-vectors/contact-safety-code-vectors.json.

const contactCodeDomain = 'synvora-contact-safety-v2';
const contactQrPrefix = 'synvora-verify:1:';

final _decimalId = RegExp(r'^[0-9]+$');
final _base64 = RegExp(r'^[A-Za-z0-9+/]+={0,2}$');

/// Whether a device can be committed to unambiguously: decimal id and base64
/// keys, none of which can contain the `|`, `,`, `:` separators. Devices that
/// fail this are left out of the code and make the contact unverifiable.
/// Same rule as `isCodeDevice` in web/src/lib/contactSafetyCode.ts.
bool isCodeDevice(String? deviceId, String? identityKey, String? publicKey) =>
    deviceId != null &&
    _decimalId.hasMatch(deviceId) &&
    identityKey != null &&
    _base64.hasMatch(identityKey) &&
    publicKey != null &&
    _base64.hasMatch(publicKey);

/// One device as committed to by the code.
class CodeDevice {
  const CodeDevice({
    required this.deviceId,
    required this.identityKey,
    required this.publicKey,
  });

  final String deviceId;
  final String identityKey;
  final String publicKey;
}

class ContactSafetyCode {
  const ContactSafetyCode({required this.digits, required this.qrPayload});

  /// 60 digits in 12 groups of 5, identical on both sides.
  final List<String> digits;

  /// QR payload: user pair + digest, compared by the scanning device.
  final String qrPayload;
}

/// Numeric order of snowflake ids given as decimal strings.
int _compareIds(String a, String b) {
  final byLength = a.length.compareTo(b.length);
  return byLength != 0 ? byLength : a.compareTo(b);
}

String _side(String userId, List<CodeDevice> devices) {
  final tuples = devices
      .where((d) => isCodeDevice(d.deviceId, d.identityKey, d.publicKey))
      .map((d) => '${d.deviceId}|${d.identityKey}|${d.publicKey}')
      .toSet()
      .toList()
    ..sort();
  return '$userId:${tuples.join(',')}';
}

/// Security code of the conversation between [selfUserId] and
/// [contactUserId].
Future<ContactSafetyCode> contactSafetyCode(
  String selfUserId,
  List<CodeDevice> selfDevices,
  String contactUserId,
  List<CodeDevice> contactDevices,
) async {
  if (!_decimalId.hasMatch(selfUserId) || !_decimalId.hasMatch(contactUserId)) {
    throw ArgumentError('Invalid user id');
  }
  final sides = [
    (selfUserId, selfDevices),
    (contactUserId, contactDevices),
  ]..sort((left, right) => _compareIds(left.$1, right.$1));
  final input = [
    contactCodeDomain,
    for (final side in sides) _side(side.$1, side.$2),
  ].join('\n');
  final digest = (await Sha512().hash(utf8.encode(input))).bytes;

  final digits = <String>[];
  for (var group = 0; group < 12; group += 1) {
    var value = 0;
    for (var j = 0; j < 5; j += 1) {
      value = (value * 256 + digest[group * 5 + j]) % 100000;
    }
    digits.add(value.toString().padLeft(5, '0'));
  }
  final pair = [selfUserId, contactUserId]..sort(_compareIds);
  final qrDigest = base64Url.encode(digest.sublist(0, 32)).replaceAll('=', '');
  return ContactSafetyCode(
    digits: digits,
    qrPayload: '$contactQrPrefix${pair[0]}:${pair[1]}:$qrDigest',
  );
}

enum QrCheck { match, mismatch, otherContact, invalid }

/// QR prefixes of the identity (cross-signing) code, computed by the shared
/// core (ADR 0003): over both accounts' master keys and device lists, or
/// (when neither account has a device list) over the master keys only.
const identityQrPrefixes = ['synvora-verify:3:', 'synvora-verify:2:'];

/// Compare a scanned QR payload with the per-device code computed here.
QrCheck checkScannedContactCode(
  String scanned,
  String selfUserId,
  String contactUserId,
  ContactSafetyCode expected,
) =>
    _checkScanned(scanned, selfUserId, contactUserId, expected);

/// Compare a scanned QR payload with the identity code computed here.
QrCheck checkScannedIdentityCode(
  String scanned,
  String selfUserId,
  String contactUserId,
  ContactSafetyCode expected,
) =>
    _checkScanned(scanned, selfUserId, contactUserId, expected);

/// Any code of ours parses; one of another kind (one side has
/// cross-signing, the other does not trust it yet, or only one side keeps a
/// device list) can never match: reported as a mismatch, not as junk.
QrCheck _checkScanned(
  String scanned,
  String selfUserId,
  String contactUserId,
  ContactSafetyCode expected,
) {
  final value = scanned.trim();
  String? usedPrefix;
  for (final prefix in [contactQrPrefix, ...identityQrPrefixes]) {
    if (value.startsWith(prefix)) usedPrefix = prefix;
  }
  if (usedPrefix == null) return QrCheck.invalid;
  final parts = value.substring(usedPrefix.length).split(':');
  if (parts.length != 3 || parts.any((part) => part.isEmpty)) {
    return QrCheck.invalid;
  }
  final pair = [selfUserId, contactUserId]..sort(_compareIds);
  if (parts[0] != pair[0] || parts[1] != pair[1]) return QrCheck.otherContact;
  return value == expected.qrPayload ? QrCheck.match : QrCheck.mismatch;
}
