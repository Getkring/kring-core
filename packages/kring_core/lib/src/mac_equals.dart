// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Comparing a received MAC or commitment with the one we compute. A plain `==` stops at the first differing character,
// so how long it takes says how much of a forgery was right. [macEquals] always walks the whole value. The length is
// not hidden: every MAC and commitment in Kring has a fixed length, so it says nothing.
//
// web/js/roster.js has the same function (macEquals), for the browser.

/// True when [received] is a String equal to [expected], compared in time that does not depend on where they differ.
/// Anything that is not a String (null, a number from a malformed entry) is never equal.
bool macEquals(Object? received, String expected) {
  if (received is! String || received.length != expected.length) return false;
  var diff = 0;
  for (var i = 0; i < expected.length; i++) {
    diff |= received.codeUnitAt(i) ^ expected.codeUnitAt(i);
  }
  return diff == 0;
}
