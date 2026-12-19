# Contributing

Thank you for your interest in Kring. Bug reports, test cases and questions about the protocol are welcome as issues.
For security problems, follow [SECURITY.md](SECURITY.md) instead.

## Contributor Licence Agreement

Code contributions can only be accepted after you sign a Contributor Licence Agreement (CLA). GetKring.com must be able
to relicense every contribution: each version of this code converts from FSL-1.1-ALv2 to the Apache License 2.0 after two
years, and GetKring.com also offers commercial licences. Without a CLA, a contribution could block either.

**Code contributions are not accepted yet**, because no CLA is available. Bug reports, test cases that show a problem
and questions about the protocol are welcome as issues, and are the most useful contribution at this stage. This file
will say so when a CLA exists. Questions: opensource@getkring.com.

## Guidelines

- Comments, identifiers, commit messages and documentation in English. Some strings are Dutch on purpose: reason
  codes that older apps compare as text, and test data.
- Every source file starts with the licence header (the frozen loaders `web/sw*.js` and the vendored code under
  `web/vendor/` are the exceptions, see README.md):

  ```dart
  // SPDX-License-Identifier: FSL-1.1-ALv2
  // Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
  ```

- The Dart package `packages/kring_core` is the reference. A change to a protocol rule must be made in the Dart code and
  in every mirror (`web/js`, and where relevant the Swift and Kotlin files) in the same change, with a test that shows
  both sides reach the same result.
- Keep the package pure Dart (no Flutter). Run `dart analyze` (no warnings) and `dart test` before you submit.
- Line width is about 160 characters; do not reformat files with the default 80-column `dart format`.
- Never change the bytes of a published loader (`web/sw.js`, `web/sw-2.js`, `web/sw-3.js`); a new loader gets a new
  file name and a new line in `deploy/sw-pins.txt`.
- Never include real locations, phone numbers, keys or other personal data in tests or examples; use obviously fictional
  values.
