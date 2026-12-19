// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// The policy cases of the shared vector (tool/policy_cases.dart, checked in the browser by
// web/test/roster-policy-vector.test.js) say what they claim: the attack cases are flagged, the honest ones are clean.
import 'package:test/test.dart';

import '../tool/policy_cases.dart';

void main() {
  late Map<String, dynamic> cases;
  setUpAll(() async => cases = ((await policyVector())['cases'] as Map).cast<String, dynamic>());

  Map<String, dynamic> expectOf(String name) => (cases[name] as Map)['expect'] as Map<String, dynamic>;
  List<bool> trusted(String name) => [for (final b in (cases[name] as Map)['boxes'] as List) (b as Map)['trusted'] as bool];

  test('attack cases are flagged and their keys refused', () {
    expect((expectOf('removedInviter')['suspect'] as Map).values, ['removed_inviter']);
    expect(trusted('removedInviter'), [false, true]);
    expect(expectOf('removedInviterRevoked')['acts'], isEmpty, reason: 'the roster refused the join itself');
    expect(expectOf('leftInviterThenConfirmed')['suspect'], isEmpty);
    expect((expectOf('leftInviterThenConfirmed')['acts'] as List).single[5], 'removed_inviter');
    expect((expectOf('staleAfterRotation')['suspect'] as Map).values, ['stale_invite']);
    expect(expectOf('keylessAfterRotation')['suspect'], hasLength(1), reason: 'only the join after the removal');
    expect((expectOf('keylessAfterRotation')['acts'] as List).single[5], 'stale_invite');
    expect(expectOf('keylessChain')['acts'], isEmpty, reason: 'a chain on keyless links after a new key is clean');
    expect((expectOf('eternalInviteBusyCircle')['suspect'] as Map).values, ['stale_invite']);
    expect((expectOf('viewerMemberAndInvite')['suspect'] as Map).values.toSet(), {'viewer', 'suspect_inviter'});
    expect(trusted('viewerMemberAndInvite'), [false, false, false]);
    expect([for (final a in expectOf('viewerKeysRemovalsHiddenViewer')['acts'] as List) a[1]], ['add', 'add', 'remove', 'keys']);
    expect(trusted('viewerKeysRemovalsHiddenViewer'), [false, false, true]);
    expect((expectOf('confirmByViewerOrUnconfirmedPhone')['suspect'] as Map).length, 1);
    expect(expectOf('confirmByConfirmedPhone')['suspect'], isEmpty);
    expect((expectOf('readmission')['suspect'] as Map).length, 1);
    // a member removed by someone else comes back on another member's invite
    expect((expectOf('removedJoinsOnOthersInvite')['suspect'] as Map).values, ['stale_invite']);
    expect(trusted('removedJoinsOnOthersInvite'), [false], reason: 'x never hands out a key');
    expect((expectOf('removedDeviceNewInvite')['suspect'] as Map).values, ['removed_member']);
    expect(trusted('removedDeviceNewInvite'), [false]);
    // three removals without authority, each flagged, none voiding anything
    expect([for (final a in expectOf('removalWithoutAuthority')['acts'] as List) [a[1], a[5]]],
        List.filled(3, ['remove', 'no_authority']));
    expect(expectOf('removalWithoutAuthority')['suspect'], isEmpty);
    // a member's newer invite stays removed_member; the administrator's newer one is clean
    expect([for (final a in expectOf('adminInviteAfterRemoval')['acts'] as List) a[5]], ['removed_member']);
    expect(expectOf('adminInviteAfterRemoval')['suspect'], isEmpty);
    expect(trusted('adminInviteAfterRemoval'), [true]);
    // what an unconfirmed phone brought in (watch, dashboard, invitee) is suspect once vetoed within its day
    expect((expectOf('vetoedPhoneBrought')['suspect'] as Map).values, List.filled(3, 'removed_unproven'));
    expect(expectOf('vetoedPhoneBrought')['acts'], isEmpty);
    expect(trusted('vetoedPhoneBrought'), [false, true]);
  });

  test('honest cases are clean', () {
    // in the last case only the dashboard's member and the device it added are suspect, not the honest joiner
    for (final name in ['honestInvites', 'honestDashboardPhoneWatch', 'suspectCannotDelayHonestJoin', 'honestAfterRemoval']) {
      expect((expectOf(name)['suspect'] as Map).keys, name == 'suspectCannotDelayHonestJoin' ? hasLength(2) : isEmpty, reason: name);
    }
    expect(expectOf('honestInvites')['acts'], isEmpty);
    expect(expectOf('honestDashboardPhoneWatch')['acts'], isEmpty);
    expect(trusted('honestInvites'), [true, true]);
    expect(trusted('honestDashboardPhoneWatch'), [true, false, false, true]);
    expect(expectOf('honestAfterRemoval')['acts'], isEmpty);
    expect(trusted('honestAfterRemoval'), [true, true]);
    expect(expectOf('honestRemovals')['acts'], isEmpty);
    expect(expectOf('honestRemovals')['suspect'], isEmpty);
    // confirmed first, removed after its first day, or leaving by itself: what the phone brought in stays clean
    expect(expectOf('honestPhoneBrought')['suspect'], isEmpty);
    expect(expectOf('honestPhoneBrought')['acts'], isEmpty);
  });
}
