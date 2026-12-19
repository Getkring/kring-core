// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Invite links with several people per invite: the rotation verdicts of the shared invite vector (tool/invite_cases.dart, also
// checked in the browser by web/test/invite-vector.test.js) follow the policy, and revoking closes the link in the roster.
import 'package:test/test.dart';

import '../tool/invite_cases.dart';

void main() {
  late Map<String, dynamic> v;
  setUpAll(() async => v = await inviteVector());
  Map<String, dynamic> c(String name) => ((v['cases'] as Map)[name] as Map).cast<String, dynamic>();
  String id(String who) => (v['who'] as Map)[who] as String;

  for (final e in inviteExpect.entries) {
    test('rotation "${e.key}"', () => expect(c(e.key)['due'], e.value));
  }

  test('two people join through one link', () {
    final m = c('twoJoinedOpen')['members'] as List;
    expect(m, containsAll([id('j1'), id('j2')]));
    expect(((c('twoJoinedOpen')['invites'] as List).single as Map)['joined'], hasLength(2));
  });

  test('a revoked invite admits nobody, also with the server\'s help; members who joined before stay', () {
    expect(c('joinAfterRevoke')['members'], isNot(contains(id('j3'))));
    expect(c('joinAfterRevoke')['revoked'], hasLength(1));
    expect(c('revoked')['members'], contains(id('j1')));
  });

  test('only the inviter or an admin revokes; a bystander\'s list is ignored, not the key', () {
    expect(c('revokeByOutsider')['revoked'], isEmpty);
    expect(c('revokeByOutsider')['members'], contains(id('j3')));
  });

  test('only an admin grants admin; a device a member made admin cannot revoke someone else\'s invite', () {
    expect(c('revokeBySelfMadeAdmin')['revoked'], isEmpty);
    expect(c('revokeBySelfMadeAdmin')['members'], contains(id('j3')));
    expect(c('revokeByAdminMadeAdmin')['revoked'], hasLength(1));
    expect(c('revokeByAdminMadeAdmin')['members'], isNot(contains(id('j3'))));
  });

  test('a link is usable at most 72 hours, whatever expiry it names', () {
    final i = (c('expiryBeyond72h')['invites'] as List).single as Map;
    expect((i['deadline'] as int) - (i['created'] as int), 72 * 3600 * 1000);
  });
}
