// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// LICENSE.md: packages/kring_core/LICENSE.md (this file is part of the public Kring core).
// Roster ("kringboek") for the browser. Mirror of packages/kring_core/lib/src/roster.dart: same rules, same
// hashes and signatures. See there for the reasoning behind each rule.
import { ed25519, hmac, sha256 } from '../vendor/noble-2.js';
import { b64urlDecode, b64urlEncode, verifySig } from './proto.js';

// Rejection reasons are i18n keys ('roster.badSig', ...). The page installs its translator with setRosterText(), so this
// file does not depend on the dashboard's translations; without one the key itself is the reason.
let t = (key) => key;

// A received MAC or commitment against the one computed here: walks the whole value, so the time taken does not say how
// much of a forgery was right. The length is not hidden; every MAC and commitment has a fixed length. Mirror of
// macEquals in packages/kring_core/lib/src/mac_equals.dart.
export function macEquals(received, expected) {
  if (typeof received !== 'string' || typeof expected !== 'string' || received.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) diff |= received.charCodeAt(i) ^ expected.charCodeAt(i);
  return diff === 0;
}
export function setRosterText(translate) {
  t = translate;
}

const enc = new TextEncoder();
const TAG = 'kring-roster1|';

export const signed = (body) => enc.encode(TAG + body);
/** The signed body of an entry; like RosterEntry.fromJson in Dart, anything but a string is the empty body. */
const bodyOf = (e) => (e && typeof e.b === 'string' ? e.b : '');
export const entryHash = (e) => b64urlEncode(sha256(signed(bodyOf(e))));
export const entryShortHash = (hash) => b64urlEncode(b64urlDecode(hash).subarray(0, 16));

export function newSignSeed() {
  return ed25519.utils.randomPrivateKey();
}
export const signPublic = (seed) => b64urlEncode(ed25519.getPublicKey(seed));
export const sign = (seed, msg) => b64urlEncode(ed25519.sign(msg, seed));

// strict Ed25519 lives in proto.js (envelopes use it too); exported here as before
export { verifySig };

const digits = (h, groups) => Array.from({ length: groups }, (_, i) => String(((h[2 * i] << 8) | h[2 * i + 1]) % 10000).padStart(4, '0')).join(' ');
export const circleCode = (circle, n, head) => digits(sha256(enc.encode(`kring-code1|${circle}|${n}|${head}`)), 5);
export const keyFingerprint = (box, sig) => b64urlEncode(sha256(enc.encode(`kring-fp1|${box}|${sig}`)).subarray(0, 16));
const enrollMac = (key, c, dev, box, sig) => b64urlEncode(hmac(sha256, key, enc.encode(`kring-enroll1|${c}|${dev}|${box}|${sig}`)));
export const keyBoxMessage = (c, e, dev, box) => enc.encode(`kring-kb1|${c}|${e}|${dev}|${box}`);

/** Commitment to a circle key (`kc` in a `keys` entry), as keyCommitment() in roster.dart. */
export function keyCommitment(circle, epoch, key) {
  const pre = enc.encode(`kring-kc1|${circle}|${epoch}|`);
  const all = new Uint8Array(pre.length + key.length);
  all.set(pre);
  all.set(key, pre.length);
  return b64urlEncode(sha256(all));
}

/** Role of a watch: its own device, but the same person in the circle (see roster.dart). */
export const WATCH = 'watch';

/** Watch → phone of the person, from a verified roster. */
export function companionsOf(st) {
  const out = {};
  for (const m of Object.values(st?.members || {})) if (m.role === WATCH && m.of) out[m.device] = m.of;
  return out;
}

/** Roles a device may give itself; anything else counts as member. */
const SELF_ROLES = new Set(['member', 'child']);
const safeRole = (r) => (typeof r === 'string' && SELF_ROLES.has(r) ? r : 'member');
const INVITE_SKEW_MS = 24 * 3600 * 1000;

/**
 * Raw spelling of every number directly in the top-level object of a valid JSON text (last one wins, like JSON.parse).
 * Dart reads `1.0` and `1e0` as doubles and integers beyond 2^53 exactly; JSON.parse cannot tell. Only top-level
 * fields carry meaning, so a nested `1.5` changes nothing.
 */
function topNumbers(s) {
  const out = new Map();
  let depth = 0, key = null, wantKey = false;
  for (let i = 0; i < s.length;) {
    const c = s[i];
    if (c === '"') {
      let j = i + 1;
      while (s[j] !== '"') j += s[j] === '\\' ? 2 : 1;
      if (depth === 1 && wantKey) { key = JSON.parse(s.slice(i, j + 1)); wantKey = false; }
      i = j + 1;
    } else if (c === '{' || c === '[') { depth++; if (depth === 1) wantKey = true; i++; }
    else if (c === '}' || c === ']') { depth--; i++; }
    else if (c === ',') { if (depth === 1) wantKey = true; i++; }
    else if (depth === 1 && (c === '-' || (c >= '0' && c <= '9'))) {
      let j = i;
      while (j < s.length && /[-+0-9.eE]/.test(s[j])) j++;
      out.set(key, s.slice(i, j));
      i = j;
    } else i++;
  }
  return out;
}

/** Integer field as in roster.dart _safeInt: a JSON integer within ±(2^53 - 1), else undefined. */
const intOf = (b, nums, k) => {
  const v = b[k];
  return typeof v === 'number' && Number.isSafeInteger(v) && /^-?(0|[1-9][0-9]*)$/.test(nums.get(k) ?? '') ? v : undefined;
};

/** Integer fields besides v, n and t, as _intFields in roster.dart. */
const INT_FIELDS = ['e', 'uses', 'exp'];

/**
 * Whether s holds an unpaired UTF-16 surrogate, raw or as a `\u` escape inside the JSON; as hasLoneSurrogate() in
 * roster.dart.
 */
export function hasLoneSurrogate(s) {
  const lone = (x) => {
    for (let i = 0; i < x.length; i++) {
      const c = x.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff && i + 1 < x.length) {
        const d = x.charCodeAt(i + 1);
        if (d >= 0xdc00 && d <= 0xdfff) { i++; continue; }
      }
      if (c >= 0xd800 && c <= 0xdfff) return true;
    }
    return false;
  };
  if (lone(s)) return true;
  if (!s.includes('\\u')) return false;
  const walk = (v) => {
    if (typeof v === 'string') return lone(v);
    if (Array.isArray(v)) return v.some(walk);
    if (v && typeof v === 'object') return Object.entries(v).some(([k, x]) => lone(k) || walk(x));
    return false;
  };
  try {
    return walk(JSON.parse(s));
  } catch {
    return false;
  }
}

/** A map without a prototype: keys such as `__proto__` or `constructor` are just keys. */
const dict = () => Object.create(null);

/**
 * Verifies the whole roster. keys: { epoch: Uint8Array }. Whatever does not check out is skipped and noted in
 * rejected; the roster continues with the valid entries. trustedHead: hash of the entry up to which we took the
 * roster over from a known member (invite link or pairing). If that entry is not part of the verified chain, the
 * result has anchorMissing set and contains no members at all (fail closed).
 */
export function verifyRoster(circle, entries, { keys = {}, trustedHead = null } = {}) {
  const st = newState(circle);
  const head = () => (st.hashes.length ? st.hashes[st.hashes.length - 1] : null);
  // as RosterEntry.fromJson in Dart: anything but a string body is the empty body, only string signatures count
  const parse = (e) => {
    try {
      const b = JSON.parse(bodyOf(e));
      return b && typeof b === 'object' && !Array.isArray(b) ? { b, nums: topNumbers(bodyOf(e)) } : { b: {}, nums: new Map() };
    } catch {
      return { b: {}, nums: new Map() };
    }
  };
  const nOf = (p) => intOf(p.b, p.nums, 'n') ?? -1;
  const byHash = new Map(entries.map((e) => [entryHash(e), e]));
  const trusted = new Set();
  let trustedN = -1;
  if (trustedHead != null && byHash.has(trustedHead)) {
    trustedN = nOf(parse(byHash.get(trustedHead)));
    for (let h = trustedHead; typeof h === 'string' && byHash.has(h) && !trusted.has(h); h = parse(byHash.get(h)).b.prev) trusted.add(h);
  }
  const seen = new Set();
  // per watch, the member who last confirmed it if not its manager (see _confirmedBy in roster.dart)
  const confirmedBy = new Map();
  const add = (dev, b, role, by, n, verified = true) => {
    st.removed.delete(dev);
    delete st.removedEpoch[dev];
    confirmedBy.delete(dev);
    st.members[dev] = st.ever[dev] = { device: dev, box: b.box, sig: b.sig, role, addedBy: by, n, verified, ...(role === WATCH && typeof b.of === 'string' ? { of: b.of } : {}) };
  };
  const remove = (dev, i) => {
    const gone = (d) => { delete st.members[d]; st.removed.add(d); st.removedEpoch[d] = st.epoch; };
    gone(dev);
    // whoever leaves takes the watches they manage along (a confirmer under the earlier rule included, so existing rosters keep
    // the same members); a watch linked to them but managed by someone else becomes standalone again
    for (const m of Object.values(st.members)) {
      if (m.role !== WATCH) continue;
      if ((confirmedBy.get(m.device) ?? m.addedBy) === dev) gone(m.device);
      else if (m.of === dev) { const { of, ...rest } = m; st.members[m.device] = st.ever[m.device] = rest; }
    }
    st.minEnrollEpoch = st.epoch + 1;
    st.lastRemoveN = i;
  };
  for (const e of entries) {
    const hash = entryHash(e);
    // a lone surrogate becomes U+FFFD when signed: two bodies, one hash; rejected before it counts as seen
    if (hasLoneSurrogate(bodyOf(e))) { st.rejected.push({ hash, n: nOf(parse(e)), reason: t('roster.incomplete') }); continue; }
    if (seen.has(hash)) continue;
    seen.add(hash);
    const i = st.hashes.length;
    const p = parse(e);
    const b = p.b, int = (k) => intOf(b, p.nums, k);
    const s = e && e.s && typeof e.s === 'object' && !Array.isArray(e.s) ? e.s : {};
    const msg = signed(bodyOf(e));
    const by = b.by, author = typeof by === 'string' ? st.members[by] : undefined;
    const sigBy = (pk) => verifySig(pk, msg, s.by);
    const n = nOf(p), tt = int('t');
    const fail = (r) => { st.rejected.push({ hash, n, reason: r }); };
    if (trustedHead != null && trustedN < 0) { fail(t('roster.notTrusted')); continue; }
    if (n >= 0 && n <= trustedN && !trusted.has(hash)) { fail(t('roster.notTrusted')); continue; }
    // Strict types, as in roster.dart _check: everything is validated before the state changes, so a rejected
    // entry never has an effect.
    if (int('v') !== 1 || b.c !== circle) { fail(t('roster.otherCircle')); continue; }
    if (int('n') !== i) { fail(t('roster.order')); continue; }
    if ((b.prev ?? null) !== head()) { fail(t('roster.chainBroken')); continue; }
    if (typeof by !== 'string' || tt === undefined) { fail(t('roster.incomplete')); continue; }
    // every other integer field, whatever the op: present means a safe integer, or the whole entry is invalid
    if (INT_FIELDS.some((k) => b[k] != null && int(k) === undefined)) { fail(t('roster.incomplete')); continue; }
    const hasKeys = typeof b.dev === 'string' && typeof b.box === 'string' && typeof b.sig === 'string';
    let reason = null;
    switch (b.op) {
      case 'create':
        if (i !== 0) reason = t('roster.secondStart');
        else if (!hasKeys) reason = t('roster.incomplete');
        else if (b.dev !== by || !sigBy(b.sig)) reason = t('roster.badSig');
        else { st.enrollOpen = false; add(by, b, 'admin', by, i); }
        break;
      case 'enroll': {
        if (!st.enrollOpen) { reason = t('roster.enrollClosed'); break; }
        if (!hasKeys) { reason = t('roster.incomplete'); break; }
        if (b.dev !== by || !sigBy(b.sig)) { reason = t('roster.badSig'); break; }
        if (st.members[by]) { reason = t('roster.duplicate'); break; }
        const ep = int('e');
        if (ep === undefined) { reason = t('roster.incomplete'); break; }
        if (ep < st.epoch || ep < st.minEnrollEpoch) { reason = t('roster.oldKey'); break; }
        const key = Object.prototype.hasOwnProperty.call(keys, ep) ? keys[ep] : undefined;
        let verified;
        if (key) {
          if (!macEquals(b.mac, enrollMac(key, circle, by, b.box, b.sig))) { reason = t('roster.fakeKey'); break; }
          verified = true;
        } else verified = trusted.has(hash);
        // only an enrolment checked against the key moves the epoch
        if (key && ep > st.epoch) st.epoch = ep;
        if (ep > st.claimedEpoch) st.claimedEpoch = ep;
        add(by, b, safeRole(b.role), by, i, verified);
        break;
      }
      case 'invite': {
        const uses = b.uses == null ? 1 : int('uses'), exp = b.exp == null ? 0 : int('exp');
        if (!author?.verified || author.role === WATCH) reason = t('roster.inviteOutside');
        else if (!sigBy(author.sig)) reason = t('roster.badSig');
        else if (typeof b.ipk !== 'string' || st.invites[b.ipk]) reason = t('roster.badInvite');
        else if (uses === undefined || exp === undefined) reason = t('roster.incomplete');
        else st.invites[b.ipk] = { by, uses, used: 0, exp, n: i, role: b.role == null ? null : safeRole(b.role) };
        break;
      }
      case 'add': {
        const dev = b.dev;
        if (!hasKeys) { reason = t('roster.incomplete'); break; }
        if (st.members[dev]) { reason = t('roster.duplicate'); break; }
        if (typeof b.inv === 'string') {
          const inv = st.invites[b.inv];
          // for new invites (with a role) the join time is at least what the roster already reached
          const floor = st.lastT - INVITE_SKEW_MS;
          const when = inv?.role != null && floor > tt ? floor : tt;
          if (!inv) reason = t('roster.unknownInvite');
          else if (inv.used >= inv.uses || st.revokedInvites.has(b.inv)) reason = t('roster.inviteUsed');
          else if (inv.exp > 0 && when > inv.exp) reason = t('roster.inviteExpired');
          else if (by !== dev) reason = t('roster.incomplete');
          else if (!verifySig(b.inv, msg, s.inv)) reason = t('roster.badInviteSig');
          else if (!verifySig(b.sig, msg, s.self)) reason = t('roster.badDeviceSig');
          // the role comes from the inviter, never from the joiner
          else { inv.used++; add(dev, b, inv.role ?? safeRole(b.role), inv.by, i); }
        } else if (!author?.verified) reason = t('roster.addedOutside');
        else if (!sigBy(author.sig)) reason = t('roster.badSig');
        else if (author.role === WATCH) reason = t('roster.addedOutside');
        // a watch is only linked by the person themselves, to themselves
        else if (b.role === WATCH && b.of != null && b.of !== by) reason = t('roster.addedOutside');
        // a new phone admitted via the phone number never becomes more than a member or child; only an admin
        // makes an admin (otherwise any member, or an unproven phone, mints one that revokes others' invites)
        else {
          const role = b.via === 'phone' ? safeRole(b.role) : typeof b.role === 'string' ? b.role : 'member';
          add(dev, b, role === 'admin' && author.role !== 'admin' ? 'member' : role, by, i);
        }
        break;
      }
      case 'confirm': {
        const m = typeof b.dev === 'string' ? st.members[b.dev] : undefined;
        if (!author?.verified || !m) reason = t('roster.badConfirm');
        else if (!sigBy(author.sig)) reason = t('roster.badSig');
        else if (b.sig !== m.sig || b.box !== m.box) reason = t('roster.keysMismatch');
        // a watch confirms nobody; the entry stays in the chain without effect
        else if (author.role === WATCH && b.dev !== by) st.ignored.push({ n: i, reason: 'confirmed_by_watch' });
        else {
          // a confirmation verifies; it never changes who manages the member
          st.members[b.dev] = st.ever[b.dev] = { ...m, verified: true };
          if (by === m.addedBy) confirmedBy.delete(b.dev);
          else confirmedBy.set(b.dev, by);
          // seal: a verified member confirms itself with `seal: true` and closes enrolment for good
          if (b.seal === true && b.dev === by && author.role !== WATCH) st.enrollOpen = false;
        }
        break;
      }
      case 'remove': {
        const signer = author || (by === b.dev ? st.members[b.dev] : null);
        if (typeof b.dev !== 'string') reason = t('roster.incomplete');
        else if (!signer) reason = t('roster.removedOutside');
        else if (!sigBy(signer.sig)) reason = t('roster.badSig');
        // only a verified, non-watch member removes someone else; the entry stays in the chain without effect
        else if (by !== b.dev && (!signer.verified || signer.role === WATCH)) st.ignored.push({ n: i, reason: 'removed_without_right' });
        else remove(b.dev, i);
        break;
      }
      case 'link': {
        // link a watch to yourself (only whoever manages it) or unlink it (also the linked person)
        const w = typeof b.dev === 'string' ? st.members[b.dev] : undefined;
        const may = (manager) => (b.of != null ? b.of === by && by === manager : by === w.of || by === manager);
        if (!author?.verified || author.role === WATCH || !w || w.role !== WATCH) reason = t('roster.incomplete');
        else if (!sigBy(author.sig)) reason = t('roster.badSig');
        else if (!may(w.addedBy)) {
          // under an earlier rule a confirmer became the manager and could link: kept in the chain without effect
          if (may(confirmedBy.get(b.dev) ?? w.addedBy)) st.ignored.push({ n: i, reason: 'linked_by_confirmer' });
          else reason = t('roster.addedOutside');
        } else {
          const { of, ...rest } = w;
          st.members[b.dev] = st.ever[b.dev] = b.of != null ? { ...rest, of: b.of } : rest;
        }
        break;
      }
      case 'keys': {
        const ep = int('e');
        if (!author?.verified || author.role === WATCH) reason = t('roster.keyOutside');
        else if (!sigBy(author.sig)) reason = t('roster.badSig');
        else if (ep === undefined || !Array.isArray(b.to) || ep <= st.epoch) reason = t('roster.badKey');
        else if (b.to.some((d) => typeof d !== 'string' || !st.members[d])) reason = t('roster.keyForOutsider');
        else {
          // revoking invites rides along with the new key, as in roster.dart: only the inviter's own invites, or
          // any as an admin; anything else in the list is ignored
          if (Array.isArray(b.revoke)) {
            for (const ipk of b.revoke) {
              const inv = typeof ipk === 'string' ? st.invites[ipk] : undefined;
              if (inv && (inv.by === by || author.role === 'admin')) st.revokedInvites.add(ipk);
            }
          }
          st.epoch = ep;
          if (ep > st.claimedEpoch) st.claimedEpoch = ep;
          st.keyEntries[ep] = { by, to: new Set(b.to), kc: typeof b.kc === 'string' ? b.kc : null, n: i };
        }
        break;
      }
      default:
        reason = t('roster.unknownOp');
    }
    if (reason) { fail(reason); continue; }
    st.hashes.push(hash);
    st.entries.push(e);
    if (tt > st.lastT) st.lastT = tt;
  }
  if (trustedHead != null && !st.hashes.includes(trustedHead)) {
    // the vouched-for entry is missing or did not survive verification: nothing here can be trusted
    const out = newState(circle);
    out.anchorMissing = true;
    out.rejected = [...st.rejected, ...st.entries.map((e) => ({ hash: entryHash(e), n: nOf(parse(e)), reason: t('roster.notTrusted') }))];
    return finish(out);
  }
  return finish(st);
}

/**
 * Whether device joined the roster by enrolment, i.e. was in the circle before the roster existed; as carriedOver()
 * in message_rules.dart. Only such a member ever wrote unsigned messages.
 */
export function carriedOver(st, device) {
  const m = st?.ever[device];
  if (!m || !(m.n >= 0 && m.n < st.entries.length)) return false;
  try {
    return JSON.parse(bodyOf(st.entries[m.n])).op === 'enroll';
  } catch {
    return false;
  }
}

function newState(circle) {
  return {
    circle, members: dict(), ever: dict(), removed: new Set(), removedEpoch: dict(), invites: dict(), keyEntries: dict(),
    hashes: [], entries: [], rejected: [], ignored: [], revokedInvites: new Set(), epoch: 0, claimedEpoch: 0, minEnrollEpoch: 0, enrollOpen: true,
    lastRemoveN: null, lastT: 0, anchorMissing: false,
  };
}

function finish(st) {
  st.n = st.hashes.length - 1;
  st.head = st.hashes.length ? st.hashes[st.hashes.length - 1] : null;
  st.ok = st.rejected.length === 0;
  st.problems = st.rejected.map((r) => `entry ${r.n + 1}: ${r.reason}`);
  // rejected entries at the position of the next entry: named when writing
  st.overruled = st.rejected.filter((r) => r.n === st.n + 1).map((r) => r.hash);
  // a member was removed and no new circle key was recorded since
  st.rekeyPending = st.lastRemoveN != null && !Object.values(st.keyEntries).some((k) => k.n > st.lastRemoveN);
  return st;
}

/**
 * May a key box be accepted? Same rules as keyBoxTrusted() in roster.dart: signed by a verified member that is neither
 * a watch nor a web dashboard and not suspect by rosterPolicy (nor the epoch's `keys` entry); the author named in the `keys` entry of that epoch; a current member at most one epoch ahead of what is
 * known; a former member only for epochs before its removal. localEpoch: highest epoch this browser holds.
 */
export function keyBoxTrusted(st, circle, epoch, device, box, by, sig, localEpoch = 0) {
  if (!st || st.anchorMissing || typeof by !== 'string' || typeof sig !== 'string') return false;
  const m = st.ever[by];
  // a web dashboard only reads: it never hands out a circle key
  if (!m || !m.verified || m.role === WATCH || m.role === 'viewer') return false;
  if (!verifySig(m.sig, keyBoxMessage(circle, epoch, device, box), sig)) return false;
  // local policy (rosterPolicy): nothing from a suspect device, nor any box of a key a suspect entry introduced
  const policy = rosterPolicy(st);
  if (Object.hasOwn(policy.suspect, by) || suspectEpoch(st, policy, epoch)) return false;
  const k = st.keyEntries[epoch];
  if (k && k.to.has(device)) return k.by === by;
  if (st.members[by]?.sig === m.sig) {
    if (k) return true;
    return epoch <= Math.max(st.epoch, st.claimedEpoch, localEpoch) + 1;
  }
  const until = st.removedEpoch[by];
  return until != null && epoch <= until;
}

/**
 * One value of `ka` in a `keys` entry, as keyAnchorMac() in roster.dart: a MAC under the circle key of epoch `under`
 * over the entry's place in the chain, its author and its epoch.
 */
export const keyAnchorMac = (key, circle, { n, prev, by, epoch, under }) =>
  b64urlEncode(hmac(sha256, key, enc.encode(`kring-ka1|${circle}|${n}|${prev}|${by}|${epoch}|${under}`)));

/**
 * Is the roster anchored for this browser? The trusted head from the invite link or pairing is part of it, or a
 * `keys` entry carries a key anchor made with a key this browser received directly from a member (commitmentAnchor).
 * Without an anchor no circle key from the server is accepted.
 */
export function rosterAnchored(st, trustedHead, keys = {}) {
  if (!st || st.anchorMissing || !st.entries.length) return false;
  if (trustedHead && st.hashes.includes(trustedHead)) return true;
  return commitmentAnchor(st, keys) != null;
}

/**
 * The trust anchor this browser moves on to after verifying the roster, or null: the newest head, once the chain still
 * holds the head it trusted, verifies without a single rejected entry, lists this browser and has no unverified member
 * (an enrolment it could not check by key must not become trusted this way). The browser keeps no roster of its own;
 * moving the anchor gives it what an app's stored roster gives: from then on a fork from before that head trusts
 * nobody (anchorMissing), so the server cannot show it an older branch in which a removed member is still in.
 */
export function advancedTrust(st, trust, device) {
  if (!st || !trust || typeof trust.head !== 'string' || st.anchorMissing || !st.ok || st.head == null) return null;
  if (!st.members[device] || Object.values(st.members).some((m) => !m.verified)) return null;
  if (!(st.n > trust.n) || !st.hashes.includes(trust.head)) return null;
  return { n: st.n, head: st.head };
}

/**
 * Hash of the latest `keys` entry with a key anchor (`ka`) made with a key we hold, or null; as commitmentAnchor() in
 * roster.dart. The key commitment (`kc`) alone never anchors: the server can copy that hash.
 */
export function commitmentAnchor(st, keys) {
  let best = -1;
  for (const [e, k] of Object.entries(st.keyEntries)) {
    if (k.n <= best || k.n >= st.entries.length) continue;
    const b = bodyJson(st.entries[k.n]), ka = b.ka;
    if (!ka || typeof ka !== 'object' || Array.isArray(ka)) continue;
    for (const [label, key] of Object.entries(keys)) {
      const under = Number(label);
      if (!Number.isSafeInteger(under) || !Object.hasOwn(ka, String(under)) || typeof ka[String(under)] !== 'string') continue;
      if (!macEquals(ka[String(under)], keyAnchorMac(key, st.circle, { n: k.n, prev: b.prev, by: b.by, epoch: Number(e), under }))) continue;
      best = k.n;
      break;
    }
  }
  return best < 0 ? null : st.hashes[best];
}

/** Next entry, signed with seed (and optionally the invite key). */
export function rosterEntry(st, op, by, fields, { seed, selfSeed, inviteSeed }) {
  const body = JSON.stringify({ v: 1, c: st.circle, n: st.n + 1, prev: st.head, t: Date.now(), op, by, ...fields });
  const msg = signed(body);
  const s = {};
  if (inviteSeed) s.inv = sign(inviteSeed, msg);
  else s.by = sign(seed, msg);
  if (selfSeed) s.self = sign(selfSeed, msg);
  return { b: body, s };
}

/** Entry number of the invite from the link (or null: forged roster). */
export function inviteAnchor(entries, ipk, short) {
  const e = inviteAnchorEntry(entries, ipk, short);
  return e ? JSON.parse(e.b).n : null;
}

/** The invite entry from the link; its hash is the trusted head. */
export function inviteAnchorEntry(entries, ipk, short) {
  for (const e of entries) {
    try {
      const b = JSON.parse(e.b);
      if (b.op === 'invite' && b.ipk === ipk && entryShortHash(entryHash(e)) === short) return e;
    } catch { /* skip */ }
  }
  return null;
}

// ------------------------------------------- invites, as invite_rules.dart

/** An invite link is usable for at most this long after its `invite` entry (inviteMaxAge). */
export const INVITE_MAX_AGE_MS = 72 * 3600 * 1000;
/** Members other than the inviter and the last joiner wait this long before they rotate (inviteRotationGrace). */
export const INVITE_ROTATION_GRACE_MS = 3600 * 1000;

const bodyJson = (e) => {
  try {
    const b = JSON.parse(bodyOf(e));
    return b && typeof b === 'object' && !Array.isArray(b) ? b : {};
  } catch {
    return {};
  }
};
const intOr0 = (v) => (Number.isSafeInteger(v) ? v : 0);

/** Every invite in the roster, oldest first; as invitesOf() in invite_rules.dart. */
export function invitesOf(st) {
  const lastKeys = Object.values(st.keyEntries).reduce((a, k) => Math.max(a, k.n), -1);
  const bodies = st.entries.map(bodyJson);
  const joins = new Map();
  for (const b of bodies) {
    if (b.op === 'add' && typeof b.inv === 'string' && st.invites[b.inv]) {
      if (!joins.has(b.inv)) joins.set(b.inv, []);
      joins.get(b.inv).push({ device: b.dev, t: intOr0(b.t) });
    }
  }
  const out = [];
  for (const [ipk, i] of Object.entries(st.invites)) {
    const created = i.n >= 0 && i.n < bodies.length ? intOr0(bodies[i.n].t) : 0;
    const cap = created + INVITE_MAX_AGE_MS;
    const joined = joins.get(ipk) ?? [];
    out.push({
      ipk, by: i.by, uses: i.uses, n: i.n, created, deadline: i.exp > 0 ? Math.min(i.exp, cap) : cap,
      revoked: st.revokedInvites.has(ipk), joined, keyedAfter: lastKeys > i.n, full: joined.length >= i.uses,
      // its link holds no circle key (`kl: 1`): nothing leaked with the link, so no key is replaced for it
      keyless: i.n >= 0 && i.n < bodies.length && bodies[i.n].kl === 1,
    });
  }
  return out.sort((a, b) => a.n - b.n);
}

/**
 * Must [me] replace the circle key because an invite made under it is spent? Exactly inviteRotationDue() in
 * invite_rules.dart: last place used (inviter or last joiner at once), expired at most 72 h after it was made (inviter at
 * once), anyone else after an hour; a revoked invite comes with its own new key. Never for an invite whose link holds
 * no circle key.
 */
export function inviteRotationDue(st, me, now) {
  if (!st || st.anchorMissing) return false;
  const mine = st.members[me];
  if (!mine || !mine.verified || mine.role === WATCH) return false;
  for (const i of invitesOf(st)) {
    if (i.keyedAfter || i.revoked || i.keyless) continue;
    let at;
    if (i.full) {
      // an invite without places (uses 0) is spent from the start
      const last = i.uses > 0 ? i.joined[i.uses - 1] : null;
      if (i.by === me || last?.device === me) return true;
      at = last?.t ?? i.created;
    } else if (now > i.deadline) {
      if (i.by === me) return true;
      at = i.deadline;
    } else continue;
    if (at > now || now - at > INVITE_ROTATION_GRACE_MS) return true;
  }
  return false;
}

// ------------------------------------------- local policy, as roster_policy.dart

/** Why an entry is suspect; as SuspectReason in roster_policy.dart. */
export const SUSPECT = Object.freeze({
  viewer: 'viewer', suspectAuthor: 'suspect_author', removedInviter: 'removed_inviter', staleInvite: 'stale_invite', suspectInviter: 'suspect_inviter',
  removedMember: 'removed_member', noAuthority: 'no_authority', removedUnproven: 'removed_unproven',
});

/** How long a phone admitted via the number waits for its proof; as phoneJoinProof in phone_join.dart. */
const PHONE_JOIN_PROOF_MS = 24 * 3600 * 1000;

/**
 * Entries the roster rules accept (every app version reads the same roster) but no honest app writes; exactly
 * rosterPolicy() in roster_policy.dart, where the reasoning is. Returns { acts: [{n, op, by, dev, epoch, reason}],
 * suspect: {device: reason} }: suspect admissions and changes by web dashboards or suspect devices, and the devices whose
 * latest admission is suspect and not cleared by a `confirm` of a member that vouches. Pure, without a clock.
 */
export function rosterPolicy(st) {
  const acts = [];
  const suspect = dict();
  const viewer = new Set(), watch = new Set(), phoneUnconfirmed = new Set();
  const adder = new Map(), removedAt = new Map(), invites = new Map();
  // devices removed by someone else (allowed to), with the entry number, until a member adds them back directly
  const removedByOther = new Map();
  // Roster role per device, the own devices an add ties it to (`for`), an administrator's own new devices
  const role = new Map(), ownOf = new Map(), inherits = new Set();
  const ignored = new Set((st?.ignored || []).map((r) => r.n));
  const bodies = (st?.entries || []).map(bodyJson);
  const trustedEntry = [];
  // Per unconfirmed phone the claimed start of its number chain, and the devices it brought in while unconfirmed
  const phoneAt = new Map(), brought = new Map();
  const tOf = (b) => (Number.isSafeInteger(b.t) ? b.t : 0);
  const untrusted = (d) => viewer.has(d) || Object.hasOwn(suspect, d);
  const vouches = (d) => !untrusted(d) && !watch.has(d) && !phoneUnconfirmed.has(d);
  const admin = (d) => role.get(d) === 'admin' || (inherits.has(d) && !phoneUnconfirmed.has(d));
  const own = (a, b) => !!(ownOf.get(a)?.has(b) || ownOf.get(b)?.has(a));
  const mayRemove = (by, dev) =>
    admin(by) || adder.get(dev) === by || own(by, dev) || (phoneUnconfirmed.has(dev) && role.get(by) !== 'child') || !(role.get(by) === 'child' || admin(dev));
  const act = (i, b, reason, dev = null, epoch = null) => acts.push({ n: i, op: b.op, by: b.by, dev, epoch, reason });
  const stale = (ipk, j) => {
    const inv = invites.get(ipk);
    const created = tOf(bodies[inv.n]);
    const cap = created + INVITE_MAX_AGE_MS;
    const exp = st.invites[ipk]?.exp ?? 0;
    const deadline = exp > 0 ? Math.min(exp, cap) : cap;
    let latest = tOf(bodies[j]);
    // the server keeps a keyless invite (`kl`) open at a new key: a later join on it is as valid as the first
    const keysVoid = bodies[inv.n].kl !== 1;
    for (let k = inv.n + 1; k < j; k++) {
      if (!trustedEntry[k]) continue;
      const e = bodies[k];
      if ((e.op === 'keys' && keysVoid) || (e.op === 'remove' && e.dev !== e.by && !ignored.has(k))) return SUSPECT.staleInvite;
      latest = Math.max(latest, tOf(bodies[k]));
    }
    return latest > deadline + INVITE_SKEW_MS ? SUSPECT.staleInvite : null;
  };
  const admit = (dev, by, reason = null, { isViewer = false, isWatch = false, viaPhone = false, at = null } = {}) => {
    adder.set(dev, by);
    phoneAt.delete(dev);
    if (viaPhone && at != null) phoneAt.set(dev, at);
    if (dev !== by && phoneUnconfirmed.has(by)) {
      if (!brought.has(by)) brought.set(by, new Set());
      brought.get(by).add(dev);
    }
    if (reason != null) suspect[dev] = reason;
    else delete suspect[dev];
    for (const [set, on] of [[viewer, isViewer], [watch, isWatch], [phoneUnconfirmed, viaPhone]]) on ? set.add(dev) : set.delete(dev);
  };
  // Every device a removed unconfirmed phone brought in that still stands on that admission is suspect, down the chain
  const taint = (phone) => {
    const todo = [phone];
    const seen = new Set([phone]);
    while (todo.length) {
      const p = todo.pop();
      const devs = brought.get(p) || new Set();
      brought.delete(p);
      for (const d of devs) {
        if (seen.has(d)) continue;
        seen.add(d);
        if (adder.get(d) !== p || Object.hasOwn(suspect, d) || !phoneUnconfirmed.has(d)) continue;
        suspect[d] = SUSPECT.removedUnproven;
        todo.push(d);
      }
    }
  };
  for (let i = 0; i < bodies.length; i++) {
    const b = bodies[i];
    const by = b.by;
    const dev = typeof b.dev === 'string' ? b.dev : null;
    trustedEntry.push(!untrusted(by));
    if (ignored.has(i)) continue;
    const authorReason = viewer.has(by) ? SUSPECT.viewer : SUSPECT.suspectAuthor;
    switch (b.op) {
      case 'create':
      case 'enroll':
        admit(dev, by);
        role.set(dev, b.op === 'create' ? 'admin' : safeRole(b.role));
        ownOf.delete(dev);
        inherits.delete(dev);
        break;
      case 'invite':
        invites.set(b.ipk, { n: i, by, bad: untrusted(by), admin: admin(by) });
        if (untrusted(by)) act(i, b, authorReason);
        break;
      case 'add':
        if (typeof b.inv === 'string') {
          const inv = invites.get(b.inv);
          const out = removedByOther.get(dev);
          const reason = inv.bad
            ? SUSPECT.suspectInviter
            : (removedAt.get(inv.by) ?? -1) > inv.n
              ? SUSPECT.removedInviter
              : (stale(b.inv, i) ?? (out != null && !(inv.admin && inv.n > out) ? SUSPECT.removedMember : null));
          role.set(dev, st.invites[b.inv]?.role ?? safeRole(b.role));
          ownOf.delete(dev);
          inherits.delete(dev);
          admit(dev, inv.by, reason, { viaPhone: phoneUnconfirmed.has(inv.by), at: phoneAt.get(inv.by) ?? null });
          if (reason != null) act(i, b, reason, dev);
        } else {
          const reason = untrusted(by) ? authorReason : null;
          if (reason == null) removedByOther.delete(dev);
          const phone = b.via === 'phone';
          const given = phone ? safeRole(b.role) : typeof b.role === 'string' ? b.role : 'member';
          role.set(dev, given === 'admin' && role.get(by) !== 'admin' ? 'member' : given);
          const mine = new Set(Array.isArray(b.for) ? b.for.filter((f) => typeof f === 'string') : []);
          ownOf.set(dev, mine);
          if ((mine.has(by) && admin(by)) || (phone && [...mine].some(admin))) inherits.add(dev);
          else inherits.delete(dev);
          admit(dev, by, reason, {
            isViewer: b.via !== 'phone' && b.role === 'viewer',
            isWatch: b.via !== 'phone' && b.role === WATCH,
            viaPhone: b.via === 'phone' || phoneUnconfirmed.has(by),
            at: phone ? tOf(b) : (phoneAt.get(by) ?? null),
          });
          if (reason != null) act(i, b, reason, dev);
        }
        break;
      case 'confirm':
        if (dev === by) break;
        if (untrusted(by)) act(i, b, authorReason, dev);
        else if (vouches(by)) { delete suspect[dev]; phoneUnconfirmed.delete(dev); }
        break;
      case 'link':
        if (untrusted(by)) act(i, b, authorReason, dev);
        break;
      case 'remove':
        removedAt.set(dev, i);
        if (dev === by) break;
        if (untrusted(by)) {
          if (adder.get(dev) !== by) act(i, b, authorReason, dev);
        } else if (!mayRemove(by, dev)) act(i, b, SUSPECT.noAuthority, dev);
        else {
          removedByOther.set(dev, i);
          const at = phoneAt.get(dev);
          if (phoneUnconfirmed.has(dev) && at != null && tOf(b) - at < PHONE_JOIN_PROOF_MS) taint(dev);
        }
        break;
      case 'keys':
        if (untrusted(by)) act(i, b, authorReason, null, b.e);
        break;
    }
    // a suspect entry never moves an invite's deadline either
    if (acts.length && acts[acts.length - 1].n === i) trustedEntry[i] = false;
  }
  return { acts, suspect };
}

/** Whether the `keys` entry for epoch is a suspect act (as RosterPolicy.suspectEpoch in Dart). */
export function suspectEpoch(st, policy, epoch) {
  const k = st.keyEntries[epoch];
  return !!k && policy.acts.some((a) => a.n === k.n && a.op === 'keys');
}
