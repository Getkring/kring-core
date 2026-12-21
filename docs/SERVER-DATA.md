# What the Kring server stores

This document lists the server's database schema as it stands after all migrations, with each column classified. It was
written from the server's migration list and its clean-up code. **The server code is not part of this repository**, so
you cannot check this document against the running server; see THREAT-MODEL.md, "What cannot be verified from this
code". It contains no real data.

Classification:

- **plain**: readable by the server and by anyone with access to the database.
- **E2EE**: encrypted on the clients with keys the server does not have; opaque to the server.
- **hashed**: a one-way hash or keyed hash of a value; the original is not stored. Whether it can be reversed depends on
  the input space (noted where relevant).
- **server-encrypted**: encrypted with a key the server itself holds; the server can read it.
- **aggregate**: counts or totals without per-person identifiers.

Retention is listed only where the server code deletes data by time or by event; "no clean-up" means rows stay until the
row they belong to is deleted (for example a circle or device; most tables cascade on delete).

## Circles and messages

### `envelopes`: the encrypted messages

| Column | Class | Notes |
| --- | --- | --- |
| `cursor` | plain | Server sequence number |
| `id` | plain | UUIDv7 chosen by the client; encodes the client's clock time |
| `circle_id`, `sender_device` | plain | Which device wrote to which circle |
| `key_epoch`, `seq` | plain | Key epoch and sender sequence number |
| `type` | plain | `loc_batch`, `status`, `sos`, `place`, `event`, `circle`, `alert`, `notify`, `profile` |
| `body` | E2EE | Nonce, ciphertext and tag; length reveals the 256-byte padding bucket |
| `received_at` | plain | Server receive time |

Retention (hourly clean-up): `loc_batch`, `status`, `sos`, `event`, `alert` and `notify` after 30 days (configurable,
never more than 30); in friends circles the same types after 24 hours; only the newest `profile` per member and the
newest `circle` per circle are kept; messages of members who left are deleted (except `place` and `circle`, and except
when a newer device of the same person is still a member). `place` envelopes have no time limit.

### `circles`

| Column | Class | Notes |
| --- | --- | --- |
| `id`, `created_by`, `created_at` | plain | |
| `kind` | plain | `family` or `friends` |
| `plan`, `plan_until` | plain | Subscription plan of the circle |
| `key_epoch`, `rotation_needed` | plain | Current key epoch; whether a key rotation is due |

Deleted when no members are left. Circle name, emoji, colour and photo are not columns: they travel as E2EE `circle`
envelopes.

### `circle_members`

`circle_id`, `device_id`, `role` (`admin`, `member`, `viewer`, `child`, `watch`), `joined_at`, `age_band` (`u13` or
`13to16` for children), `may_hide` (a child may use ghost mode), `paired_by` (who linked a web dashboard; for a member
admitted on a new phone after a member approved its request with that phone's QR code, the oldest proven device of the
same number already in the circle, which itself approves nothing; a pairing never changes it for a member),
`admitted_proven` (in the circle by a human decision: created it, joined on an invite of a proven member, or admitted by QR
code), `admin_after_proof` (a new phone of an administrator admitted via its number without a QR code: a member until it is
proven, then administrator again), `rejoin` (a signed request to come back, opaque), `last_shared_on` and `last_sent_on` (the last UTC
day on which this member's device sent a location envelope, and any envelope, into this circle: dates only, overwritten
by the next day, used to count active circles): all **plain**.
Members unseen for 182 days are removed (never leaving a family without an adult); abandoned and duplicate installations
are removed by further clean-up rules.

### `roster`: the signed membership log

| Column | Class | Notes |
| --- | --- | --- |
| `circle_id`, `n`, `seq`, `created_at` | plain | |
| `body` | plain (signed) | The entry JSON: device ids, public keys, roles, operation, times, invite public keys, epochs, key commitments and MACs. **Signed, not encrypted** |
| `sigs` | plain | Ed25519 signatures |
| `hash` | plain | Entry hash |

No time-based clean-up.

### `circle_keys` and `circle_key_approvals`: key boxes

`box` is **E2EE** (a circle key sealed to one device). `circle_id`, `epoch`, `device_id`, `created_by`, `created_at`
are **plain**; `sig` (Ed25519 signature) and `auth` (QR approval MAC) are **plain** values that do not reveal the key.
`circle_key_approvals` rows are deleted after their time-to-live or when sender or target is no longer a member;
`circle_keys` has no time-based clean-up.

### `invites`

`code_hash` is **hashed** (SHA-256 of a random 16-byte one-time code). `circle_id`, `created_by`, `role`, `uses_left`,
`expires_at`, `age_band`, `created_at` are **plain**. Deleted when expired or used up, when their creator leaves, and all of a
circle's open invites when someone is removed by another member or a new circle key is made. The fragment of an invite link, with
the invite key and, in a link from an earlier app, the circle key, is never sent to the server (browsers do not send the
URL fragment).

### `device_requests`, `circle_denied`

Plain ids and times: a new device of a known person waiting to be admitted, and devices refused or removed from a circle.
Requests are deleted on admission, on leaving or when the device is removed. A device removed by someone else, or another
phone with its verified number, joins that circle again only on an invite an administrator made after the removal.
`circle_denied.phone_ref` is **hashed**: SHA-256 over a fixed label and the account's slow number key (`accounts.phone_key`),
never the number; reversing it costs as much as reversing `phone_key`. It keeps the denial when the device or the whole
account is deleted, so a reinstall with the same number stays out too; `device_id` then remains as a plain id without the
device. Retention: with the circle, or after a year (hourly clean-up).

### `circle_left`

`circle_id`, `device_id`, `at`: all **plain**. A device that left or was removed from a circle, and when. For a week
such a device may still read the circle's roster up to its own signed removal, so its app can close the circle instead of
reporting it unreachable. Ids and a time only. Deleted after 8 days (hourly clean-up), and with the circle or device.

## Devices and accounts

### `devices`

| Column | Class | Notes |
| --- | --- | --- |
| `id`, `platform`, `created_at`, `last_seen_at`, `revoked_at` | plain | `platform`: `android`, `ios`, `web`, `wear` |
| `token_hash`, `prev_token_hash` | hashed | SHA-256 of the device's bearer token (and of the previous one after a restore) |
| `box_pk`, `sig_pk` | plain | Public keys (X25519, Ed25519) |
| `account_id` | plain | Link to a phone-number account, if any |
| `push_token`, `push_updated_at`, `push_gone_at`, `push_token_from` | plain | Firebase Cloud Messaging token and its history |
| `location_push_token`, `location_push_env`, `location_push_at`, `location_push_token_from` | plain | Apple Location Push token (iOS) |
| `managed_by`, `linked_to` | plain | Watch management and link |
| `app_version`, `lang` | plain | App version and language |
| `moved_at`, `linked_at`, `vouched_at`, `vouched_by` | plain | Device move and phone-join proof state |
| `install_hash` | hashed | HMAC-SHA256 under a server secret of the client's install code (itself a SHA-256 hash) |
| `session_until` | plain | End of a session-only web dashboard |

### `accounts`

| Column | Class | Notes |
| --- | --- | --- |
| `id`, `created_at`, `phone_compat` | plain | |
| `phone_key` | hashed | Argon2id (64 MiB) of HMAC(server pepper, phone number). Phone numbers are a small input space; the slow hash makes reversal expensive, not impossible |
| `phone_hmac` | hashed | Older fast HMAC, kept only until the server migrates the account, then cleared |

The phone number itself is not stored, but the server receives it in plain text to send the SMS login code (section
"Transient data" below).

### `phone_codes`, `phone_sends`, `sms_daily`

`phone_key`, `code_hash`, `src`, `net`, `install` are **hashed** (`src`/`net` are tags of the requesting IP address or
network, keyed with a random key held only in memory, so they cannot be recomputed from the database). Counters and
times are **plain**. Retention: `phone_codes` one hour after expiry (codes are valid 10 minutes), `phone_sends` 48 hours,
`sms_daily` (one count per day) 7 days.

### `device_attest`, `attest_daily`

Latest genuine-app verdict per device (verdict, reason, app version, device integrity, and for iOS the App Attest public
key and counter): **plain**. `attest_daily`: **aggregate**. No clean-up found.

## Personal vault

| Table | Column | Class | Notes |
| --- | --- | --- | --- |
| `vault_blobs` | `body` | E2EE | Padded to a power of two |
| | `name` | hashed | HMAC under the vault key; opaque to the server |
| | `account_id`, `kind` (`rec`/`day`), `version`, `day`, `updated_at` | plain | `day` is the date of a history block |
| `vault_escrow` | `box` | E2EE | Vault key (or vault key XOR share) under a circle key |
| | `circle_id`, `account_id`, `epoch`, `v`, `updated_at` | plain | |
| `vault_shares` | `share` | server-encrypted | The server half of escrow v2, encrypted with a key from the server configuration |

Retention: day blocks 30 days after their `day` (or, without one, their last update) (365 days on the paid plan). When a person's last device
deletes itself, the vault blobs, the escrow and the account are deleted (billing rows stay, without the account link).

## Support

| Table | Columns | Class | Retention |
| --- | --- | --- | --- |
| `support_tickets` | `code`, `device_id`, `source`, `topic`, `status`, `lang`, `platform`, `app_version`, `email`, `name`, counters, times | plain | 30 days after resolved; 90 days without activity |
| `support_messages` | `author`, `body`, `created_at` | plain | With the ticket |
| `support_bundles` | `code`, `device_id`, `platform`, `info`, `logs`, `note`, `created_at`, `sealed_day` | plain | 30 days (and with the ticket) |
| | `sealed` | E2EE | Sealed to the support key (SPEC.md section 15) |

Support data is only created when a user contacts support or sends a log. The `logs` are technical app logs in plain
text; what goes into them is decided by the (private) app code.

## Payments

`subscriptions`, `coverage`, `billing_owners`, `billing_events`, `billing_earnings`, `billing_orders`, `billing_payments`.

- **hashed**: `subscriptions.token_hash` (store purchase token or Apple original transaction id), `billing_orders.order_hash`,
  `billing_payments.order_hash` and `stem_hash`.
- **server-encrypted**: `subscriptions.token_box` (the same token, for the server's nightly check with the store).
- **plain**: account and device ids, product, plan, offer, state, store, trial and test flags, renewal, start and end
  dates, country, currency, price and amounts, the circle a subscription covers, `billing_owners.obf` (an opaque id sent
  to the store instead of an account id).

No name, e-mail address or payment details are stored in these tables. Report imports replace earlier rows of the same
report; no time-based clean-up found.

## Operations and statistics

| Table | Class | Retention |
| --- | --- | --- |
| `audit_log` (device, circle, target, action, status, detail) | plain | 90 days in the clean-up code (the migration comment says one year; the code is shorter) |
| `usage_quota` (per device, circle or account: items and bytes per day) | plain | 2 days |
| `server_metrics` (5-minute aggregates) | aggregate | 30 days |
| `energy_reports` (anonymous battery reports: OS, model, app version, consumption) | plain, no device or account id | 400 days |
| `usage_reports` (anonymous usage: OS, app version, country, install week, counts) | plain, no device or account id | 400 days |
| `users_daily`, `app_daily`, `app_cohort_weekly` | aggregate | `app_*` 400 days; `users_daily` no clean-up found |
| `stats_test_devices` (device ids recognised as automated test traffic) | plain device id, nothing else | until the device row is deleted or the rule no longer matches |

`usage_reports.country` is the region of the phone's language setting, not a place. The reports are voluntary and
carry a random one-off id, so they are a sample and cannot be tied to a phone.

`app_daily` also holds the daily numbers of active users and active circles (`real_*`). They are computed from data
listed in this document (circle membership, `devices.last_seen_at`, the arrival time of `loc_batch` envelopes and
`circle_members.last_shared_on` / `last_sent_on`) and stored as numbers only: no per-device or per-circle activity history is kept.

`stats_test_devices` marks registrations made by app store test robots, so the statistics can leave them out: an
install code with ten or more registrations that each vanished within the hour, none with a verified number. It is
derived from columns of `devices` listed above and holds no data of its own.

## Website and administration

These tables belong to the public website and the operator console, not to circles.

- `beta_signups`: **plain** name, e-mail, country, platform, family size, language, campaign fields, consent and
  confirmation times; confirm and unsubscribe tokens stored readable. Unconfirmed waitlist entries are deleted after 7
  days, the waitlist as a whole on a configured date, beta sign-ups after 365 days; single rows on request.
- `site_daily`, `site_visitors_daily`, `site_bots_daily`, `site_hourly`, `site_geo_daily`, `site_city_daily`,
  `site_time_daily`, `site_scroll_daily`: **aggregate** page-view counts (country, region and city derived from an
  offline IP database; the IP address is not stored). 400 days.
- `site_seen`: **hashed** (keyed with a daily salt held in memory) visitor tags for de-duplication; deleted the next day.
- `site_meta`: plain key-value bookkeeping.
- `admin_devices`, `admin_accounts`, `admin_sessions` (`token_hash` **hashed**), `admin_passkeys` (WebAuthn public keys,
  **plain**), `admin_key_slots` (wrapped key material for admin browsers: **encrypted**, per the server code not openable
  by the server). Expired sessions are deleted hourly.

## Transient data (not in the database)

The server code also handles data that is not written to the tables above:

- **Phone numbers**, received in plain text to derive the account key and to send the SMS login code through an SMS
  provider.
- **Web dashboard pairings**, held in memory for at most 5 minutes: the encrypted pairing package and the circle id. The
  pairing phone's display name travels only inside the encrypted package (app versions before 0.42.0 also sent it in
  plain text; the server ignores that copy and does not relay it).
- **IP addresses**, seen on every connection. The server code removes IP addresses from its own log lines and request
  log; the reverse proxy in front of it and its configuration are not part of this code.
- **Live connections** (WebSocket): which devices are online and subscribed to which circles.
