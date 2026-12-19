# Payloads

The decrypted content of an envelope is a JSON object with short keys, to keep envelopes small. The server never sees
these objects: they travel only inside the ciphertext (see SPEC.md, section 3). Sources are in
`packages/kring_core/lib/src/`: `payloads.dart`, `payload_alerts.dart` and `payload_drive.dart`. The web dashboard reads
the same keys.

General rules:

- Times (`t` and similar) are milliseconds since the Unix epoch.
- Optional fields are left out when empty or at their default; readers fill in the default.
- Readers ignore unknown fields, so newer apps can add fields without breaking older ones.
- A signed payload carries a trailing `_s` field (the sender's signature, SPEC.md section 3.3). It is removed before the
  payload is used and is not listed below.

Not documented here: the payloads of the envelope types `circle` (circle name, emoji, colour, photo) and `sos`, view
events and other app messages carried in `event` and `alert` envelopes. Their classes are part of the app, not of
`kring_core`.

## Which payload goes in which envelope type

| Envelope type | Payload |
| --- | --- |
| `loc_batch` | `LocBatch` (points, optionally status, steps, driving events; optionally a `SealedFor` field `w`) |
| `status` | `LocBatch` with the last known point and a status, sent when there are no step or driving data |
| `profile` | `Profile` |
| `place` | `SharedPlace` |
| `event` | `PlaceEvent` (other event kinds are app-specific) |
| `alert` | `AlertEvent` (other alert messages are app-specific) |
| `notify` | `NotifySubscriptions` or `NotifyConsentEvent` |

## LocPoint (`payloads.dart`)

One measured location.

| Key | Type | Meaning |
| --- | --- | --- |
| `t` | int | Time of measurement |
| `la` | number | Latitude, rounded to 6 decimals |
| `lo` | number | Longitude, rounded to 6 decimals |
| `a` | number | Accuracy in metres, 1 decimal |
| `s` | number? | Speed in m/s, 1 decimal; only when ≥ 0 |
| `sa` | number? | Uncertainty of `s` in m/s (1 sigma); only with `s` |
| `h` | number? | Heading in degrees, rounded; only when ≥ 0 |
| `al` | number? | Altitude in metres, rounded |
| `b` | int? | Battery 0-100 |
| `c` | bool? | Charging |
| `m` | string? | Activity: `still`, `on_foot`, `walking`, `running`, `on_bicycle`, `in_vehicle`, `unknown` |
| `mv` | bool? | Moving |
| `cr` | `true`? | Measured while connected to the user's own car (only written when true) |

**Approximate sharing** (`LocPoint.coarse()`): when a member shares an approximate location, points are replaced by a
coarse version before encryption: time rounded down to 5 minutes, latitude snapped to a grid of 0.02 degrees, longitude
to 0.03 degrees, accuracy set to 2000 m, and speed, heading, altitude and activity dropped (battery and charging are
kept). The grid is fixed, so repeated rounding of nearby points does not narrow the position down.

## DeviceStatus (`payloads.dart`, key `st` in a batch)

Explains why updates do or do not arrive.

| Key | Type | Meaning |
| --- | --- | --- |
| `t` | int | Time |
| `perm` | string? | Location permission: `always`, `when_in_use`, `denied`, `unknown` |
| `precise` | bool? | Precise location allowed |
| `gps` | bool? | Location services on |
| `ps` | bool? | Power-save mode on |
| `ibo` | bool? | App is exempt from battery optimisation |
| `b` | int? | Battery 0-100 |
| `c` | bool? | Charging |
| `mode` | string? | Tracking mode: `stationary`, `walking`, `cycling`, `driving`, `low_power`, `live` |
| `paused` | `true`? | The user paused sharing |
| `vis` | string? | Visibility for this circle: `approx` or `hidden` (ghost mode); absent means `visible` |
| `pend` | int? | Points not yet uploaded |
| `os` | string? | Platform |
| `ver` | string? | App version |
| `rh` | string? | The roster head as the sender sees it (`<entry>.<short hash>`). Sent encrypted so the server cannot forge it; a mismatch between members means the server shows them different rosters |

The "biggest problem" shown to other members (`StatusProblem`) is computed locally from these fields and never sent.

## StepLog (`payloads.dart`, key `steps` in a batch)

Steps per minute from the step counter. Outside `f`-`t` the count is unknown, not zero.

| Key | Type | Meaning |
| --- | --- | --- |
| `f` | int | Start of the covered period |
| `t` | int | End of the covered period |
| `m` | array of `[minute, steps]` | Minute since the epoch and the step count; minutes without steps are absent |

## LocBatch (`payloads.dart`)

| Key | Type | Meaning |
| --- | --- | --- |
| `pts` | array of LocPoint | Points (may be empty) |
| `st` | DeviceStatus? | Current status |
| `steps` | StepLog? | Step counts |
| `drv` | array of DriveEvent? | Driving-behaviour markers and choices; only when non-empty |
| `w` | object? | Per-friend ghost mode: `{"k": {<device>: <key box>}, "e": <inner envelope>}` (SPEC.md section 10). Then `pts` is empty and `st.vis` is `hidden` |

## Profile (`payloads.dart`)

| Key | Type | Meaning |
| --- | --- | --- |
| `name` | string | Display name (reader default `?`) |
| `color` | string | Hex colour, for example `#2563eb` (reader default `#64748b`) |
| `emoji` | string? | Emoji |
| `vw` | `true`? | Wants to see who looks at them |
| `photo` | string? | Profile photo: padded standard base64 of a JPEG, PNG or WebP of 32 bytes to 40 KiB (`photoMaxBytes`). The receiver checks it with `cleanPhoto` (`photo.dart`, `cleanPhoto` in `web/js/proto.js`) and drops anything else, keeping the rest of the profile |

Only the newest profile per sender counts; an older replayed profile is ignored (SPEC.md section 3.5).

## SharedPlace (`payloads.dart`)

A circle's shared place. The newest version (by `t`) per `id` wins.

| Key | Type | Meaning |
| --- | --- | --- |
| `id` | string | Place id |
| `name` | string | Name |
| `emoji` | string | Emoji (reader default a pin) |
| `la`, `lo` | number | Centre |
| `r` | number | Radius in metres (reader default 120) |
| `t` | int | Version time |
| `del` | `true`? | The place was removed |
| `due` | Expectation? | Who is expected here, and when |
| `when` | PlaceRule? | When arrival/departure alerts for this place apply |

### Expectation (`due`)

| Key | Type | Meaning |
| --- | --- | --- |
| `who` | array of string | Device ids concerned |
| `at` | int | Minutes after midnight (reader default 525, i.e. 8:45) |
| `d` | array of int | Weekdays, 1 = Monday ... 7 = Sunday (default Monday-Friday) |
| `k` | `"leave"`? | Alert if the person has not yet left (absent: alert if not yet arrived) |

### PlaceRule (`when`)

| Key | Type | Meaning |
| --- | --- | --- |
| `d` | array of int | Weekdays (default all) |
| `f` | int? | From, minutes after midnight |
| `u` | int? | Until, minutes after midnight (may be earlier than `f`: the window spans midnight) |
| `1` | `true`? | Only the first alert per person, place and kind per day |

## PlaceEvent (`payloads.dart`)

| Key | Type | Meaning |
| --- | --- | --- |
| `t` | int | Time |
| `place` | string | Place id |
| `a` | string | `arrive` or `leave` |
| `v` | `2`? | Confirmed by the sender's own measurements |

## AlertEvent (`payload_alerts.dart`)

A notification about the sender, decided on the sender's phone and sent encrypted; the recipient's phone decides
whether to show it.

| Key | Type | Meaning |
| --- | --- | --- |
| `k` | `"alert"` | Marker |
| `kind` | string | `arrive`, `depart`, `battery`, `speed`, `sos`, `crash`, `status`, `nearby` |
| `t` | int | Time |
| `place` | string? | For `arrive`/`depart`: place id |
| `step` | int? | For `battery`: the threshold crossed; for `speed`: the speed step in km/h |
| `st` | string? | For `status`: `appGone`, `phoneOff`, `batteryDead`, `locationOff`, `paused`, `silent` |
| `b` | int? | Battery level at that moment |
| `v` | `2`? | Confirmed by the sender's own measurements |

## NotifyPrefs (`payload_alerts.dart`)

What a recipient wants to hear about one person. Used inside `NotifySubscriptions`.

| Key | Type | Meaning |
| --- | --- | --- |
| `a` | `1`? | Arrivals |
| `d` | `1`? | Departures |
| `p` | array of string? | Only these place ids (absent: all shared places) |
| `b` | int? | Notify when the battery drops below this step |
| `s` | int? | Notify above this speed in km/h |
| `st` | `1`? | Status notifications |
| `sh` | int? | Hours of silence before "no contact" (default 6) |
| `n` | `1`? | Friends: nearby notifications |

## NotifySubscriptions (`payload_alerts.dart`)

A recipient's preferences about every member, published in the circle so each person can see what others have enabled
about them.

| Key | Type | Meaning |
| --- | --- | --- |
| `k` | `"nsub"` | Marker |
| `t` | int | Time |
| `about` | object | Device id → NotifyPrefs |

## NotifyConsent and NotifyConsentEvent (`payload_alerts.dart`)

What the subject allows per recipient. Kinds are the `kind` names of AlertEvent.

| Key | Type | Meaning |
| --- | --- | --- |
| `k` | `"ncon"` | Marker (NotifyConsentEvent) |
| `t` | int | Time (NotifyConsentEvent) |
| `bl` | object | Recipient device id → sorted list of kinds the subject does not allow |
| `al` | object | Recipient device id → sorted list of kinds that need explicit consent and were granted (currently only `speed`) |

## DriveEvent (`payload_drive.dart`, key `drv` in a batch)

A driving-behaviour marker or a user choice about a trip. Raw sensor data is not sent; only the marker.

| Key | Type | Meaning |
| --- | --- | --- |
| `t` | int | Midpoint of the event |
| `k` | string | Kind: `b` brake, `a` accelerate, `c` corner, `s` speeding, `d` driver claim, `o` driving behaviour off |
| `l` | int | Level: 1 firm, 2 harsh. For `d`: 1 "I was driving", 0 "I was not driving" |
| `g` | number? | Peak force in g, 2 decimals |
| `v0`, `v1` | int? | Speed at start and end in km/h |
| `ms` | int? | Duration in ms (for `o`: the period the setting was off) |
| `la`, `lo` | number? | Position, 5 decimals |
| `src` | int? | Evidence bits: 1 GPS, 2 accelerometer, 4 gyroscope |
| `own` | `true`? | Connected to the user's own car |
| `lim` | int? | For speeding: the local speed limit in km/h |

Readers skip unknown kinds and drop duplicates (same kind and time); for driver claims the latest one wins
(`driveEventsFromJson`). How markers are detected and judged is not part of this repository.
