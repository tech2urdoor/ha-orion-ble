# Where this integration came from

This integration began as a copy of [tkhadimullin/tuya_ble_lock](https://github.com/tkhadimullin/tuya_ble_lock) at commit
`8cb37ed8e1d2a081d4cfde5333854f66e3ca59af` (2026-04-13, its version 0.1.0). That repository's README states the MIT
licence but it carries no LICENSE file, so [LICENSE](LICENSE) here keeps the original author's credit beside this
project's. The Bluetooth protocol, session, crypto, credential services and entity platforms are upstream's work.

It is its own project now. Nothing is pulled from upstream and nothing waits to merge there. When this copy was made,
upstream's last push was 2026-04-13, with no pull request ever opened and 5 open issues. It keeps the domain
`tuya_ble_lock`, so a lock set up under either keeps its keys.

## What differs from upstream

| Upstream | Here | Why |
|---|---|---|
| Asks for the Smart Life email and password, logs in to Tuya's mobile API, keeps both in the config entry | No login, and since 0.4.12 nothing from Tuya at all. A lock's keys are made by Home Assistant when it pairs the lock, or typed in. Until 0.4.11 keys, check codes and a battery figure could also be read from Home Assistant's own Tuya integration | No password stored and no cloud |
| Matches a lock to the account by Bluetooth MAC | Matches by the uuid decoded from the lock's advertisement | These locks advertise the MAC byte-reversed, so the MAC never matched (upstream issue 3) |
| Sends the same unlock prefix and check code, `0001 ffff` + `12345678`, to every lock | Sends each lock's own | Every DL026HA holds a different check code |
| Adds a discovered lock without asking | A discovery adds nothing and shows no card (0.4.12). Every lock is chosen on the add screen: pair a new or reset lock, or enter the lock's keys | Nothing joins Home Assistant unasked |
| Publishes uuid, login key, virtual id and auth key as sensors | Removed | Sensor states go to the recorder |
| Skips a lock that isn't advertising when Home Assistant starts | Creates its entities anyway and finds the lock at connect time | A sleeping lock otherwise vanished until the next reload |
| Lock state is assumed: unlocked on command, locked again 10 s later | A profile can name the data point that reports the bolt; then nothing is assumed | The DL026HA reports its bolt on DP 47 |
| | `device_profiles/yjzyyfqc.json` for the Orion DL026HA door lock | |
| | `device_profiles/etn50s9o.json` for the Orion DL101HA padlock (0.3.0): protocol 3, unlock is DP 6 written true, the padlock's own event log as a "Last activity" sensor and `tuya_ble_lock_activity` events | Upstream has no padlock |
| Needs the cloud account to add a lock | 0.3.1: "Enter the lock's keys" takes the device id, uuid, local key and check code typed in, checks the uuid against the lock's own advert (FD50 for the door locks, A201 for the padlocks), and stores them as `key_source: manual` | For a lock set up before with keys kept from then |
| Needs the Smart Life or Grid Connect app to pair a lock | 0.4.0: "Pair a reset padlock" pairs a DL101HA that advertises not bound with keys Home Assistant makes (`key_source: local_pair`), saved before anything is sent, then logs in under them to prove it. 0.4.6 does the same for a new or reset DL026HA. Configure lists, adds and deletes a lock's fingerprints, and unbinds a padlock (which wipes it and removes it). `manage.py` holds this, shared with the services. Padlock writes go at frame version 2 (`frame_version` in the profile) | No app, hub or cloud at any step. Firmware 2.8 padlocks ignore writes framed as 3 |
| An enrolment counts a press straight after Submit as a wrong finger; the member field is a slider with no number | 0.4.1: the progress screen says "don't press yet" until the lock reports the enrolment started, then "Press now". The member field lists the members Home Assistant knows, by name, and takes a typed number | A press before the lock is ready registers as a failed unlock |
| A padlock reads unlocked until the 12-hour poll after an unlock | 0.4.1: after an unlock, a profile's `recheck_after_unlock` (the padlock: 1, 3, 6, 11, 21 and 36 minutes) reads the lock again until it reads locked | A shackle pushed shut isn't reported; a refresh reads it locked |
| The enrolment screen says Press now up to 5 s after the padlock's light | 0.4.2: an enrolment's reports are passed on every half second, not every 5 s (`async_send_dp_raw_long`), and the screens say to start on the padlock's light | The reports land about 5 s apart, so only two presses fitted |
| An unbind from Configure says "Nothing was removed" though the padlock was reset | 0.4.2: on no answer, Configure waits up to 150 s to hear it advertise not bound, then removes it. If it never does, the message says to delete it from its device page | A padlock drops the link instead of answering an unbind |
| A pair whose one login fails is reported failed though it took | 0.4.2: the login that proves a pair is tried up to three times, 5 s apart | The first login after a pair can fail while the next passes |
| Deleting a lock's device keeps its fingerprint names | 0.4.2: the device delete also clears the names recorded for that lock | Names otherwise outlived a reset |
| The enrolment screen doesn't show each press taken, as the Smart Life app does | 0.4.2: Press now carries "Presses taken: 2 of 5", from the count in each of the lock's reports | |
| An enrolment the lock gave up on sits on Press now until its timeout (120 s on a padlock) | 0.4.2: the wait ends 15 s after the lock's last report, and the screen says how many presses were taken and that the lock allows roughly 10 seconds for all of them | The lock gives up quietly |
| A pair, add, delete, unbind or list on a sleeping padlock connects blind and times out | 0.4.3: a profile that says `sleeps` first waits up to 2 minutes for a Bluetooth proxy to hear the lock again, while the screen asks for one touch on its pad | One touch keeps a DL101HA awake only 15 to 20 seconds |
| The device page says "DL101HA by Tuya, connected via Tuya BLE Locks", which reads as a gateway | 0.4.4: each profile names its maker and model (Orion "Grid Connect fingerprint padlock", DL101HA; Orion "Grid Connect fingerprint door lock", DL026HA; up to 0.4.18 the maker was wrongly given as Arlec), and the made-up hub device is removed | DL101HA is the padlock's own model number |
| Last activity says "Bluetooth, member 1", not who opened it | 0.4.4: an unlock pressed in Home Assistant is matched to the lock's next Bluetooth log entry and shows the person who pressed it ("From Home Assistant" for an automation); a fingerprint named here shows by its name and follows a rename; an alarm shows as "Alarm: wrong finger". The attributes carry `who` and `by` | |
| A padlock offers Lock, which it can't do | 0.4.4: a profile with `"control": "unlock_button"` gets an Unlock button and a locked/unlocked sensor in place of a lock entity | A padlock locks only when its shackle is pushed shut |
| Fingerprints can be managed only from the hub's Configure screens | 0.4.4: every lock that can enrol has on its own device page "New fingerprint name", "Add fingerprint", a "Fingerprint" choice, "Delete fingerprint", and a "Fingerprints" sensor that says what to do next during an add or delete. Fingerprints added in another app have no name here, so the page can't offer them for delete | Home Assistant gives a hub entry's Configure no way in from a device page |
| A fingerprint opening shows in Last activity only at the 12-hour poll | 0.4.5: a profile with `read_on_request` is read when its advert raises Tuya's "request connection" flag (bit 0 of the first byte of the 0x07D0 data). A login clears it. Nothing is sent until the flag rises, and at most once in 2 minutes | A lock hands over its log only at a login |
| Never answers a protocol 3 report | A profile can ask for each report to be answered as ha_tuya_ble does (`ack_reports`) | The padlock's event log comes as reports |
| A DL026HA door lock never sends its battery to a login | 0.4.14 to 0.4.16: data point 69 answered `ff ff` + member slot + check code + `00`; the login pairs about 1.3 s after the link is up (profile `auto_push_wait` 0.5, `post_info_wait` 0) where upstream's waits came to about 9.4 s; the time answer carries the zone in force from Home Assistant's time zone; data point writes numbered from 1 per login | Taken from an HCI snoop of the Smart Life app. The lock leaves battery out when the pair comes 6 to 9 s after the link is up |
| Unlock on a DL026HA held open in passage mode ends passage mode, and the door locks | 0.4.17: no data point 71 is sent when the lock's own report on this login says passage mode is on | Any data point 71 message ends passage mode and locks the bolt, as a fingerprint does |
| A lock with no battery report shows nothing about its battery | 0.4.13: a profile's `entities.battery_low.alarm` names an alarm (DL026HA: `low_battery`, data point 21) that turns a Battery low binary sensor on; it clears on a battery reading newer than the alarm or 14 days after the latest one. Door locks also get Last activity and fire `tuya_ble_lock_activity` | |
| A read that fails is passed off as a good one, and every failed login says the same | 0.4.22: a failed read is shown as failed, and a login says which of five ways it failed. After a day without an answer a card goes up under Repairs. A lock that asks to be read and doesn't answer is tried again after 15 minutes, 1 hour and 4 hours | A padlock with a low battery went 20 days without being read, and nothing showed it |
| A login listens for 0.3 to 0.5 s after the first fragment of a lock's answer, and can't decrypt an answer that takes longer | 0.4.23: it waits until the answer is whole, for 6 s at most. Part of an answer is told as a login that broke off | A DL101HA's answer came in two bursts 0.31 s apart, its last fragment 47 ms from being cut off |
| An Unlock on a padlock can open it minutes after the press, because it waits out the padlock's rest after a login (0.4.9) | 0.4.23: the action `unlock_within` sends no unlock command after its time limit. A plain press is unchanged | On a DL101HA on 2026-12-25 one press sent its command more than seven minutes after it was made |
| A lock that has lost its pairing is told as one that connects and says nothing, a day later, with the advice to charge it | 0.4.24: a card under Repairs says so as soon as its advert says "not bound" and a login has failed | Two DL026HAs on 2026-12-30: FD50 frame control 0x41 and the product id in plain text. Paired again without a reset, both kept their fingerprints |
| After every read the link is held for a minute, a reload reads every lock, and every lock is asked for its scan response, all on the lock's battery | 0.4.25: a DL026HA is let go once it has been quiet for 5 s after a read or a changed setting, a reload hands over what a lock said, and a DL026HA is listened to passively | A Refresh took 11 to 13 s on two DL026HAs, then a minute of open link. What it saves in battery life isn't measured |
| | Deleting a lock in the UI forgets its key; removing the integration deletes the key file | |

Unchanged and unused: `ble_session.async_pair_first_activation`, upstream's first-pairing path, which needs a cloud auth
key. Pairing from factory here follows the open-source local-tuya-ble project instead.

## Where the secrets are

Each lock's login key and check code are in `.storage/tuya_ble_lock_devices` on the Home Assistant host. They are not in
entity states or in the config entry. Debug logging for `custom_components.tuya_ble_lock` prints decrypted protocol
bytes, which can include a check code: turn it off after use and don't post those logs unedited.
