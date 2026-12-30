<img src="custom_components/tuya_ble_lock/brand/icon.png" alt="" width="96" align="right">

# Orion BLE Lock for Home Assistant

Use Orion Grid Connect and other Tuya Bluetooth smart locks from Home Assistant with no Tuya account, app, hub or cloud. Home Assistant
pairs a new or factory-reset lock itself, with keys it makes, and from then on talks to the lock directly over
Bluetooth. It's a community project and is [not affiliated with Tuya, Orion or Grid Connect](#disclaimer).

It is built on Timur Kh's [tkhadimullin/tuya_ble_lock](https://github.com/tkhadimullin/tuya_ble_lock) (MIT), and
[NOTICE.md](NOTICE.md) says what changed. Both use the domain `tuya_ble_lock`, so install one or the other, not both.

> [!WARNING]
> **Status: run on two Orion Grid Connect models only**, the DL026HA fingerprint door lock and the DL101HA fingerprint
> padlock, through ESPHome Bluetooth proxies. Each was paired from factory by Home Assistant, unlocked,
> given fingerprints and read for battery and activity. Any other Tuya lock needs a profile first, and may
> need more than that. **This is a lock.** Keep a key or another way in while you try it.

Most ways of using these locks in Home Assistant need each lock's local key from Tuya's cloud, so the lock has to
be paired once with the Smart Life app or a Tuya developer account. This integration doesn't: it pairs the lock
itself, so no Tuya account ever knows the lock exists.

## What works

**Works** means someone saw it work on a real lock.

| | DL026HA door lock (`yjzyyfqc`) | DL101HA padlock (`etn50s9o`) |
|---|---|---|
| Pair from new or reset, no app or cloud | Works | Works |
| Unlock | Works | Works (an Unlock button) |
| Lock | Turns passage mode off, which locks the bolt | No: it locks when the shackle is pushed shut |
| Passage mode (held open) | Works | Not on this model |
| Locked or unlocked, from the lock's own report | Works | Works, read again after an unlock until it reads locked |
| Fingerprints: list, add, delete, name | Works | Works |
| Battery | Works (since 0.4.16) | Works |
| Last activity: who opened it, and how | Works | Works |
| Battery low, from the lock's alarm | Built, never seen raised | Not on this model |
| PIN codes, cards, temporary passwords | Not tested | Not tested |
| Auto-lock delay, keypad sound | Not tested | Not on this model |

**Other locks.** The integration picks its behaviour from a device profile named after the lock's Tuya product id
(`custom_components/tuya_ble_lock/device_profiles/`). Two more profiles, `qqmu5mit` and `wwbdbt3h`, came from the
project this one began as and have not been run with this version. A lock without a profile falls back to
`_default.json` and is unlikely to work as it is. [CONTRIBUTING.md](CONTRIBUTING.md) says how to help add one.

## Requirements

- Home Assistant 2026.10 or newer.
- Bluetooth that can connect: a local adapter, or ESPHome Bluetooth proxies with active connections on. The
  lock has to be in range of one.
- A lock that is new, factory-reset or unbound, or one you already have the keys for. Pairing here unbinds it from
  any app: a lock can belong to one owner at a time.

## Install

### With HACS

It isn't in HACS's default list yet, so add it as a custom repository:

[![Open your Home Assistant instance and add this repository to HACS.](https://my.home-assistant.io/badges/hacs_repository.svg)](https://my.home-assistant.io/redirect/hacs_repository/?owner=tech2urdoor&repository=ha-orion-ble&category=integration)

Or by hand:

1. In HACS (called **Marketplace** in newer versions of Home Assistant), open the menu at the top right and choose
   **Custom repositories**.
2. Add `https://github.com/tech2urdoor/ha-orion-ble` with the type **Integration**.
3. Find **Orion BLE Lock**, download it, and restart Home Assistant.

### By hand

Copy `custom_components/tuya_ble_lock` into your Home Assistant `custom_components` folder, then restart.

## Add a lock

1. If the lock is in the Smart Life or Grid Connect app, remove it there first, or factory-reset it. A new lock
   comes ready.
2. In **Settings → Devices & services**, choose **Add integration** and search for **Orion BLE Lock**. Do this for
   each lock: the first one creates the integration's entry, and every later lock joins it.
3. Choose **Pair a new or reset lock (no app, no cloud)** and pick the lock. Only locks in range that say they
   aren't bound are listed.
4. Touch the lock's pad or keypad once when the screen asks. A sleeping lock can't be reached until it wakes.
5. Home Assistant makes the keys, saves them, pairs the lock and then logs in under the new keys to prove it.
   That takes up to two minutes.

**Back up Home Assistant.** The keys exist only in its storage, in `.storage/tuya_ble_lock_devices`. Lose that and
the lock has to be reset and paired again.

**Already have a lock's keys?** Choose **Enter the lock's keys** instead, and type its device id, uuid and local key,
and for a door lock its 8-digit check code. The uuid is checked against what the lock advertises.

## Fingerprints

Each lock's device page has **New fingerprint name**, **Add fingerprint**, a **Fingerprint** choice, **Delete
fingerprint**, and a **Fingerprints** sensor that tells you what to do while an add or delete runs. The
integration's **Configure** button can also list what's on the lock, add under another member, and unbind a
padlock (which wipes it and removes it).

When adding one, wait for the lock's light before pressing. A press before the lock is ready counts as a wrong
finger. After that, press quickly: the lock allows roughly 10 seconds for about five presses together.

Fingerprints added in another app before have no name here, so the device page can't offer them for deleting.

## Things to know

- **One connection at a time.** A phone app connected to the lock keeps Home Assistant out.
- **A sleeping padlock needs a touch.** A DL101HA asleep doesn't answer. Anything you start from the screens waits
  up to two minutes for one touch on its pad.
- **A padlock can open minutes after you press Unlock.** A DL101HA may ignore a login for about five minutes after its
  last one. A press that isn't answered waits that out and tries again. If a late opening is no good to you, use the
  action `unlock_within`, [below](#services).
- **On a DL026HA, Lock means passage mode off.** These locks open on any unlock-channel message, whatever it asks
  for, so the integration never sends one to lock. Turning passage mode off locks the bolt.
- **Unlock on a door held open in passage mode sends nothing.** On a DL026HA any unlock message ends passage mode
  and locks the door, so it's skipped while the lock's own report says passage mode is on.
- **A padlock doesn't say it was shut.** After an unlock it's read again at 1, 3, 6, 11, 21 and 36 minutes until it
  reads locked. **Refresh status** reads it at once.
- **Last activity** shows who opened the lock and how, for example "Alex Right thumb (fingerprint 60)" or "Alex,
  from Home Assistant". Each opening also fires a `tuya_ble_lock_activity` event for automations.

## When a lock stops answering

Home Assistant logs in to each lock every 12 hours to read it, and in between when the lock asks to be read. After a
read it lets go of a DL026HA as soon as the lock has gone quiet, to spare its battery. Reloading the integration doesn't
read a lock again that was read in the last 12 hours, so press **Refresh status** when you want a new reading. A lock that
asks and then doesn't answer is tried again after 15 minutes, then after 1 hour, then after 4 hours, and from then on
every 12 hours. There are no more tries than that because each one uses its battery. Once every login has failed for
about a day, a card under **Repairs**, at the top of **Settings**, says so and says how:

| The card says | What to try |
|---|---|
| No Bluetooth adapter or proxy that can connect hears it | Check that the nearest adapter or proxy is running. Then charge the lock or change its batteries. |
| It is heard, but the connection doesn't form | Close any phone app that uses the lock. Then a charge or new batteries, or a proxy nearer to it. |
| It connects, but the login breaks off | A charge or new batteries, or a proxy nearer to it. |
| It connects, then says nothing | A charge or new batteries. If that changes nothing, the lock may have been paired with another app, and has to be reset and paired again. |
| It answers, but the answer can't be decrypted | The same, or a proxy nearer to it. |

A reset wipes a lock's fingerprints, so leave that until last. **Refresh status** on the lock's page tries at
once, and says on screen how the login failed. The card goes away the next time the lock answers. Until then the lock's
page keeps showing what it last reported.

### When a lock loses its pairing

A lock can lose its pairing without being reset. Two DL026HAs did on the same day, for no reason found. They kept their
fingerprints but answered nothing from Home Assistant, and new batteries didn't help the one that got them. A lock in
that state says over Bluetooth that it isn't paired. The DL026HA then also sleeps between touches, so it is heard only
for a while after one.

As soon as a lock says so and a login to it has failed, a card under **Repairs** says it has lost its pairing. This one
doesn't wait a day. To pair the lock again:

1. Delete it on its device page. That sends nothing to the lock.
2. Add it again with **Pair a new or reset lock**, under the same name, so that your automations find it.
3. Touch its pad or keypad when the screen asks.

Don't reset it first, because a reset wipes its fingerprints. Paired again without one, both DL026HAs kept all of
theirs. That hasn't been tried on a padlock. A DL101HA that has been reset opens for any finger until it is paired
again.

## Services

`unlock_within` is a padlock's Unlock with a time limit: once the time is up, no unlock command is sent. A login under
way at that moment is finished first, so the action can fail a little later than the limit. So far it has run only on a
simulated padlock. To give several presses one limit between them, give each what is left of it:

```yaml
sequence:
  - variables:
      started: "{{ as_timestamp(now()) }}"
  - repeat:
      sequence:
        - action: tuya_ble_lock.unlock_within
          target:
            entity_id: button.my_padlock_unlock
          data:
            seconds: "{{ 120 - (as_timestamp(now()) - started) }}"
          continue_on_error: true
        - delay: 10
      until: "{{ repeat.index >= 3 or as_timestamp(now()) - started > 115 }}"
```

`add_fingerprint`, `delete_credential` and `list_credentials` do what the screens do, for automations and scripts.
`add_pin`, `add_card` and `create_temp_password` exist but have not been tested on either model. `probe_login` and
`probe_session` are diagnostics: they report how a lock answers a login and change nothing on it.

## Diagnostics for a bug report

Diagnostics are the first thing to attach to an issue, before a debug log. To download them, go to **Settings →
Devices & services → Orion BLE Lock**. Open the **⋮** menu and choose **Download diagnostics** for all your locks.
For one lock, open its device page and choose **Download diagnostics** from that page's menu. Making them sends
nothing to a lock. They report only what Home Assistant already holds.

For each lock the file holds the model and its profile, whether the lock's keys and check code are present, the
connection and login state, how its logins have failed and since when, when a proxy last heard it and how strongly, the
lock's reported state and battery, the last read and its error, the last opening by method, and how many fingerprints,
passwords and cards are recorded. Locks are numbered, not listed by address. It leaves out every key, id, uuid and check
code, Bluetooth addresses, the names of locks, people, fingerprints and temporary passwords, who opened a lock, and the
proxies' names. Those are also removed from inside error messages. Look through the file before you attach it.

## Privacy

The integration makes no network requests. Everything happens between Home Assistant and the lock over Bluetooth.
Each lock's keys and check code stay in Home Assistant's storage, never in entity states or the config entry.

Debug logging for `custom_components.tuya_ble_lock` prints decrypted protocol bytes, which can include a door lock's
check code. Turn it off after use, and take the check code out before posting a log.

## Credits

This integration began as a copy of [tkhadimullin/tuya_ble_lock](https://github.com/tkhadimullin/tuya_ble_lock) by
Timur Kh (MIT), which holds the Bluetooth protocol, session and crypto. Pairing from factory follows what
[Wheemer/local-tuya-ble](https://github.com/Wheemer/local-tuya-ble) sends, and the padlock's reports are answered as
[ha_tuya_ble](https://github.com/ha-tuya-ble/ha_tuya_ble) answers them. [NOTICE.md](NOTICE.md) lists every change
from the original.

## Disclaimer

This project is not affiliated with, endorsed by, or supported by Tuya, Orion or Grid Connect. Their names are used only to say
which locks this works with. The protocol was worked out for interoperability, from open-source code and the
Bluetooth traffic of locks the authors own.

It's offered as is, under the [MIT licence](LICENSE), with no warranty. It controls a lock: a fault could leave a door
locked or unlocked. Keep another way in.
