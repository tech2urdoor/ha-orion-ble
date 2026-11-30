# Contributing

The most useful contribution is a report on your own lock, and it needs no coding at all.

## Report your lock

[Open a lock report](https://github.com/tech2urdoor/ha-tuya-ble-lock/issues/new?template=lock-report.yml) and say:

- the brand and model printed on the lock or its box,
- its Tuya product id, if you know it (Home Assistant's own Tuya integration lists it as `product_id` in a device's
  diagnostics),
- what the lock advertises over Bluetooth: the service UUIDs and service data UUIDs, from a scanner app such as
  nRF Connect or from Home Assistant's Bluetooth diagnostics,
- what happened when you tried it.

**Leave out anything that identifies your lock.** That means its Bluetooth address (anything like
`AA:BB:CC:DD:EE:FF`), its uuid, device id, local key and check code. Debug logs from this integration print decrypted
protocol bytes, which can include the check code, so read a log before you paste it.

## How a lock gets supported

The integration's behaviour for a model lives in `custom_components/tuya_ble_lock/device_profiles/<product id>.json`:
which data point unlocks it, how its state is reported, how long its login waits, whether it sleeps, and which
credential services it takes. A new model grows in these steps:

1. **Report.** The advert says which protocol the lock speaks: service `FD50` for Tuya's protocol 4 door locks,
   service data `A201` for protocol 3.
2. **Read.** The owner adds a profile copied from the nearest known model, pairs a lock they can reset, and runs
   `tuya_ble_lock.probe_login` and a refresh. Read before you write: an unlock is the first write worth trying.
3. **Merge.** A pull request adds the profile, a test for anything new in the code, and a column or row in the README's
   table.

Each cell in that table says **Works** only if someone has seen it work on a real lock. Please keep it that way.

## Changing the code

The tests drive a simulated lock through Home Assistant: stored key, login, encryption and every command. No real lock
or adapter is touched. With [uv](https://docs.astral.sh/uv/) installed:

```bash
bash tests/run.sh
```

Or in a virtual environment of your own, on Python 3.14:

```bash
pip install pytest-homeassistant-custom-component
python tests/check_imports.py --requirements | pip install -r /dev/stdin
python tests/check_imports.py
pytest
```

Some rules hold for every change:

- **Never send a lock command where a profile says `remote_lock: false`.** The DL026HA opens on any unlock-channel
  message, whatever it asks for. A test holds this.
- **A new write needs its own justification.** Add a test that pins its bytes, and say in a comment how you know the
  lock wants it.
- **Keep real identities out.** Use made-up values for addresses, keys and check codes in tests and docs.
  `AA:BB:CC:00:00:01` and its neighbours are the test addresses.
- **Nothing from Tuya's apps goes in this repository.** No code, text or files from their apps, including decompiled
  code, even in an issue. Bytes seen on the air between your own phone and your own lock are facts, and fine to
  describe.

CI runs hassfest, HACS validation, an import of every module against the newest Home Assistant, and the tests, on
every pull request.

## Licence

Contributions are accepted under the [MIT licence](LICENSE).
