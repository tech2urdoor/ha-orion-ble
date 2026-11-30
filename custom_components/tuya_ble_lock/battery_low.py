"""When a lock's "Battery low" sensor goes off again (0.4.13).

The DL026HA door locks send no battery percentage on their own: nothing brought data point 8
from one with fresh cells, not a login, a power-up with fresh cells, a motor run, a
fingerprint opening or a Bluetooth unlock. What a Tuya lock does send is its alarm (data point 21,
alarm_lock), and one of its values is low_battery. The coordinator keeps the time of the latest
one (battery_low_at); the sensor asks still_low() whether that alarm is still in force. It asks at
every state write (each report, refresh and the 12-hour poll) and once an hour besides, so a rule
that lets the alarm lapse with time works too.

What is known about the inputs:
- alarm_at: Unix time of the latest low_battery alarm. A lock that was offline when it raised the
  alarm hands it over at the next login, stamped with its own clock (Home Assistant sets that
  clock at each login), so alarm_at can be hours before Home Assistant heard of it.
- battery_percent / battery_reported_at: the lock's own figure and when it came. For a door lock
  these are None almost always; a pair is the one time a DL026HA is known to send one.
- Not known: whether a DL026HA repeats the alarm at each opening while low, or raises it once.
- Many people run these locks on NiMH cells (4 x 1.2 V), so a lock that scales for alkalines
  reads them low early and then flat until near empty.
"""

from __future__ import annotations

# The alarm lapses on a newer battery reading or after 14 days. A later alarm moves alarm_at,
# so a lock that keeps raising it keeps the sensor on.
LAPSE_SECONDS = 14 * 24 * 3600


def still_low(alarm_at: float, now: float, battery_percent: int | None, battery_reported_at: float | None) -> bool:
    """A low_battery alarm came at alarm_at. Is the Battery low sensor still on at `now`?

    Off once the lock sends a battery reading newer than the alarm (the Battery sensor then
    carries the figure, low or not), or 14 days after the alarm with no newer one.
    """
    if battery_percent is not None and battery_reported_at is not None and battery_reported_at > alarm_at:
        return False
    return now - alarm_at < LAPSE_SECONDS
