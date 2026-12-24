DOMAIN = "tuya_ble_lock"
STORAGE_KEY = "tuya_ble_lock_credentials"
STORAGE_KEY_DEVICES = "tuya_ble_lock_devices"
STORAGE_KEY_SILENT = "tuya_ble_lock_silent"
# Sent whenever the names kept for fingerprints change, so each device page follows (0.4.4).
SIGNAL_FINGERPRINTS = "tuya_ble_lock_fingerprints"
STORAGE_VERSION = 1

# GATT UUIDs (FD50 defaults — auto-detected at runtime via _resolve_gatt_uuids)
SERVICE_UUID = "0000fd50-0000-1000-8000-00805f9b34fb"
WRITE_UUID   = "00000001-0000-1001-8001-00805f9b07d0"
NOTIFY_UUID  = "00000002-0000-1001-8001-00805f9b07d0"
MANUFACTURER_ID = 0x07D0

# Command codes (Tuya BLE protocol)
CMD_DEVICE_INFO    = 0x0000
CMD_PAIR           = 0x0001
CMD_DP_WRITE_V3    = 0x0002
CMD_DP_WRITE_V4    = 0x0027
CMD_DEVICE_STATUS  = 0x0003
# Tuya's unbind: wipes the lock's credentials and leaves it advertising "not bound".
CMD_UNBIND         = 0x0005
CMD_TIME_V1        = 0x8011
CMD_TIME_V2        = 0x8012
CMD_RECV_DP        = 0x8001
# Protocol 3 reports with a timestamp and/or a sequence number (ha_tuya_ble's FUN_RECEIVE_*).
# The DL101HA padlock hands over its own event log as 0x8003, one event a frame (2026-11-14).
CMD_RECV_TIME_DP      = 0x8003
CMD_RECV_SIGN_DP      = 0x8004
CMD_RECV_SIGN_TIME_DP = 0x8005
CMD_DP_REPORT_V4   = 0x8006
# A report with a timestamp: how a lock sends records it cached while nobody was connected.
CMD_DP_REPORT_TIME_V4 = 0x8007

# Data points used for credentials and records (Tuya's Bluetooth lock reference).
DP_ADD_METHOD    = 1    # add an unlocking method (fingerprint, PIN, card)
DP_DELETE_METHOD = 2    # delete one
DP_SYNC_METHODS  = 54   # ask the lock which methods it holds
DP_RECORD        = 69   # the lock has cached records; the app's answer releases them

# Security flags
SEC_NONE        = 0
SEC_AUTH_KEY     = 1
SEC_AUTH_SESSION = 2
SEC_LOGIN_KEY   = 4
SEC_SESSION_KEY = 5
# Newer locks: the cloud holds a second key (sec_key) and the login uses both.
SEC_LOGIN_KEY_V2   = 14
SEC_SESSION_KEY_V2 = 15
SEC_COMM_KEY    = 6

# Credential types
CRED_PASSWORD    = 0x01
CRED_CARD        = 0x02
CRED_FINGERPRINT = 0x03
CRED_FACE        = 0x04

# Enrollment stages
STAGE_START    = 0x00
STAGE_PROGRESS = 0xFC
STAGE_FAILED   = 0xFD
STAGE_CANCEL   = 0xFE
STAGE_DONE     = 0xFF

STAGE_NAMES = {
    0x00: "STARTED",
    0xFC: "IN_PROGRESS",
    0xFD: "FAILED",
    0xFE: "CANCELLED",
    0xFF: "COMPLETE",
}

# Device store keys (per-lock, in .storage)
CONF_DEVICE_MAC   = "device_mac"
CONF_DEVICE_UUID  = "device_uuid"
CONF_LOGIN_KEY    = "login_key"
CONF_VIRTUAL_ID   = "virtual_id"
CONF_AUTH_KEY     = "auth_key"
CONF_PRODUCT_ID   = "product_id"
