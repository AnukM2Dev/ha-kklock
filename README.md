# KKLock (KK Home) Home Assistant Integration

Unofficial Home Assistant integration for Veise / KK Home smart locks.

Forked from [dmckeown257/kklocks](https://github.com/dmckeown257/kklocks) with a looser device parser so hub-bound models such as **VE017 + G1** actually create entities.

Not affiliated with Veise, KK Home, Kaadas, or Home Assistant. Use at your own risk.

## What changed in 0.3.1

- Each G1 bridge now shows up as its own device, with a diagnostic "Connectivity" sensor that reports whether the KK cloud sees it online
- Locks are linked under their G1 bridge (Connected via)
- `via_device` is passed when the device info is built, which clears the Home Assistant 2027.12 deprecation warning

## What changed in 0.3.0

- Restored the full API client (0.2.0's last commit left `api.py` as a 100-line stub, so setup crashed)
- Device list is posted with an empty body, as the app does, using app version 3.5.0 headers
- Locks behind a G1 gateway are read from the gateway's `subDevices` (live battery and `openStatus`) and keep the gateway ESN
- Lock and unlock for G1 locks go through `/v3/gateway/set-lock-close` and `/v3/gateway/set-lock-open` with `esn` + `masterSn`; stand-alone Wi-Fi locks keep the direct paths
- The gateway is never created as a lock; battery placeholders over 100 are ignored
- Battery sensor uses the battery device class; locks link to the gateway as `via_device`
- Dropped the unused `bleak` requirement

## What changed in 0.2.0

- Recursively walk the KK Home device-list payload (`children`, `subDevices`, `bindDevices`, `data.result`, etc.)
- Treat VE017 / VE0xx / G1 / ESN-bearing lock records as locks even when the name does not contain the word "lock"
- Skip obvious gateway/plug-only records
- Log how many candidate device records were extracted

## Install (HACS custom repository)

1. HACS → Integrations → Custom repositories
2. URL: `https://github.com/AnukM2Dev/ha-kklock`
3. Category: Integration
4. Install, restart Home Assistant
5. Settings → Devices & Services → Add Integration → **KK Home**

Use the same KK Home email/password as the mobile app.

## Notes

Cloud API is still `https://api.kksecurityhome.com` with tenant `kawden`.

If entities are still missing, enable debug logging for `custom_components.kkhome` and check Settings → System → Logs.
