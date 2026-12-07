# Changelog

## 0.2.1

### Removed

- Removed the persistent top-right indicator during remote input routing. Brief tray notices still show when input switches between local and remote.

## 0.2.0

### Added

- Direct wired HID over the board's USB-UART (UART0) port works with Wi-Fi disabled. An enrolled Windows client can start live keyboard and mouse capture from the tray's **Wired** entry or with `wired [COMx]`. Use `wired-test [COMx]` to send scripted keyboard, button, wheel, and motion reports with capture disabled. `session <target> [IPv4]` still opens a Wi-Fi/WebRTC session.
- The Windows client detects 115200 or 460800 baud and shows the selected rate in board status. Set `KVMCTL_USB_UART_BAUD` to match a custom firmware application baud rate.

### Fixed

- The wired tray entry shows the selected COM port. Wired tray sessions use the enrolled client's fingerprint for authorization. Serial polling keeps live capture responsive, and queued input waits while the previous HID report is being applied.
- Wired sessions release held keys and buttons on Escape. If the connection goes quiet, a 3.5-second firmware watchdog discards queued input and releases held reports. Reconnected sessions start disarmed and require re-arming. An authorized arm can request USB remote wake when the target is suspended.

See the [Windows client guide](client/README.md) and [firmware wired-mode guide](firmware/README.md#direct-wired-hid).
