# Changelog

All notable changes to this project will be documented in this file.

## [1.0.0] - 2026-12-14
### Added
- **Multi-profile management**: Create, edit, and delete custom exit IP profiles on both Android and macOS (including per-profile SOCKS5 host/port and isolated Chrome profile directories on macOS), with zero hardcoded personal servers.
- **In-app self-updater**: Check GitHub Releases (`latest`), inspect release notes, choose whether to upgrade, verify downloaded packages strictly against `SHA256SUMS.txt`, and trigger Android `FileProvider` install or macOS atomic in-place `.app` replacement.
- **Cross-platform CI & Release workflows**: Parallel Android & macOS CI checks and automated tag/manual multi-platform GitHub Release publishing.
- **Android 8-item audit**: VPN, exit IP, dual-stack UDP STUN, IPv6 leak, DNS, default browser + WebRTC probe, uncached clock + official status, and read-only Android device fingerprint self-check (WAPI, Widevine level, IME locales, ADB status) with browser preference warning dialog.
- **macOS 7-item audit**: Dedicated SOCKS5 listener, `socks5h://` exit IP, dual SOCKS5 UDP STUN, IPv6 leak, `scutil --dns`, `/etc/hosts` + firewall extension guard check, and uncached clock + official status.
