# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Unit tests for the net and main modules
- Dependabot config and pinned workflow actions
- MIT license

### Changed

- `scripts/pi-vpn` needs `VPN_HOST`; it has no default server any more.
- **Private key file must now be mode 0600; vpn-rs refuses to start otherwise.**

### Fixed

- Upgrade `snow` and drop failed handshake state
- Survive backwards wall-clock jumps in the tunnel
- Undo host changes after a panic or crash
- Stop JNI truncation and panics across the Android FFI
- Close and log a leftover socket when Android `createSocket` is called again

### Security

- Rate-limit handshake initiations before crypto work
- Enforce private key file permissions and zeroize keys in memory
