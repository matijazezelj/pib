# Changelog

## [Unreleased]

## [0.2.0] — 2026-12-30

### Added

- `make backup` and `make restore`: the data, Grafana and `.env` in one private folder. A damaged backup is refused before anything changes.

### Fixed
- The tiles showed "No data" or old numbers for some time after each scan, because they asked for a graph of the whole period (30 days, a step of up to two hours) and showed
  its last step. They now ask for the current value.
- The dashboard read a healthy step-ca certificate as `0` days: the inventory now shows time remaining counted from the expiry date
  (so it stays current between scans, e.g. `15 hours`), plus a Status column driven by the new `pib_cert_status` metric, which uses
  the same lifetime-capped thresholds as the counters. The raw `pib_cert_days_remaining` header is gone, and the countdown graph is
  in seconds instead of days. The stat titles no longer promise fixed `< 7d` / `< 30d` windows.
- Inventory and countdown rows from a host removed from `MONITOR_HOSTS`, or a certificate whose labels changed, no longer linger for
  8 h after the scan that stopped seeing them; an unreachable host keeps its last known row. `Last Scan` holds its value between scans.
- A healthy CA was reported as permanently critical. step-ca's own TLS certificate lives 24 hours and renews itself, but the
  fixed "critical under 7 days" rule is true from the moment it is issued, so the dashboard showed `Expiring Critical: 1` and
  `0 days` forever. Thresholds are now capped at a fraction of each certificate's lifetime (warn 1/3, critical 1/10); 90-day and
  1-year certificates behave as before. Added `pib_cert_hours_remaining`, since days read 0 for the whole life of a 24 h cert.

## [0.1.0] — 2026-05-29

### Added
- step-ca root CA with ACME protocol support — issue and auto-renew internal certs
- `Makefile` auto-generates a random CA password on first `make up`
- cert monitor: TLS endpoint scanner with configurable host list
- Grafana dashboard: expiry countdown table, critical/warning/expired stat panels, time series trend
- `MONITOR_HOSTS` env var — comma-separated `host:port` pairs to watch
- `make ca-fingerprint` — print root CA fingerprint for trust anchoring
- VictoriaMetrics with 365-day retention (cert expiry history matters long-term)
