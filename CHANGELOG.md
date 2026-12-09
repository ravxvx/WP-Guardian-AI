# Changelog

## 1.1.1
- File baseline resolves each installed theme through its own theme root (`wp_get_themes()`).
- External services: WPVulnerability terms of use, data license and privacy policy links.

## 1.1.0
- Renamed to SmartSite Guardian – Security Scanner & Health Check (slug `smartsite-guardian`) for WordPress.org.
- Prepared statements with `%i` for every query; unique `smartsite_guardian` prefix.
- Full i18n; readme with External services section.
- Rotating file-hash batches, core checksum false positives fixed, HTTPS check fixed for cron/CLI.
- Vulnerability lookup coverage reported; retention applied to scheduled scans; uninstall data option.

## 1.0.0
- Added security dashboard and security score.
- Added WordPress, PHP, HTTPS, XML-RPC, administrator, plugin/theme update and configuration checks.
- Added core checksum verification.
- Added bounded uploads PHP heuristic inspection.
- Added SHA-256 plugin/theme file baseline.
- Added TLS certificate and SPF/DMARC/common-selector DKIM checks.
- Added HTML security report export.
- Added optional daily/weekly scheduled scans and email notifications.
- Added database schema versioning and GitHub Actions PHP lint workflow.
