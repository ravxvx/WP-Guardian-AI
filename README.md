# SmartSite Guardian – Security Scanner & Health Check

**Free, privacy-first WordPress security health checks by [SmartSite.ie](https://smartsite.ie/).**

Version: 1.1.1 · License: GPL-2.0-or-later · Requires WordPress 6.5+ and PHP 8.1+

## Modules
- **Security Dashboard:** latest score, items to review and scan history.
- **Security Scanner:** WordPress version, PHP, debug mode, dashboard editor, HTTPS, XML-RPC, administrator count, plugin/theme updates, wp-config permissions and automatic update configuration.
- **Plugin & Theme Security:** update availability plus optional known-vulnerability lookups through the public WPVulnerability API (off by default, administrator opt-in).
- **File Integrity:** official WordPress core checksum comparison, heuristic checks of PHP files in uploads, and a SHA-256 baseline of plugin/theme files hashed in rotating batches.
- **SSL & DNS Monitor:** TLS certificate verification/expiry plus SPF, DMARC and common-selector DKIM checks.
- **Security Hardening:** actionable configuration recommendations.
- **Reports:** downloadable HTML report; use browser Print → Save as PDF for a PDF copy.
- **Notifications:** optional daily/weekly WP-Cron scans and email when items need review.

## Install
Install from WordPress.org: **Plugins → Add New Plugin**, search for "SmartSite Guardian", or see https://wordpress.org/plugins/smartsite-guardian/.

## Releasing
1. Bump `Version` and `SMARTSITE_GUARDIAN_VERSION` in `smartsite-guardian.php` and `Stable tag` in `readme.txt`, add a changelog entry, merge to `main`.
2. Publish a GitHub release with the version as tag, or run **Actions → Deploy to WordPress.org → Run workflow** with the version.

Changes to `readme.txt` or `.wordpress-org/` on `main` are pushed to WordPress.org automatically. Both workflows need the secrets `SVN_USERNAME`, `SVN_PASSWORD` and the variable `WPORG_LIVE=true`.

## Important limitations
This is a diagnostic tool, not a malware scanner, firewall, penetration test or guarantee of security. See `readme.txt` for limitations and the external services the plugin uses.

## Privacy
Findings are stored in the site's own database and are never sent to SmartSite.
