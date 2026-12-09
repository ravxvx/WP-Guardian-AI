# SmartSite WP Guardian AI

**Free WordPress security health scanner by [SmartSite.ie](https://smartsite.ie/).**

Version: 1.0.0 · License: GPL-2.0-or-later · Requires WordPress 6.5+ and PHP 8.1+

## Modules
- **Security Dashboard:** latest score, findings and scan history.
- **Security Scanner:** WordPress version, PHP, debug mode, dashboard editor, HTTPS, XML-RPC, administrator count, plugin/theme updates, wp-config permissions and automatic update configuration.
- **Plugin & Theme Security:** update availability plus optional known-vulnerability lookups through the public WPVulnerability API for WordPress core, installed plugins and the active theme. The external lookup is disabled by default and requires explicit administrator opt-in.
- **File Integrity:** official WordPress core checksum comparison, bounded PHP heuristic checks in uploads, and SHA-256 baseline for up to 1,500 plugin/theme files per scan.
- **SSL & DNS Monitor:** TLS certificate verification/expiry plus SPF, DMARC and common-selector DKIM checks.
- **Security Hardening:** actionable recommendations for configuration and permissions.
- **Reports:** downloadable HTML report; use browser Print → Save as PDF for a PDF copy.
- **Notifications:** optional daily/weekly WP-Cron scans and email notification when findings exist.

## Install
Upload the plugin ZIP through **WordPress → Plugins → Add New Plugin → Upload Plugin**, activate it, then open **WP Guardian AI** in the admin menu.

## Important limitations
This is a diagnostic tool, not a malware scanner, firewall, penetration test or guarantee of security. Heuristic file checks can produce false positives. A file hash change may be a legitimate update. DKIM checks use common selectors only. SSL and DNS results depend on hosting/network capabilities. WP-Cron is traffic-driven unless a real server cron is configured.

The optional WPVulnerability service is independent of SmartSite. When enabled, plugin/theme slugs and the WordPress core version are sent to its public API; plugin/theme versions are compared locally. The service may see the connecting server IP. No site URL, content or credentials are intentionally sent. Results may contain errors or omissions. The initial release does not include automatic malware removal, quarantine, automatic hardening changes, cloud dashboard or generative AI API.

## Privacy
Findings are stored in the site's own database. WordPress core version checks contact api.wordpress.org; SSL and DNS checks query the site's host and DNS records. Findings are not transmitted to SmartSite.

## Development
See readme.txt for WordPress plugin information. Contributions and issue reports are welcome.
