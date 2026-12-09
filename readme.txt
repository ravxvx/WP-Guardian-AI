=== SmartSite WP Guardian AI ===
Contributors: smartsite
Tags: security, scanner, health-check, monitoring, privacy, file-integrity
Requires at least: 6.5
Tested up to: 7.1
Requires PHP: 8.1
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

A privacy-first WordPress security health scanner with file integrity, SSL/DNS monitoring, reports and notifications.

== Description ==

Modules:
* Security dashboard with score, findings and scan history.
* Security checks for WordPress version, PHP, WP_DEBUG, dashboard file editor, HTTPS, XML-RPC, administrator accounts, plugin/theme updates, wp-config permissions and automatic update settings.
* Core file checksum verification using available official WordPress checksums.
* Bounded heuristic inspection of PHP files in uploads.
* SHA-256 baseline for up to 1,500 plugin/theme files per scan.
* Optional WPVulnerability public database checks for installed plugins and active theme. Disabled by default; administrator consent required. Component slugs only are sent; installed version matching is local.
* TLS certificate verification and expiry check.
* SPF and DMARC checks and DKIM lookup for common selectors.
* Security hardening recommendations.
* Downloadable HTML reports, printable to PDF through the browser.
* Optional daily/weekly scheduled scans and email notifications.

== Important limitations ==

This is a diagnostic tool, not a malware scanner, firewall, penetration test or guarantee of security. Heuristic checks can produce false positives. File hash changes may be legitimate updates. DKIM checks use common selectors only. Network checks depend on hosting capabilities. WP-Cron is traffic-driven unless a real server cron is configured.

Optional vulnerability intelligence uses the independent WPVulnerability public API. When enabled, plugin/theme slugs and the WordPress core version are sent to the service; plugin/theme versions are compared locally. The service can see the connecting server IP. No site URL, content or credentials are intentionally sent. Results may contain errors or omissions. The initial release does not include automatic malware removal, quarantine, automatic hardening changes, cloud dashboard or generative AI API.

== Installation ==

1. Upload the smartsite-wp-guardian-ai folder to /wp-content/plugins/, or upload the ZIP through Plugins > Add New Plugin > Upload Plugin.
2. Activate the plugin.
3. Open WP Guardian AI in the WordPress admin menu.
4. Select Run full security scan.

== Privacy ==

Findings are stored in the site's own database. WordPress core version checks contact api.wordpress.org; SSL and DNS checks query the site's host and DNS records. Findings are not transmitted to SmartSite.

== License ==

This plugin is licensed under the GPL-2.0-or-later license.
