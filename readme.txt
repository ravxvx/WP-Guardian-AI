=== SmartSite Guardian – Security Scanner & Health Check ===
Contributors: ravxvx
Tags: security, security scan, vulnerability, file integrity, ssl
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 8.1
Stable tag: 1.1.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Security scanner and health check: vulnerability alerts, file change detection, core checksums, SSL and email DNS checks, security score and reports.

== Description ==

SmartSite Guardian is a free WordPress security scanner and site health check made by [SmartSite.ie](https://smartsite.ie/). One click runs a security scan of your configuration, plugins and themes, checks for known vulnerabilities, detects changed core, plugin and theme files, verifies your SSL certificate and email DNS records (SPF, DKIM, DMARC), and gives you a security score with clear, step-by-step hardening recommendations.

Every check is read-only: the plugin never changes your site and never sends scan results anywhere. It is lightweight, has no external dashboard or account, and works on shared hosting.

**What it checks**

* **Security scanner** – WordPress version, PHP version, WP_DEBUG, the dashboard file editor, HTTPS, XML-RPC, number of administrator accounts, plugin and theme updates, wp-config.php permissions and automatic update settings.
* **File integrity** – compares core files with the official WordPress checksums, inspects PHP files found in the uploads folder with simple heuristics, and keeps a SHA-256 baseline of plugin and theme files. Large sites are hashed in batches; every scan continues where the previous one stopped.
* **SSL & DNS monitor** – verifies the TLS certificate and its expiry, and looks for SPF, DMARC and DKIM (common selectors) records.
* **Known vulnerabilities (optional)** – checks installed plugins, the active theme and WordPress core against the public WPVulnerability database. Disabled by default.
* **Security score and history** – a 0–100 score, the list of items to review and a configurable history.
* **Reports** – download a self-contained HTML report and print it to PDF from your browser.
* **Scheduled scans** – optional daily or weekly scans with an email when something needs review.

**Important limitations**

This is a diagnostic tool, not a malware scanner, firewall, penetration test or guarantee of security. Heuristic checks can produce false positives. A file hash change may be a legitimate update. DKIM checks use common selectors only. Network checks depend on your hosting. WP-Cron runs only when the site receives visits unless a real server cron is configured.

== External services ==

This plugin connects to the following services.

**WPVulnerability API (optional, off by default)**
WPVulnerability is a public database of known security vulnerabilities in WordPress core, plugins and themes. The plugin uses it to tell you whether an installed component version has a published security advisory.
Requests are sent only after an administrator enables "External vulnerability intelligence" in SmartSite Guardian → Settings, and only while a scan runs (manual or scheduled). For each component the plugin sends the plugin or theme slug, or the WordPress core version, to https://www.wpvulnerability.net/. Installed plugin and theme versions are compared on your server and are not sent. The site URL, content and credentials are not sent; the service can see the IP address of your server. Responses are cached for 12 hours.
The service is provided by ROBOTSTXT. Terms of use: https://www.robotstxt.es/legal/ · Data license: https://www.wpvulnerability.com/license/ · Privacy policy: https://www.wpvulnerability.com/privacy/

**WordPress.org APIs**
The scan uses the WordPress core functions that check for core, plugin and theme updates (wp_version_check, wp_update_plugins, wp_update_themes) and download the official core file checksums (get_core_checksums). These send the same data WordPress already sends during its own update checks (WordPress version, PHP version, locale, list of installed plugins and themes, site URL) to api.wordpress.org.
Privacy policy: https://wordpress.org/about/privacy/

**Your own site and DNS**
The SSL check opens a TLS connection to your own site address, and the DNS check queries the public DNS records of your domain. No third-party service is involved beyond your DNS resolver.

== Installation ==

1. Upload the plugin through Plugins → Add New Plugin → Upload Plugin, or install it from the WordPress.org plugin directory.
2. Activate the plugin.
3. Open SmartSite Guardian in the admin menu.
4. Click "Run full security scan".

== Frequently Asked Questions ==

= Does the plugin change my site? =

No. Every check is read-only. Recommendations explain what you can change yourself.

= Is SmartSite Guardian a malware scanner or firewall? =

It is a security scanner and health check. It flags suspicious code patterns in PHP files inside uploads and core, plugin or theme files that changed, which are common signs of a hacked site, but it does not remove malware and it is not a firewall. Use it together with backups and, if you need one, a firewall.

= Who makes SmartSite Guardian? =

SmartSite Guardian is made by [SmartSite.ie](https://smartsite.ie/). If you need hands-on help with the issues the scan finds, you can contact us there. The plugin works fully without any account or paid service.

= Is my data sent to SmartSite? =

No. Scan results are stored only in your own WordPress database.

= Why does a full scan take a while? =

The scan hashes plugin and theme files, checks updates, your certificate and DNS records. File hashing and optional vulnerability lookups have time limits so the scan finishes on shared hosting; remaining work continues during the next scan.

= What happens when I delete the plugin? =

Scheduled scans are always removed. Scan history, file hashes and settings are deleted only if you enable "Delete all data when the plugin is deleted" in Settings.

== Screenshots ==

1. Dashboard with the security score, items to review and scan history.
2. File integrity: core checksums, PHP files in uploads and the plugin/theme file baseline.
3. SSL & DNS monitor: TLS certificate, SPF, DMARC and DKIM checks.
4. Settings: scheduled scans, email notifications, optional vulnerability lookups and data retention.
5. Reports: downloadable HTML report and scan history.

== Changelog ==

= 1.1.1 =
* Admin footer credit and readme link to SmartSite.ie.
* File baseline resolves every installed theme through its own registered theme root.
* External services: links to the WPVulnerability terms of use, data license and privacy policy.

= 1.1.0 =
* Renamed to SmartSite Guardian – Security Scanner & Health Check (new slug smartsite-guardian).
* All database queries use prepared statements with identifier placeholders.
* Unique smartsite_guardian prefix for functions, classes, options, tables, hooks and transients.
* Full translation support.
* Plugin and theme files are hashed in rotating batches so every file is eventually covered.
* Core checksum check ignores bundled plugins and themes in wp-content, which may be legitimately removed.
* HTTPS check works in scheduled scans and WP-CLI.
* Vulnerability lookups report how many components were checked; remaining components continue in the next scans.
* Scan history retention now applies to scheduled scans too.
* New setting to delete all plugin data on uninstall.
* Time limits for file hashing and remote lookups.
* A small index.php directory guard in uploads is no longer reported as a PHP file.

= 1.0.0 =
* Initial release.

== Upgrade Notice ==

= 1.1.1 =
Themes in additional theme directories are now included in the file baseline.

= 1.1.0 =
New plugin slug. If you installed version 1.0.0 from GitHub, deactivate and delete it after installing 1.1.0.
