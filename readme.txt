=== SmartSite WP Guardian AI ===
Contributors: smartsite
Tags: security, scanner, health-check, monitoring, privacy
Requires at least: 6.5
Tested up to: 6.8
Requires PHP: 8.1
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

A privacy-first WordPress security health scanner with local checks, findings and a security score.

== Description ==
SmartSite WP Guardian AI performs basic diagnostic checks for WordPress administrators.

Features:
* WordPress core version check (best-effort remote comparison).
* PHP version check.
* WP_DEBUG and dashboard file-editor checks.
* HTTPS configuration check.
* XML-RPC filter status check.
* Administrator account count.
* Plugin and theme update checks.
* Basic uploads directory index-file check.
* Security score and scan history.
* Local findings and recommendations.

== Important limitations ==
This is an initial diagnostic release. It is not a malware scanner, firewall, vulnerability database, penetration-testing tool or guarantee of security. It does not inspect every file or database record. The HTTPS check may need interpretation behind reverse proxies. The uploads index-file check cannot verify web-server directory-listing configuration.

== Installation ==
1. Upload the smartsite-wp-guardian-ai folder to /wp-content/plugins/, or upload the ZIP through Plugins > Add New > Upload Plugin.
2. Activate the plugin.
3. Open WP Guardian AI in the WordPress admin menu.
4. Select Run security scan.

== Privacy ==
Scan results are stored locally in the WordPress database. The WordPress core version check may contact api.wordpress.org. No scan findings are transmitted to SmartSite.

== License ==
This plugin is licensed under the GPL-2.0-or-later license.
