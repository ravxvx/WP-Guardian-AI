# SmartSite WP Guardian AI

**Free WordPress security health scanner by [SmartSite.ie](https://smartsite.ie/).**

Version: 1.0.0 · License: GPL-2.0-or-later · Requires WordPress 6.5+ and PHP 8.1+

## MVP features
- WordPress core version check (best-effort remote comparison)
- PHP version check
- WP_DEBUG and dashboard file-editor checks
- HTTPS configuration check
- XML-RPC filter status check
- Administrator account count
- Plugin and theme update checks
- Basic uploads directory index-file check
- Security score and local scan history

## Install
Upload the ZIP in **WordPress → Plugins → Add New Plugin → Upload Plugin**, activate it, then open **WP Guardian AI** in the admin menu.

## Important
This is a diagnostic MVP, not a malware scanner, firewall, penetration test or guarantee of security. It does not inspect every file or database record. Review findings and maintain verified backups.

## Privacy
Scan findings are stored in the site's own database. The optional WordPress core version check contacts api.wordpress.org. No scan findings are sent to SmartSite.

## Roadmap
1. Background/paginated scanning for large sites
2. Verified WordPress core checksum comparisons
3. License-compliant vulnerability intelligence providers
4. HTML/PDF reports
5. Scheduled scans and notification preferences
6. Expanded automated tests and compatibility coverage
