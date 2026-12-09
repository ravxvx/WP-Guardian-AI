<?php
/**
 * Activation and schema.
 *
 * @package SmartSite_Guardian
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Creates tables and default settings.
 */
class SmartSite_Guardian_Activator {

	/**
	 * Runs on activation and after version changes.
	 *
	 * @return void
	 */
	public static function activate() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$charset = $wpdb->get_charset_collate();
		$scans   = SmartSite_Guardian_Storage::scans_table();
		$hashes  = SmartSite_Guardian_Storage::hashes_table();

		dbDelta(
			"CREATE TABLE {$scans} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			scan_date datetime NOT NULL,
			scan_status varchar(20) NOT NULL DEFAULT 'completed',
			security_score smallint(5) unsigned NOT NULL DEFAULT 0,
			total_issues smallint(5) unsigned NOT NULL DEFAULT 0,
			findings longtext NOT NULL,
			PRIMARY KEY  (id),
			KEY scan_date (scan_date)
		) {$charset};"
		);
		dbDelta(
			"CREATE TABLE {$hashes} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			path_hash char(32) NOT NULL,
			file_path varchar(1000) NOT NULL,
			sha256 char(64) NOT NULL,
			first_seen datetime NOT NULL,
			last_seen datetime NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY path_hash (path_hash)
		) {$charset};"
		);

		if ( false === get_option( 'smartsite_guardian_settings' ) ) {
			add_option( 'smartsite_guardian_settings', SmartSite_Guardian_Storage::settings(), '', false );
		}
		update_option( 'smartsite_guardian_db_version', SMARTSITE_GUARDIAN_VERSION );
	}

	/**
	 * Removes scheduled events. Settings are kept so they can be restored.
	 *
	 * @return void
	 */
	public static function deactivate() {
		wp_clear_scheduled_hook( 'smartsite_guardian_scheduled_scan' );
	}
}
