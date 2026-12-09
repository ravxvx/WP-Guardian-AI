<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class SGA_Activator {
	public static function activate() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$charset = $wpdb->get_charset_collate();
		$scans = $wpdb->prefix . 'sga_scans';
		$hashes = $wpdb->prefix . 'sga_file_hashes';
		$sql_scans = "CREATE TABLE {$scans} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			scan_date datetime NOT NULL,
			scan_status varchar(20) NOT NULL DEFAULT 'completed',
			security_score smallint(5) unsigned NOT NULL DEFAULT 0,
			total_issues smallint(5) unsigned NOT NULL DEFAULT 0,
			findings longtext NOT NULL,
			PRIMARY KEY  (id),
			KEY scan_date (scan_date)
		) {$charset};";
		$sql_hashes = "CREATE TABLE {$hashes} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			file_path varchar(500) NOT NULL,
			sha256 char(64) NOT NULL,
			first_seen datetime NOT NULL,
			last_seen datetime NOT NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY file_path (file_path(191))
		) {$charset};";
		dbDelta( $sql_scans );
		dbDelta( $sql_hashes );
		if ( false === get_option( 'sga_settings' ) ) {
			add_option( 'sga_settings', array(
				'retention_days' => 30,
				'email_notifications' => 0,
				'scan_schedule' => 'off',
				'notification_email' => get_option( 'admin_email' ),
			) );
		}
	}
}
