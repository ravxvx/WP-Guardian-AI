<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class SGA_Activator {
	public static function activate() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$table = $wpdb->prefix . 'sga_scans';
		$charset = $wpdb->get_charset_collate();
		$sql = "CREATE TABLE {$table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			scan_date datetime NOT NULL,
			scan_status varchar(20) NOT NULL DEFAULT 'completed',
			security_score smallint(5) unsigned NOT NULL DEFAULT 0,
			total_issues smallint(5) unsigned NOT NULL DEFAULT 0,
			findings longtext NOT NULL,
			PRIMARY KEY  (id),
			KEY scan_date (scan_date)
		) {$charset};";
		dbDelta( $sql );
		if ( false === get_option( 'sga_settings' ) ) {
			add_option( 'sga_settings', array( 'retention_days' => 30, 'email_notifications' => 0 ) );
		}
	}
}
