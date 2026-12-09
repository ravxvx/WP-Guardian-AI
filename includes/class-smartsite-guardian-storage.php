<?php
/**
 * Database access for scans.
 *
 * @package SmartSite_Guardian
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin tables; results are not cacheable across requests.

/**
 * Reads and writes the scan history table.
 */
class SmartSite_Guardian_Storage {

	/**
	 * Scan table name.
	 *
	 * @return string
	 */
	public static function scans_table() {
		global $wpdb;
		return $wpdb->prefix . 'smartsite_guardian_scans';
	}

	/**
	 * File hash table name.
	 *
	 * @return string
	 */
	public static function hashes_table() {
		global $wpdb;
		return $wpdb->prefix . 'smartsite_guardian_file_hashes';
	}

	/**
	 * Plugin settings merged with defaults.
	 *
	 * @return array<string,mixed>
	 */
	public static function settings() {
		$defaults = array(
			'retention_days'               => 30,
			'email_notifications'          => 0,
			'external_vulnerability_intel' => 0,
			'scan_schedule'                => 'off',
			'notification_email'           => get_option( 'admin_email' ),
			'delete_data_on_uninstall'     => 0,
		);
		$saved    = get_option( 'smartsite_guardian_settings', array() );
		return array_merge( $defaults, is_array( $saved ) ? $saved : array() );
	}

	/**
	 * Saves a scan result and applies the retention policy.
	 *
	 * @param array<string,mixed> $result Scanner result.
	 * @return void
	 */
	public static function save_scan( $result ) {
		global $wpdb;
		$wpdb->insert(
			self::scans_table(),
			array(
				'scan_date'      => $result['scan_date'],
				'scan_status'    => 'completed',
				'security_score' => $result['security_score'],
				'total_issues'   => $result['total_issues'],
				'findings'       => wp_json_encode( $result['findings'] ),
			),
			array( '%s', '%s', '%d', '%d', '%s' )
		);
		self::prune();
	}

	/**
	 * Deletes scans older than the configured retention period.
	 *
	 * @return void
	 */
	public static function prune() {
		global $wpdb;
		$settings = self::settings();
		$days     = absint( $settings['retention_days'] );
		if ( $days < 1 ) {
			return;
		}
		$cutoff = wp_date( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS * $days );
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE scan_date < %s', self::scans_table(), $cutoff ) );
	}

	/**
	 * Latest scan row.
	 *
	 * @return object|null
	 */
	public static function latest() {
		global $wpdb;
		return $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i ORDER BY id DESC LIMIT 1', self::scans_table() ) );
	}

	/**
	 * Recent scans without findings payload.
	 *
	 * @param int $limit Rows.
	 * @return array<int,object>
	 */
	public static function history( $limit = 10 ) {
		global $wpdb;
		return (array) $wpdb->get_results( $wpdb->prepare( 'SELECT id, scan_date, security_score, total_issues FROM %i ORDER BY id DESC LIMIT %d', self::scans_table(), $limit ) );
	}

	/**
	 * Findings of the latest scan.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	public static function latest_findings() {
		$scan = self::latest();
		if ( ! $scan ) {
			return array();
		}
		$findings = json_decode( $scan->findings, true );
		return is_array( $findings ) ? $findings : array();
	}

	/**
	 * Removes all scan history.
	 *
	 * @return void
	 */
	public static function clear_history() {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'TRUNCATE TABLE %i', self::scans_table() ) );
	}
}
