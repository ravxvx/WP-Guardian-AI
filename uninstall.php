<?php
/**
 * Uninstall cleanup.
 *
 * @package SmartSite_Guardian
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

wp_clear_scheduled_hook( 'smartsite_guardian_scheduled_scan' );

$smartsite_guardian_settings = get_option( 'smartsite_guardian_settings', array() );
if ( empty( $smartsite_guardian_settings['delete_data_on_uninstall'] ) ) {
	return;
}

global $wpdb;
// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Removing this plugin's own tables and transients on uninstall.
$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . 'smartsite_guardian_scans' ) );
$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . 'smartsite_guardian_file_hashes' ) );
$wpdb->query(
	$wpdb->prepare(
		'DELETE FROM %i WHERE option_name LIKE %s OR option_name LIKE %s',
		$wpdb->options,
		$wpdb->esc_like( '_transient_smartsite_guardian_' ) . '%',
		$wpdb->esc_like( '_transient_timeout_smartsite_guardian_' ) . '%'
	)
);
// phpcs:enable

delete_option( 'smartsite_guardian_settings' );
delete_option( 'smartsite_guardian_db_version' );
delete_option( 'smartsite_guardian_baseline_offset' );
