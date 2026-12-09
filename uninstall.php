<?php
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) { exit; }
// Preserve scan history by default. Site owners may opt in to deletion.
$settings = get_option( 'sga_settings', array() );
if ( ! empty( $settings['delete_data_on_uninstall'] ) ) {
	global $wpdb;
	$table = $wpdb->prefix . 'sga_scans';
	$wpdb->query( "DROP TABLE IF EXISTS {$table}" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	delete_option( 'sga_settings' );
	delete_transient( 'sga_wp_latest_version' );
}
