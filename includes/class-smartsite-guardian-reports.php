<?php
/**
 * HTML report export.
 *
 * @package SmartSite_Guardian
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Exports the latest scan as a self-contained HTML file.
 */
class SmartSite_Guardian_Reports {

	/**
	 * Sends the latest report as a download.
	 *
	 * @return void
	 */
	public function export_latest() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to export reports.', 'smartsite-guardian' ) );
		}
		check_admin_referer( 'smartsite_guardian_export_report' );
		$scan = SmartSite_Guardian_Storage::latest();
		if ( ! $scan ) {
			wp_die( esc_html__( 'No scan report is available yet.', 'smartsite-guardian' ) );
		}
		$findings = json_decode( $scan->findings, true );

		nocache_headers();
		header( 'Content-Type: text/html; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="smartsite-guardian-report-' . gmdate( 'Y-m-d' ) . '.html"' );

		echo '<!doctype html><html><head><meta charset="utf-8"><title>' . esc_html__( 'SmartSite Guardian report', 'smartsite-guardian' ) . '</title>';
		echo '<style>body{font:15px Arial,sans-serif;max-width:900px;margin:40px auto;color:#17243a}h1{color:#12334a}.score{font-size:34px;font-weight:bold}.item{padding:14px 0;border-bottom:1px solid #ddd}small{color:#667}</style></head><body>';
		echo '<h1>' . esc_html__( 'SmartSite Guardian', 'smartsite-guardian' ) . '</h1>';
		echo '<p>' . esc_html( get_bloginfo( 'name' ) ) . ' · ' . esc_html( home_url() ) . '</p>';
		echo '<p><strong>' . esc_html__( 'Scan date:', 'smartsite-guardian' ) . '</strong> ' . esc_html( $scan->scan_date ) . '</p>';
		/* translators: %d: score from 0 to 100. */
		echo '<p class="score">' . esc_html( sprintf( __( 'Security score: %d/100', 'smartsite-guardian' ), (int) $scan->security_score ) ) . '</p>';
		/* translators: %d: number of findings. */
		echo '<p>' . esc_html( sprintf( __( 'Items to review: %d', 'smartsite-guardian' ), (int) $scan->total_issues ) ) . '</p>';
		foreach ( (array) $findings as $f ) {
			echo '<section class="item"><h2>' . esc_html( $f['title'] ) . '</h2>';
			echo '<p><strong>' . esc_html( SmartSite_Guardian_Finding::status_label( $f['status'] ) . ' · ' . SmartSite_Guardian_Finding::severity_label( $f['severity'] ) ) . '</strong></p>';
			echo '<p>' . esc_html( $f['description'] ) . '</p>';
			echo '<p><strong>' . esc_html__( 'Recommendation:', 'smartsite-guardian' ) . '</strong> ' . esc_html( $f['recommendation'] ) . '</p></section>';
		}
		echo '<hr><small>' . esc_html__( 'Diagnostic report only. Not a penetration test, malware verdict or guarantee of security.', 'smartsite-guardian' ) . '</small></body></html>';
		exit;
	}
}
