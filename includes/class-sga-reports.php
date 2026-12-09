<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }
class SGA_Reports {
	public function export_latest() {
		if(!current_user_can('manage_options')){wp_die(esc_html__('You are not allowed to export reports.','smartsite-wp-guardian-ai'));}
		check_admin_referer('sga_export_report');
		global $wpdb; $table=$wpdb->prefix.'sga_scans';
		$scan=$wpdb->get_row("SELECT * FROM {$table} ORDER BY id DESC LIMIT 1"); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		if(!$scan){wp_die(esc_html__('No scan report is available yet.','smartsite-wp-guardian-ai'));}
		$findings=json_decode($scan->findings,true); nocache_headers();
		header('Content-Type: text/html; charset=utf-8'); header('Content-Disposition: attachment; filename="smartsite-guardian-report-'.gmdate('Y-m-d').'.html"');
		echo '<!doctype html><html><head><meta charset="utf-8"><title>SmartSite WP Guardian AI Report</title><style>body{font:15px Arial,sans-serif;max-width:900px;margin:40px auto;color:#17243a}h1{color:#12334a}.score{font-size:34px;font-weight:bold}.item{padding:14px 0;border-bottom:1px solid #ddd}small{color:#667}</style></head><body>';
		echo '<h1>SmartSite WP Guardian AI</h1><p>Security health report</p><p><strong>Scan date:</strong> '.esc_html($scan->scan_date).'</p><p class="score">Security score: '.esc_html($scan->security_score).'/100</p><p>Findings: '.esc_html($scan->total_issues).'</p>';
		foreach((array)$findings as $f){echo '<section class="item"><h2>'.esc_html($f['title']).'</h2><p><strong>'.esc_html(strtoupper($f['status'])).' · '.esc_html(strtoupper($f['severity'])).'</strong></p><p>'.esc_html($f['description']).'</p><p><strong>Recommendation:</strong> '.esc_html($f['recommendation']).'</p></section>';}
		echo '<hr><small>Diagnostic report only. Not a penetration test, malware verdict or guarantee of security.</small></body></html>'; exit;
	}
}
