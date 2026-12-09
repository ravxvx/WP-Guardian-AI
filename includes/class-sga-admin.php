<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class SGA_Admin {
	public function init() {
		add_action( 'admin_menu', array( $this, 'register_menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'admin_post_sga_run_scan', array( $this, 'handle_scan' ) );
		add_action( 'admin_post_sga_delete_history', array( $this, 'delete_history' ) );
	}
	public function register_menu() {
		add_menu_page( __( 'WP Guardian AI', 'smartsite-wp-guardian-ai' ), __( 'WP Guardian AI', 'smartsite-wp-guardian-ai' ), 'manage_options', 'sga-dashboard', array( $this, 'render_dashboard' ), 'dashicons-shield-alt', 58 );
	}
	public function enqueue_assets( $hook ) {
		if ( 'toplevel_page_sga-dashboard' !== $hook ) { return; }
		wp_enqueue_style( 'sga-admin', SGA_URL . 'assets/css/admin.css', array(), SGA_VERSION );
		wp_enqueue_script( 'sga-admin', SGA_URL . 'assets/js/admin.js', array(), SGA_VERSION, true );
	}
	public function handle_scan() {
		if ( ! current_user_can( 'manage_options' ) ) { wp_die( esc_html__( 'You are not allowed to run scans.', 'smartsite-wp-guardian-ai' ) ); }
		check_admin_referer( 'sga_run_scan' );
		$result = ( new SGA_Scanner() )->run();
		global $wpdb;
		$table = $wpdb->prefix . 'sga_scans';
		$wpdb->insert( $table, array(
			'scan_date' => $result['scan_date'], 'scan_status' => 'completed',
			'security_score' => $result['security_score'], 'total_issues' => $result['total_issues'],
			'findings' => wp_json_encode( $result['findings'] ),
		), array( '%s', '%s', '%d', '%d', '%s' ) );
		wp_safe_redirect( add_query_arg( 'sga_scanned', '1', admin_url( 'admin.php?page=sga-dashboard' ) ) );
		exit;
	}
	public function delete_history() {
		if ( ! current_user_can( 'manage_options' ) ) { wp_die( esc_html__( 'You are not allowed to delete scan history.', 'smartsite-wp-guardian-ai' ) ); }
		check_admin_referer( 'sga_delete_history' );
		global $wpdb;
		$table = $wpdb->prefix . 'sga_scans';
		$wpdb->query( "TRUNCATE TABLE {$table}" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		wp_safe_redirect( admin_url( 'admin.php?page=sga-dashboard&sga_history_deleted=1' ) );
		exit;
	}
	public function render_dashboard() {
		if ( ! current_user_can( 'manage_options' ) ) { return; }
		global $wpdb;
		$table = $wpdb->prefix . 'sga_scans';
		$latest = $wpdb->get_row( "SELECT * FROM {$table} ORDER BY id DESC LIMIT 1" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$history = $wpdb->get_results( "SELECT id, scan_date, security_score, total_issues FROM {$table} ORDER BY id DESC LIMIT 10" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$findings = $latest ? json_decode( $latest->findings, true ) : array();
		?>
		<div class="wrap sga-wrap">
			<header class="sga-header"><div>
				<p class="sga-eyebrow">SMARTSITE.IE · FREE SECURITY TOOL</p>
				<h1><?php esc_html_e( 'WP Guardian AI', 'smartsite-wp-guardian-ai' ); ?></h1>
				<p><?php esc_html_e( 'Privacy-first WordPress security health checks. Scans run locally on this website.', 'smartsite-wp-guardian-ai' ); ?></p>
			</div>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="sga_run_scan"><?php wp_nonce_field( 'sga_run_scan' ); ?>
				<button class="button button-primary sga-scan-button" type="submit"><?php esc_html_e( 'Run security scan', 'smartsite-wp-guardian-ai' ); ?></button>
			</form></header>
			<?php if ( isset( $_GET['sga_scanned'] ) ) : ?><div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Security scan completed.', 'smartsite-wp-guardian-ai' ); ?></p></div><?php endif; ?>
			<?php if ( isset( $_GET['sga_history_deleted'] ) ) : ?><div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Scan history deleted.', 'smartsite-wp-guardian-ai' ); ?></p></div><?php endif; ?>
			<section class="sga-summary">
				<div class="sga-card sga-score-card"><span class="sga-label"><?php esc_html_e( 'Security score', 'smartsite-wp-guardian-ai' ); ?></span><strong><?php echo $latest ? esc_html( $latest->security_score ) : '—'; ?><small>/100</small></strong><p><?php echo $latest ? esc_html( $latest->scan_date ) : esc_html__( 'Run your first scan to get a score.', 'smartsite-wp-guardian-ai' ); ?></p></div>
				<div class="sga-card"><span class="sga-label"><?php esc_html_e( 'Findings', 'smartsite-wp-guardian-ai' ); ?></span><strong><?php echo $latest ? esc_html( $latest->total_issues ) : '—'; ?></strong><p><?php esc_html_e( 'Items requiring review in the latest scan', 'smartsite-wp-guardian-ai' ); ?></p></div>
				<div class="sga-card"><span class="sga-label"><?php esc_html_e( 'Environment', 'smartsite-wp-guardian-ai' ); ?></span><strong><?php echo esc_html( PHP_VERSION ); ?></strong><p><?php echo esc_html( 'WordPress ' . get_bloginfo( 'version' ) ); ?></p></div>
			</section>
			<section class="sga-panel"><h2><?php esc_html_e( 'Latest scan findings', 'smartsite-wp-guardian-ai' ); ?></h2>
			<?php if ( empty( $findings ) ) : ?><p><?php esc_html_e( 'No scan results yet. Select “Run security scan” to begin.', 'smartsite-wp-guardian-ai' ); ?></p>
			<?php else : ?><div class="sga-findings"><?php foreach ( $findings as $finding ) : ?>
				<article class="sga-finding"><div class="sga-finding-top"><h3><?php echo esc_html( $finding['title'] ); ?></h3><span class="sga-status sga-status-<?php echo esc_attr( $finding['status'] ); ?>"><?php echo esc_html( strtoupper( $finding['status'] ) ); ?></span></div>
				<p><?php echo esc_html( $finding['description'] ); ?></p><p class="sga-recommendation"><strong><?php esc_html_e( 'Recommendation:', 'smartsite-wp-guardian-ai' ); ?></strong> <?php echo esc_html( $finding['recommendation'] ); ?></p></article>
			<?php endforeach; ?></div><?php endif; ?></section>
			<section class="sga-panel"><div class="sga-panel-heading"><h2><?php esc_html_e( 'Scan history', 'smartsite-wp-guardian-ai' ); ?></h2>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" onsubmit="return confirm('<?php echo esc_js( __( 'Delete all scan history?', 'smartsite-wp-guardian-ai' ) ); ?>');">
					<input type="hidden" name="action" value="sga_delete_history"><?php wp_nonce_field( 'sga_delete_history' ); ?><button class="button button-secondary" type="submit"><?php esc_html_e( 'Clear history', 'smartsite-wp-guardian-ai' ); ?></button>
				</form></div>
				<table class="widefat striped"><thead><tr><th><?php esc_html_e( 'Date', 'smartsite-wp-guardian-ai' ); ?></th><th><?php esc_html_e( 'Score', 'smartsite-wp-guardian-ai' ); ?></th><th><?php esc_html_e( 'Findings', 'smartsite-wp-guardian-ai' ); ?></th></tr></thead><tbody>
				<?php if ( $history ) : foreach ( $history as $scan ) : ?><tr><td><?php echo esc_html( $scan->scan_date ); ?></td><td><?php echo esc_html( $scan->security_score ); ?>/100</td><td><?php echo esc_html( $scan->total_issues ); ?></td></tr><?php endforeach; else : ?><tr><td colspan="3"><?php esc_html_e( 'No scan history available.', 'smartsite-wp-guardian-ai' ); ?></td></tr><?php endif; ?>
				</tbody></table>
			</section>
			<p class="sga-disclaimer"><?php esc_html_e( 'This tool performs basic diagnostic checks. It is not a malware scanner, penetration test or guarantee of security. Keep verified backups and review findings before making changes.', 'smartsite-wp-guardian-ai' ); ?></p>
		</div>
		<?php
	}
}
