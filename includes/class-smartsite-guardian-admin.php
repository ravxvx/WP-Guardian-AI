<?php
/**
 * Admin screens and form handlers.
 *
 * @package SmartSite_Guardian
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Admin UI.
 */
class SmartSite_Guardian_Admin {

	/**
	 * Main menu slug.
	 */
	const SLUG = 'smartsite-guardian';

	/**
	 * Finding ids shown on each sub-page.
	 */
	const INTEGRITY_IDS = array( 'core_checksums', 'uploads_php', 'file_baseline' );
	const MONITOR_IDS   = array( 'ssl_certificate', 'spf_record', 'dmarc_record', 'dkim_record', 'dns_records' );
	const HARDENING_IDS = array( 'debug_mode', 'file_editor', 'wp_config', 'auto_updates', 'https', 'xmlrpc', 'uploads_index' );

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public function init() {
		add_action( 'admin_menu', array( $this, 'register_menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'admin_post_smartsite_guardian_run_scan', array( $this, 'handle_scan' ) );
		add_action( 'admin_post_smartsite_guardian_delete_history', array( $this, 'delete_history' ) );
		add_action( 'admin_post_smartsite_guardian_export_report', array( $this, 'export_report' ) );
		add_action( 'admin_post_smartsite_guardian_save_settings', array( $this, 'save_settings' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( SMARTSITE_GUARDIAN_FILE ), array( $this, 'action_links' ) );
		add_filter( 'admin_footer_text', array( $this, 'footer_credit' ) );
	}

	/**
	 * Shows a "by SmartSite.ie" credit in the admin footer of this plugin's screens only.
	 *
	 * @param string $text Default footer text.
	 * @return string
	 */
	public function footer_credit( $text ) {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( ! $screen || false === strpos( (string) $screen->id, self::SLUG ) ) {
			return $text;
		}
		return sprintf(
			/* translators: %s: link to SmartSite.ie. */
			esc_html__( 'SmartSite Guardian is made by %s.', 'smartsite-guardian' ),
			'<a href="https://smartsite.ie/" target="_blank" rel="noopener">SmartSite.ie</a>'
		);
	}

	/**
	 * Adds a Settings link on the Plugins screen.
	 *
	 * @param array<int|string,string> $links Links.
	 * @return array<int|string,string>
	 */
	public function action_links( $links ) {
		array_unshift( $links, '<a href="' . esc_url( admin_url( 'admin.php?page=' . self::SLUG ) ) . '">' . esc_html__( 'Dashboard', 'smartsite-guardian' ) . '</a>' );
		return $links;
	}

	/**
	 * Registers the menu.
	 *
	 * @return void
	 */
	public function register_menu() {
		add_menu_page( __( 'SmartSite Guardian', 'smartsite-guardian' ), __( 'SmartSite Guardian', 'smartsite-guardian' ), 'manage_options', self::SLUG, array( $this, 'render_dashboard' ), 'dashicons-shield-alt', 58 );
		$pages = array(
			''            => array( __( 'Dashboard', 'smartsite-guardian' ), 'render_dashboard' ),
			'-scanner'    => array( __( 'Security Scanner', 'smartsite-guardian' ), 'render_scanner' ),
			'-components' => array( __( 'Plugin & Theme Security', 'smartsite-guardian' ), 'render_components' ),
			'-hardening'  => array( __( 'Security Hardening', 'smartsite-guardian' ), 'render_hardening' ),
			'-integrity'  => array( __( 'File Integrity', 'smartsite-guardian' ), 'render_integrity' ),
			'-monitor'    => array( __( 'SSL & DNS Monitor', 'smartsite-guardian' ), 'render_monitor' ),
			'-reports'    => array( __( 'Reports', 'smartsite-guardian' ), 'render_reports' ),
			'-settings'   => array( __( 'Settings', 'smartsite-guardian' ), 'render_settings' ),
		);
		foreach ( $pages as $suffix => $page ) {
			add_submenu_page( self::SLUG, $page[0], $page[0], 'manage_options', self::SLUG . $suffix, array( $this, $page[1] ) );
		}
	}

	/**
	 * Loads assets on plugin screens only.
	 *
	 * @param string $hook Screen hook suffix.
	 * @return void
	 */
	public function enqueue_assets( $hook ) {
		if ( false === strpos( $hook, self::SLUG ) ) {
			return;
		}
		wp_enqueue_style( 'smartsite-guardian-admin', SMARTSITE_GUARDIAN_URL . 'assets/css/admin.css', array(), SMARTSITE_GUARDIAN_VERSION );
		wp_enqueue_script( 'smartsite-guardian-admin', SMARTSITE_GUARDIAN_URL . 'assets/js/admin.js', array(), SMARTSITE_GUARDIAN_VERSION, true );
		wp_localize_script(
			'smartsite-guardian-admin',
			'smartsiteGuardian',
			array(
				'scanning' => __( 'Scanning…', 'smartsite-guardian' ),
			)
		);
	}

	/**
	 * Hidden fields and nonce for an admin-post form.
	 *
	 * @param string $action Action suffix.
	 * @return void
	 */
	private function form_fields( $action ) {
		echo '<input type="hidden" name="action" value="' . esc_attr( 'smartsite_guardian_' . $action ) . '">';
		wp_nonce_field( 'smartsite_guardian_' . $action );
	}

	/**
	 * Page header with scan button.
	 *
	 * @param string $subtitle Subtitle.
	 * @return void
	 */
	private function header( $subtitle ) {
		?>
		<header class="ssguard-header">
			<div>
				<p class="ssguard-eyebrow"><?php esc_html_e( 'SmartSite.ie · Security health check', 'smartsite-guardian' ); ?></p>
				<h1><?php esc_html_e( 'SmartSite Guardian', 'smartsite-guardian' ); ?></h1>
				<p><?php echo esc_html( $subtitle ); ?></p>
			</div>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="ssguard-scan-form">
				<?php $this->form_fields( 'run_scan' ); ?>
				<button class="button button-primary ssguard-scan-button" type="submit"><?php esc_html_e( 'Run full security scan', 'smartsite-guardian' ); ?></button>
			</form>
		</header>
		<hr class="wp-header-end">
		<?php
	}

	/**
	 * Renders finding cards.
	 *
	 * @param array<int,array<string,mixed>> $findings Findings.
	 * @return void
	 */
	private function finding_cards( $findings ) {
		if ( empty( $findings ) ) {
			echo '<p>' . esc_html__( 'No results yet. Run a full security scan to populate this page.', 'smartsite-guardian' ) . '</p>';
			return;
		}
		// Items to review first, most severe first.
		$rank = array_flip( array( 'critical', 'high', 'medium', 'low', 'info' ) );
		usort(
			$findings,
			function ( $a, $b ) use ( $rank ) {
				$pa = 'pass' === $a['status'] ? 1 : 0;
				$pb = 'pass' === $b['status'] ? 1 : 0;
				if ( $pa !== $pb ) {
					return $pa - $pb;
				}
				return ( $rank[ $a['severity'] ] ?? 4 ) - ( $rank[ $b['severity'] ] ?? 4 );
			}
		);
		echo '<div class="ssguard-findings">';
		foreach ( $findings as $f ) {
			$status = 'pass' === $f['status'] ? 'pass' : 'warning';
			echo '<article class="ssguard-finding"><div class="ssguard-finding-top"><h3>' . esc_html( $f['title'] ) . '</h3>';
			echo '<span class="ssguard-status ssguard-status-' . esc_attr( $status ) . '">' . esc_html( SmartSite_Guardian_Finding::status_label( $status ) . ' · ' . SmartSite_Guardian_Finding::severity_label( $f['severity'] ) ) . '</span></div>';
			echo '<p>' . esc_html( $f['description'] ) . '</p>';
			echo '<p class="ssguard-recommendation"><strong>' . esc_html__( 'Recommendation:', 'smartsite-guardian' ) . '</strong> ' . esc_html( $f['recommendation'] ) . '</p></article>';
		}
		echo '</div>';
	}

	/**
	 * Latest findings filtered by id list or callback.
	 *
	 * @param callable $filter Receives a finding, returns bool.
	 * @return array<int,array<string,mixed>>
	 */
	private function filtered( $filter ) {
		return array_values( array_filter( SmartSite_Guardian_Storage::latest_findings(), $filter ) );
	}

	/**
	 * Renders a sub-page with filtered findings.
	 *
	 * @param string   $subtitle   Header subtitle.
	 * @param string   $heading    Panel heading.
	 * @param callable $filter     Filter.
	 * @param string   $disclaimer Optional note.
	 * @return void
	 */
	private function render_section( $subtitle, $heading, $filter, $disclaimer = '' ) {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		echo '<div class="wrap ssguard-wrap">';
		$this->header( $subtitle );
		echo '<section class="ssguard-panel"><h2>' . esc_html( $heading ) . '</h2>';
		$this->finding_cards( $this->filtered( $filter ) );
		if ( $disclaimer ) {
			echo '<p class="ssguard-disclaimer">' . esc_html( $disclaimer ) . '</p>';
		}
		echo '</section></div>';
	}

	/**
	 * Manual scan handler.
	 *
	 * @return void
	 */
	public function handle_scan() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'smartsite-guardian' ) );
		}
		check_admin_referer( 'smartsite_guardian_run_scan' );
		SmartSite_Guardian_Storage::save_scan( ( new SmartSite_Guardian_Scanner() )->run() );
		$back = wp_get_referer() ? wp_get_referer() : admin_url( 'admin.php?page=' . self::SLUG );
		wp_safe_redirect( add_query_arg( 'smartsite_guardian_scanned', '1', $back ) );
		exit;
	}

	/**
	 * Clears scan history.
	 *
	 * @return void
	 */
	public function delete_history() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'smartsite-guardian' ) );
		}
		check_admin_referer( 'smartsite_guardian_delete_history' );
		SmartSite_Guardian_Storage::clear_history();
		wp_safe_redirect( admin_url( 'admin.php?page=' . self::SLUG . '-reports&smartsite_guardian_cleared=1' ) );
		exit;
	}

	/**
	 * Report download.
	 *
	 * @return void
	 */
	public function export_report() {
		( new SmartSite_Guardian_Reports() )->export_latest();
	}

	/**
	 * Saves settings.
	 *
	 * @return void
	 */
	public function save_settings() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'smartsite-guardian' ) );
		}
		check_admin_referer( 'smartsite_guardian_save_settings' );

		$schedule = isset( $_POST['scan_schedule'] ) ? sanitize_key( wp_unslash( $_POST['scan_schedule'] ) ) : 'off';
		if ( ! in_array( $schedule, array( 'off', 'daily', 'smartsite_guardian_weekly' ), true ) ) {
			$schedule = 'off';
		}
		$email = isset( $_POST['notification_email'] ) ? sanitize_email( wp_unslash( $_POST['notification_email'] ) ) : '';
		if ( ! is_email( $email ) ) {
			$email = get_option( 'admin_email' );
		}
		$settings = array(
			'retention_days'               => isset( $_POST['retention_days'] ) ? min( 365, absint( $_POST['retention_days'] ) ) : 30,
			'email_notifications'          => empty( $_POST['email_notifications'] ) ? 0 : 1,
			'external_vulnerability_intel' => empty( $_POST['external_vulnerability_intel'] ) ? 0 : 1,
			'delete_data_on_uninstall'     => empty( $_POST['delete_data_on_uninstall'] ) ? 0 : 1,
			'scan_schedule'                => $schedule,
			'notification_email'           => $email,
		);
		update_option( 'smartsite_guardian_settings', $settings, false );
		SmartSite_Guardian_Notifications::reschedule( $schedule );
		SmartSite_Guardian_Storage::prune();
		wp_safe_redirect( admin_url( 'admin.php?page=' . self::SLUG . '-settings&smartsite_guardian_saved=1' ) );
		exit;
	}

	/**
	 * Shows a success notice when a flag is present in the URL.
	 *
	 * @param string $flag    Query arg.
	 * @param string $message Message.
	 * @return void
	 */
	private function notice( $flag, $message ) {
		if ( isset( $_GET[ $flag ] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display-only flag set by our own redirect.
			echo '<div class="notice notice-success is-dismissible"><p>' . esc_html( $message ) . '</p></div>';
		}
	}

	/**
	 * Scan history table.
	 *
	 * @param array<int,object> $history Rows.
	 * @return void
	 */
	private function history_table( $history ) {
		echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'Date', 'smartsite-guardian' ) . '</th><th>' . esc_html__( 'Score', 'smartsite-guardian' ) . '</th><th>' . esc_html__( 'Items to review', 'smartsite-guardian' ) . '</th></tr></thead><tbody>';
		if ( $history ) {
			foreach ( $history as $s ) {
				echo '<tr><td>' . esc_html( $s->scan_date ) . '</td><td>' . esc_html( $s->security_score ) . '/100</td><td>' . esc_html( $s->total_issues ) . '</td></tr>';
			}
		} else {
			echo '<tr><td colspan="3">' . esc_html__( 'No scan history yet.', 'smartsite-guardian' ) . '</td></tr>';
		}
		echo '</tbody></table>';
	}

	/**
	 * Dashboard page.
	 *
	 * @return void
	 */
	public function render_dashboard() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$latest = SmartSite_Guardian_Storage::latest();
		?>
		<div class="wrap ssguard-wrap">
			<?php $this->header( __( 'WordPress security health and diagnostics', 'smartsite-guardian' ) ); ?>
			<?php $this->notice( 'smartsite_guardian_scanned', __( 'Full scan completed. Review the findings below.', 'smartsite-guardian' ) ); ?>
			<section class="ssguard-summary">
				<div class="ssguard-card">
					<span class="ssguard-label"><?php esc_html_e( 'Security score', 'smartsite-guardian' ); ?></span>
					<strong><?php echo $latest ? esc_html( $latest->security_score ) : '—'; ?><small>/100</small></strong>
					<p><?php echo $latest ? esc_html( $latest->scan_date ) : esc_html__( 'Run your first scan.', 'smartsite-guardian' ); ?></p>
				</div>
				<div class="ssguard-card">
					<span class="ssguard-label"><?php esc_html_e( 'Findings', 'smartsite-guardian' ); ?></span>
					<strong><?php echo $latest ? esc_html( $latest->total_issues ) : '—'; ?></strong>
					<p><?php esc_html_e( 'Items requiring administrator review', 'smartsite-guardian' ); ?></p>
				</div>
				<div class="ssguard-card">
					<span class="ssguard-label"><?php esc_html_e( 'Environment', 'smartsite-guardian' ); ?></span>
					<strong><?php echo esc_html( PHP_VERSION ); ?></strong>
					<?php /* translators: %s: WordPress version. */ ?>
					<p><?php echo esc_html( sprintf( __( 'WordPress %s', 'smartsite-guardian' ), get_bloginfo( 'version' ) ) ); ?></p>
				</div>
			</section>
			<section class="ssguard-panel"><h2><?php esc_html_e( 'Latest security findings', 'smartsite-guardian' ); ?></h2><?php $this->finding_cards( SmartSite_Guardian_Storage::latest_findings() ); ?></section>
			<section class="ssguard-panel"><h2><?php esc_html_e( 'Recent scan history', 'smartsite-guardian' ); ?></h2><?php $this->history_table( SmartSite_Guardian_Storage::history() ); ?></section>
			<p class="ssguard-disclaimer"><?php esc_html_e( 'Diagnostic checks only. This plugin is not a malware scanner, firewall, penetration test or guarantee of security. Review all findings and keep verified backups.', 'smartsite-guardian' ); ?></p>
		</div>
		<?php
	}

	/**
	 * Scanner page.
	 *
	 * @return void
	 */
	public function render_scanner() {
		$excluded = array_merge( self::INTEGRITY_IDS, self::MONITOR_IDS, array( 'vulnerability_intel' ) );
		$this->render_section(
			__( 'Core, PHP, WordPress configuration, plugin and theme checks', 'smartsite-guardian' ),
			__( 'Security scanner results', 'smartsite-guardian' ),
			function ( $f ) use ( $excluded ) {
				return ! in_array( $f['id'], $excluded, true ) && 0 !== strpos( $f['id'], 'vuln_' );
			}
		);
	}

	/**
	 * Plugin & theme page.
	 *
	 * @return void
	 */
	public function render_components() {
		$this->render_section(
			__( 'Installed plugin and theme updates plus optional known vulnerability intelligence', 'smartsite-guardian' ),
			__( 'Plugin & Theme Security', 'smartsite-guardian' ),
			function ( $f ) {
				return in_array( $f['id'], array( 'plugin_updates', 'theme_updates', 'vulnerability_intel' ), true ) || 0 === strpos( $f['id'], 'vuln_' );
			},
			__( 'Vulnerability intelligence is optional and disabled by default. When enabled, component slugs are sent to WPVulnerability; versions are compared locally. Private or renamed components may not map correctly. Review advisories before taking action.', 'smartsite-guardian' )
		);
	}

	/**
	 * Hardening page.
	 *
	 * @return void
	 */
	public function render_hardening() {
		$this->render_section(
			__( 'WordPress configuration and hardening recommendations', 'smartsite-guardian' ),
			__( 'Security Hardening', 'smartsite-guardian' ),
			function ( $f ) {
				return in_array( $f['id'], self::HARDENING_IDS, true );
			}
		);
	}

	/**
	 * Integrity page.
	 *
	 * @return void
	 */
	public function render_integrity() {
		$this->render_section(
			__( 'Core checksum verification and plugin/theme file change monitoring', 'smartsite-guardian' ),
			__( 'File integrity results', 'smartsite-guardian' ),
			function ( $f ) {
				return in_array( $f['id'], self::INTEGRITY_IDS, true );
			},
			__( 'Plugin and theme files are hashed in batches; each scan continues where the previous one stopped. Changed files may be legitimate updates and are not automatically malware.', 'smartsite-guardian' )
		);
	}

	/**
	 * SSL/DNS page.
	 *
	 * @return void
	 */
	public function render_monitor() {
		$this->render_section(
			__( 'TLS certificate and email DNS record checks', 'smartsite-guardian' ),
			__( 'SSL & DNS results', 'smartsite-guardian' ),
			function ( $f ) {
				return in_array( $f['id'], self::MONITOR_IDS, true );
			},
			__( 'DKIM detection checks common selectors only. DNS results depend on the resolver available to your hosting environment.', 'smartsite-guardian' )
		);
	}

	/**
	 * Reports page.
	 *
	 * @return void
	 */
	public function render_reports() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		?>
		<div class="wrap ssguard-wrap">
			<?php $this->header( __( 'Exportable security reports and scan history', 'smartsite-guardian' ) ); ?>
			<?php $this->notice( 'smartsite_guardian_cleared', __( 'Scan history cleared.', 'smartsite-guardian' ) ); ?>
			<section class="ssguard-panel">
				<h2><?php esc_html_e( 'Latest report', 'smartsite-guardian' ); ?></h2>
				<p><?php esc_html_e( 'Export the latest scan as a self-contained HTML report. Open it in a browser and use Print → Save as PDF if you need a PDF copy.', 'smartsite-guardian' ); ?></p>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<?php $this->form_fields( 'export_report' ); ?>
					<button class="button button-primary" type="submit"><?php esc_html_e( 'Download HTML report', 'smartsite-guardian' ); ?></button>
				</form>
			</section>
			<section class="ssguard-panel">
				<div class="ssguard-panel-heading">
					<h2><?php esc_html_e( 'Scan history', 'smartsite-guardian' ); ?></h2>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" data-ssguard-confirm="<?php esc_attr_e( 'Delete all scan history?', 'smartsite-guardian' ); ?>">
						<?php $this->form_fields( 'delete_history' ); ?>
						<button class="button button-secondary" type="submit"><?php esc_html_e( 'Clear history', 'smartsite-guardian' ); ?></button>
					</form>
				</div>
				<?php $this->history_table( SmartSite_Guardian_Storage::history() ); ?>
			</section>
		</div>
		<?php
	}

	/**
	 * Settings page.
	 *
	 * @return void
	 */
	public function render_settings() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$s = SmartSite_Guardian_Storage::settings();
		?>
		<div class="wrap ssguard-wrap">
			<?php $this->header( __( 'Scheduled checks, email notifications and data retention', 'smartsite-guardian' ) ); ?>
			<?php $this->notice( 'smartsite_guardian_saved', __( 'Settings saved.', 'smartsite-guardian' ) ); ?>
			<section class="ssguard-panel">
				<h2><?php esc_html_e( 'Notifications & settings', 'smartsite-guardian' ); ?></h2>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<?php $this->form_fields( 'save_settings' ); ?>
					<table class="form-table" role="presentation">
						<tr>
							<th scope="row"><label for="ssguard_schedule"><?php esc_html_e( 'Automatic scan schedule', 'smartsite-guardian' ); ?></label></th>
							<td>
								<select id="ssguard_schedule" name="scan_schedule">
									<option value="off" <?php selected( $s['scan_schedule'], 'off' ); ?>><?php esc_html_e( 'Off', 'smartsite-guardian' ); ?></option>
									<option value="daily" <?php selected( $s['scan_schedule'], 'daily' ); ?>><?php esc_html_e( 'Daily', 'smartsite-guardian' ); ?></option>
									<option value="smartsite_guardian_weekly" <?php selected( $s['scan_schedule'], 'smartsite_guardian_weekly' ); ?>><?php esc_html_e( 'Weekly', 'smartsite-guardian' ); ?></option>
								</select>
								<p class="description"><?php esc_html_e( 'Scheduled scans use WP-Cron, which runs when the site receives visits. For reliable scheduling, configure a real server cron.', 'smartsite-guardian' ); ?></p>
							</td>
						</tr>
						<tr>
							<th scope="row"><?php esc_html_e( 'Email notifications', 'smartsite-guardian' ); ?></th>
							<td><label><input type="checkbox" name="email_notifications" value="1" <?php checked( ! empty( $s['email_notifications'] ) ); ?>> <?php esc_html_e( 'Email me when a scheduled scan finds items requiring review', 'smartsite-guardian' ); ?></label></td>
						</tr>
						<tr>
							<th scope="row"><label for="ssguard_email"><?php esc_html_e( 'Notification email', 'smartsite-guardian' ); ?></label></th>
							<td><input class="regular-text" type="email" id="ssguard_email" name="notification_email" value="<?php echo esc_attr( $s['notification_email'] ); ?>"></td>
						</tr>
						<tr>
							<th scope="row"><?php esc_html_e( 'External vulnerability intelligence', 'smartsite-guardian' ); ?></th>
							<td>
								<label><input type="checkbox" name="external_vulnerability_intel" value="1" <?php checked( ! empty( $s['external_vulnerability_intel'] ) ); ?>> <?php esc_html_e( 'Enable lookups against the public WPVulnerability API', 'smartsite-guardian' ); ?></label>
								<p class="description">
									<?php esc_html_e( 'Disabled by default. When enabled and a scan runs, plugin/theme slugs and your WordPress core version (not your site URL, content or credentials) are sent to wpvulnerability.net. Plugin/theme versions are compared locally. The service can see the connecting server IP. Results are cached locally for 12 hours.', 'smartsite-guardian' ); ?>
									<a href="https://www.wpvulnerability.com/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'About WPVulnerability', 'smartsite-guardian' ); ?></a>
									· <a href="https://www.wpvulnerability.com/privacy/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Privacy policy', 'smartsite-guardian' ); ?></a>
									· <a href="https://www.robotstxt.es/legal/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Terms of use', 'smartsite-guardian' ); ?></a>
								</p>
							</td>
						</tr>
						<tr>
							<th scope="row"><label for="ssguard_retention"><?php esc_html_e( 'Scan history retention', 'smartsite-guardian' ); ?></label></th>
							<td>
								<input type="number" min="0" max="365" id="ssguard_retention" name="retention_days" value="<?php echo esc_attr( $s['retention_days'] ); ?>"> <?php esc_html_e( 'days', 'smartsite-guardian' ); ?>
								<p class="description"><?php esc_html_e( '0 keeps all history. Older scans are removed after every scan.', 'smartsite-guardian' ); ?></p>
							</td>
						</tr>
						<tr>
							<th scope="row"><?php esc_html_e( 'Uninstall', 'smartsite-guardian' ); ?></th>
							<td><label><input type="checkbox" name="delete_data_on_uninstall" value="1" <?php checked( ! empty( $s['delete_data_on_uninstall'] ) ); ?>> <?php esc_html_e( 'Delete all scan history, file hashes and settings when the plugin is deleted', 'smartsite-guardian' ); ?></label></td>
						</tr>
					</table>
					<?php submit_button( __( 'Save settings', 'smartsite-guardian' ) ); ?>
				</form>
			</section>
			<section class="ssguard-panel">
				<h2><?php esc_html_e( 'Privacy', 'smartsite-guardian' ); ?></h2>
				<p><?php esc_html_e( 'Scan results are stored in this WordPress database and are never sent to SmartSite. Update and checksum checks use the standard WordPress.org update APIs that WordPress itself uses; SSL and DNS checks query your own host and DNS records.', 'smartsite-guardian' ); ?></p>
			</section>
		</div>
		<?php
	}
}
