<?php
/**
 * Configuration checks and scan orchestration.
 *
 * @package SmartSite_Guardian
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Runs every check and computes the score.
 */
class SmartSite_Guardian_Scanner {

	/**
	 * Runs a full scan.
	 *
	 * @return array<string,mixed>
	 */
	public function run() {
		wp_raise_memory_limit( 'admin' );
		if ( ! function_exists( 'get_core_updates' ) ) {
			require_once ABSPATH . 'wp-admin/includes/update.php';
		}

		$findings = array(
			$this->check_wordpress_version(),
			$this->check_debug_mode(),
			$this->check_file_editor(),
			$this->check_https(),
			$this->check_xmlrpc(),
			$this->check_admin_count(),
			$this->check_plugin_updates(),
			$this->check_theme_updates(),
			$this->check_php_version(),
			$this->check_uploads_index(),
			$this->check_wp_config(),
			$this->check_auto_updates(),
		);
		$findings = array_merge(
			$findings,
			( new SmartSite_Guardian_Integrity() )->run(),
			( new SmartSite_Guardian_Monitor() )->run(),
			( new SmartSite_Guardian_Vulnerability() )->run()
		);

		$score  = 100;
		$issues = 0;
		foreach ( $findings as $finding ) {
			if ( 'pass' !== $finding['status'] ) {
				$score -= (int) $finding['weight'];
				++$issues;
			}
		}
		return array(
			'scan_date'      => current_time( 'mysql' ),
			'security_score' => max( 0, min( 100, $score ) ),
			'total_issues'   => $issues,
			'findings'       => $findings,
		);
	}

	/**
	 * Shortcut for a finding.
	 *
	 * @param string $id             Id.
	 * @param string $title          Title.
	 * @param string $status         Status.
	 * @param string $severity       Severity.
	 * @param string $description    Description.
	 * @param string $recommendation Recommendation.
	 * @return array<string,mixed>
	 */
	private function result( $id, $title, $status, $severity, $description, $recommendation ) {
		return SmartSite_Guardian_Finding::make( $id, $title, $status, $severity, $description, $recommendation );
	}

	/**
	 * Compares the installed version with the update data WordPress already keeps.
	 *
	 * @return array<string,mixed>
	 */
	private function check_wordpress_version() {
		$title     = __( 'WordPress version', 'smartsite-guardian' );
		$installed = get_bloginfo( 'version' );
		wp_version_check();
		$latest = '';
		foreach ( (array) get_core_updates( array( 'dismissed' => true ) ) as $update ) {
			if ( is_object( $update ) && isset( $update->response, $update->current ) && 'upgrade' === $update->response ) {
				$latest = (string) $update->current;
				break;
			}
		}
		if ( $latest && version_compare( $installed, $latest, '<' ) ) {
			return $this->result(
				'wordpress_version',
				$title,
				'warning',
				'medium',
				/* translators: 1: installed version, 2: latest version. */
				sprintf( __( 'An update is available. Installed: %1$s; latest: %2$s.', 'smartsite-guardian' ), $installed, $latest ),
				__( 'Back up the site, then update WordPress from Dashboard → Updates.', 'smartsite-guardian' )
			);
		}
		/* translators: %s: version number. */
		return $this->result( 'wordpress_version', $title, 'pass', 'info', sprintf( __( 'Installed WordPress version: %s. No newer release is reported.', 'smartsite-guardian' ), $installed ), __( 'Keep WordPress updated and review official release notes.', 'smartsite-guardian' ) );
	}

	/**
	 * WP_DEBUG check.
	 *
	 * @return array<string,mixed>
	 */
	private function check_debug_mode() {
		$title = __( 'Debug mode', 'smartsite-guardian' );
		if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
			$display = defined( 'WP_DEBUG_DISPLAY' ) ? WP_DEBUG_DISPLAY : true;
			return $this->result( 'debug_mode', $title, 'warning', $display ? 'high' : 'medium', __( 'WP_DEBUG is enabled.', 'smartsite-guardian' ), __( 'Disable debugging on production sites. If logging is required, set WP_DEBUG_DISPLAY to false and prevent public access to the log.', 'smartsite-guardian' ) );
		}
		return $this->result( 'debug_mode', $title, 'pass', 'info', __( 'WP_DEBUG is not enabled.', 'smartsite-guardian' ), __( 'Keep debugging disabled on production sites.', 'smartsite-guardian' ) );
	}

	/**
	 * Dashboard file editor check.
	 *
	 * @return array<string,mixed>
	 */
	private function check_file_editor() {
		$title = __( 'Dashboard file editor', 'smartsite-guardian' );
		if ( ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ) || ( defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS ) ) {
			return $this->result( 'file_editor', $title, 'pass', 'info', __( 'The built-in dashboard file editor is disabled.', 'smartsite-guardian' ), __( 'Keep this setting unless your deployment workflow requires otherwise.', 'smartsite-guardian' ) );
		}
		return $this->result( 'file_editor', $title, 'warning', 'medium', __( 'The built-in dashboard file editor is available.', 'smartsite-guardian' ), __( 'Consider adding define( \'DISALLOW_FILE_EDIT\', true ); to wp-config.php after checking your workflow.', 'smartsite-guardian' ) );
	}

	/**
	 * HTTPS configuration. Uses configured URLs, so it also works in cron and WP-CLI.
	 *
	 * @return array<string,mixed>
	 */
	private function check_https() {
		$title = __( 'HTTPS configuration', 'smartsite-guardian' );
		$home  = wp_parse_url( home_url(), PHP_URL_SCHEME );
		$site  = wp_parse_url( site_url(), PHP_URL_SCHEME );
		if ( 'https' === $home && 'https' === $site ) {
			return $this->result( 'https', $title, 'pass', 'info', __( 'The WordPress and site addresses use HTTPS.', 'smartsite-guardian' ), __( 'Verify redirects from HTTP and certificate renewal with your hosting provider.', 'smartsite-guardian' ) );
		}
		return $this->result( 'https', $title, 'warning', 'high', __( 'The WordPress address or site address does not use HTTPS.', 'smartsite-guardian' ), __( 'Install a valid TLS certificate, then switch both addresses to https:// in Settings → General.', 'smartsite-guardian' ) );
	}

	/**
	 * XML-RPC check.
	 *
	 * @return array<string,mixed>
	 */
	private function check_xmlrpc() {
		$title = __( 'XML-RPC endpoint', 'smartsite-guardian' );
		if ( ! (bool) apply_filters( 'xmlrpc_enabled', true ) ) { // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Reading a core filter.
			return $this->result( 'xmlrpc', $title, 'pass', 'info', __( 'XML-RPC authentication is disabled.', 'smartsite-guardian' ), __( 'Keep it disabled only if no integration requires it.', 'smartsite-guardian' ) );
		}
		return $this->result( 'xmlrpc', $title, 'warning', 'low', __( 'XML-RPC authentication appears enabled. This is not automatically a vulnerability.', 'smartsite-guardian' ), __( 'If unused, consider disabling XML-RPC at application or server level.', 'smartsite-guardian' ) );
	}

	/**
	 * Administrator count check.
	 *
	 * @return array<string,mixed>
	 */
	private function check_admin_count() {
		$title = __( 'Administrator accounts', 'smartsite-guardian' );
		$users = count_users();
		$count = isset( $users['avail_roles']['administrator'] ) ? (int) $users['avail_roles']['administrator'] : 0;
		if ( $count > 2 ) {
			/* translators: %d: number of accounts. */
			return $this->result( 'admin_count', $title, 'warning', 'medium', sprintf( __( 'There are %d administrator accounts.', 'smartsite-guardian' ), $count ), __( 'Review accounts and remove or downgrade those that no longer need elevated access.', 'smartsite-guardian' ) );
		}
		/* translators: %d: number of accounts. */
		return $this->result( 'admin_count', $title, 'pass', 'info', sprintf( __( 'Administrator accounts: %d.', 'smartsite-guardian' ), $count ), __( 'Use individual accounts and strong authentication.', 'smartsite-guardian' ) );
	}

	/**
	 * Plugin updates check.
	 *
	 * @return array<string,mixed>
	 */
	private function check_plugin_updates() {
		$title = __( 'Plugin updates', 'smartsite-guardian' );
		wp_update_plugins();
		$updates = get_site_transient( 'update_plugins' );
		$count   = ( $updates && ! empty( $updates->response ) ) ? count( $updates->response ) : 0;
		if ( $count ) {
			/* translators: %d: number of updates. */
			return $this->result( 'plugin_updates', $title, 'warning', 'medium', sprintf( __( '%d plugin update(s) are available.', 'smartsite-guardian' ), $count ), __( 'Review changelogs, back up the site and update maintained plugins.', 'smartsite-guardian' ) );
		}
		return $this->result( 'plugin_updates', $title, 'pass', 'info', __( 'No plugin updates are currently reported.', 'smartsite-guardian' ), __( 'Continue checking updates regularly.', 'smartsite-guardian' ) );
	}

	/**
	 * Theme updates check.
	 *
	 * @return array<string,mixed>
	 */
	private function check_theme_updates() {
		$title = __( 'Theme updates', 'smartsite-guardian' );
		wp_update_themes();
		$updates = get_site_transient( 'update_themes' );
		$count   = ( $updates && ! empty( $updates->response ) ) ? count( $updates->response ) : 0;
		if ( $count ) {
			/* translators: %d: number of updates. */
			return $this->result( 'theme_updates', $title, 'warning', 'low', sprintf( __( '%d theme update(s) are available.', 'smartsite-guardian' ), $count ), __( 'Review changelog and back up the site before updating.', 'smartsite-guardian' ) );
		}
		return $this->result( 'theme_updates', $title, 'pass', 'info', __( 'No theme updates are currently reported.', 'smartsite-guardian' ), __( 'Keep active themes maintained.', 'smartsite-guardian' ) );
	}

	/**
	 * PHP version check.
	 *
	 * @return array<string,mixed>
	 */
	private function check_php_version() {
		$title = __( 'PHP version', 'smartsite-guardian' );
		if ( version_compare( PHP_VERSION, '8.2', '<' ) ) {
			/* translators: %s: PHP version. */
			return $this->result( 'php_version', $title, 'warning', 'medium', sprintf( __( 'PHP %s no longer receives security updates.', 'smartsite-guardian' ), PHP_VERSION ), __( 'Plan an upgrade to a currently supported PHP release after compatibility testing.', 'smartsite-guardian' ) );
		}
		/* translators: %s: PHP version. */
		return $this->result( 'php_version', $title, 'pass', 'info', sprintf( __( 'PHP version: %s.', 'smartsite-guardian' ), PHP_VERSION ), __( 'Use a PHP branch still receiving security updates.', 'smartsite-guardian' ) );
	}

	/**
	 * Uploads index file check.
	 *
	 * @return array<string,mixed>
	 */
	private function check_uploads_index() {
		$title   = __( 'Uploads directory index', 'smartsite-guardian' );
		$uploads = wp_upload_dir( null, false );
		if ( empty( $uploads['basedir'] ) || ! is_dir( $uploads['basedir'] ) ) {
			return $this->result( 'uploads_index', $title, 'warning', 'low', __( 'Uploads directory is unavailable.', 'smartsite-guardian' ), __( 'Check uploads configuration and filesystem permissions.', 'smartsite-guardian' ) );
		}
		if ( file_exists( trailingslashit( $uploads['basedir'] ) . 'index.php' ) ) {
			return $this->result( 'uploads_index', $title, 'pass', 'info', __( 'An index.php file exists in uploads.', 'smartsite-guardian' ), __( 'Also configure the web server to prevent directory listing; this check cannot verify server-level behaviour.', 'smartsite-guardian' ) );
		}
		return $this->result( 'uploads_index', $title, 'warning', 'low', __( 'No index.php file was found in uploads. This does not prove directory listing is enabled.', 'smartsite-guardian' ), __( 'Verify directory listing is disabled in Apache, Nginx or LiteSpeed configuration.', 'smartsite-guardian' ) );
	}

	/**
	 * Wp-config.php permissions check (also one level above ABSPATH).
	 *
	 * @return array<string,mixed>
	 */
	private function check_wp_config() {
		$title  = __( 'wp-config protection', 'smartsite-guardian' );
		$config = ABSPATH . 'wp-config.php';
		if ( ! file_exists( $config ) && file_exists( dirname( ABSPATH ) . '/wp-config.php' ) ) {
			$config = dirname( ABSPATH ) . '/wp-config.php';
		}
		$perms = is_readable( $config ) ? fileperms( $config ) : false;
		if ( false === $perms ) {
			return $this->result( 'wp_config', $title, 'warning', 'low', __( 'wp-config.php permissions could not be read.', 'smartsite-guardian' ), __( 'Review permissions with your hosting provider.', 'smartsite-guardian' ) );
		}
		$mode = substr( sprintf( '%o', $perms ), -4 );
		if ( $perms & 0x0004 || $perms & 0x0002 ) {
			/* translators: %s: file mode such as 0644. */
			return $this->result( 'wp_config', $title, 'warning', 'medium', sprintf( __( 'wp-config.php is readable by all users on the server (mode %s).', 'smartsite-guardian' ), $mode ), __( 'Ask your host whether more restrictive permissions such as 640 or 600 are suitable for this server. Do not change permissions blindly.', 'smartsite-guardian' ) );
		}
		/* translators: %s: file mode such as 0640. */
		return $this->result( 'wp_config', $title, 'pass', 'info', sprintf( __( 'wp-config.php permissions appear restrictive (%s).', 'smartsite-guardian' ), $mode ), __( 'Confirm the web server can still read the file and keep backups protected.', 'smartsite-guardian' ) );
	}

	/**
	 * Automatic updates configuration check.
	 *
	 * @return array<string,mixed>
	 */
	private function check_auto_updates() {
		$title = __( 'Automatic core updates', 'smartsite-guardian' );
		if ( defined( 'AUTOMATIC_UPDATER_DISABLED' ) && AUTOMATIC_UPDATER_DISABLED ) {
			return $this->result( 'auto_updates', $title, 'warning', 'low', __( 'The WordPress automatic updater is disabled by configuration.', 'smartsite-guardian' ), __( 'Use a documented patching process if automatic updates are disabled.', 'smartsite-guardian' ) );
		}
		if ( defined( 'WP_AUTO_UPDATE_CORE' ) && false === WP_AUTO_UPDATE_CORE ) {
			return $this->result( 'auto_updates', $title, 'warning', 'low', __( 'Automatic core updates are explicitly disabled.', 'smartsite-guardian' ), __( 'Ensure core security updates are applied promptly through a managed process.', 'smartsite-guardian' ) );
		}
		return $this->result( 'auto_updates', $title, 'pass', 'info', __( 'No global setting disabling WordPress automatic updates was detected.', 'smartsite-guardian' ), __( 'Review update policy and ensure backups and staging tests are in place.', 'smartsite-guardian' ) );
	}
}
