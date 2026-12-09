<?php
/**
 * File integrity checks.
 *
 * @package SmartSite_Guardian
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom plugin table used as a file hash baseline.

/**
 * Core checksums, uploads heuristics and plugin/theme hash baseline.
 */
class SmartSite_Guardian_Integrity {

	/**
	 * Files hashed per scan. Each scan continues where the previous one stopped.
	 */
	const BATCH_SIZE = 1500;

	/**
	 * Largest file that is hashed or inspected, in bytes.
	 */
	const MAX_FILE_SIZE = 2097152;

	/**
	 * Seconds the baseline may use within one scan.
	 */
	const TIME_BUDGET = 12;

	/**
	 * Runs all integrity checks.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	public function run() {
		return array( $this->core_checksums(), $this->uploads_php(), $this->file_baseline() );
	}

	/**
	 * Compares core files (outside wp-content) with official checksums.
	 *
	 * @return array<string,mixed>
	 */
	private function core_checksums() {
		global $wp_local_package;
		$title = __( 'Core file integrity', 'smartsite-guardian' );
		if ( ! function_exists( 'get_core_checksums' ) ) {
			require_once ABSPATH . 'wp-admin/includes/update.php';
		}
		$locale    = ! empty( $wp_local_package ) ? $wp_local_package : 'en_US';
		$checksums = get_core_checksums( get_bloginfo( 'version' ), $locale );
		if ( ( ! is_array( $checksums ) || empty( $checksums ) ) && 'en_US' !== $locale ) {
			$checksums = get_core_checksums( get_bloginfo( 'version' ), 'en_US' );
		}
		if ( ! is_array( $checksums ) || empty( $checksums ) ) {
			return SmartSite_Guardian_Finding::make( 'core_checksums', $title, 'warning', 'low', __( 'Official WordPress checksums could not be retrieved.', 'smartsite-guardian' ), __( 'Retry with outbound access to WordPress.org. Custom core builds may not match official checksums.', 'smartsite-guardian' ) );
		}

		$changed = array();
		$total   = 0;
		foreach ( $checksums as $relative => $expected ) {
			// Bundled plugins and themes may be legitimately removed or updated.
			if ( 0 === strpos( $relative, 'wp-content/' ) ) {
				continue;
			}
			$path = ABSPATH . ltrim( $relative, '/' );
			if ( ! is_file( $path ) || ! is_readable( $path ) || ! hash_equals( strtolower( $expected ), strtolower( (string) md5_file( $path ) ) ) ) {
				++$total;
				if ( count( $changed ) < 20 ) {
					$changed[] = $relative;
				}
			}
		}

		if ( $total ) {
			return SmartSite_Guardian_Finding::make(
				'core_checksums',
				$title,
				'warning',
				'high',
				sprintf(
					/* translators: 1: number of files, 2: comma-separated list of files. */
					__( '%1$d core file(s) differ from official checksums or are missing. First files: %2$s', 'smartsite-guardian' ),
					$total,
					implode( ', ', $changed )
				),
				__( 'Confirm whether changes are expected. Back up the site and consider reinstalling the same WordPress version. Do not overwrite custom files blindly.', 'smartsite-guardian' )
			);
		}
		return SmartSite_Guardian_Finding::make( 'core_checksums', $title, 'pass', 'info', __( 'Core files match the official WordPress checksums.', 'smartsite-guardian' ), __( 'Repeat after core updates.', 'smartsite-guardian' ) );
	}

	/**
	 * Looks for suspicious patterns in executable PHP files inside uploads.
	 *
	 * @return array<string,mixed>
	 */
	private function uploads_php() {
		$title   = __( 'PHP files in uploads', 'smartsite-guardian' );
		$uploads = wp_upload_dir( null, false );
		if ( empty( $uploads['basedir'] ) || ! is_dir( $uploads['basedir'] ) ) {
			return SmartSite_Guardian_Finding::make( 'uploads_php', $title, 'warning', 'low', __( 'Uploads directory is unavailable.', 'smartsite-guardian' ), __( 'Check uploads configuration and filesystem permissions.', 'smartsite-guardian' ) );
		}

		$extensions = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phar', 'pht' );
		$count      = 0;
		$suspicious = array();
		$iterator   = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $uploads['basedir'], FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::LEAVES_ONLY );
		foreach ( $iterator as $file ) {
			if ( ! $file->isFile() || $file->isLink() || ! in_array( strtolower( $file->getExtension() ), $extensions, true ) || ! $file->isReadable() || $file->getSize() > 524288 ) {
				continue;
			}
			$contents = file_get_contents( $file->getPathname() ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading a local file for inspection.
			$matches  = is_string( $contents ) && preg_match( '/\b(eval\s*\(|base64_decode\s*\(|gzinflate\s*\(|shell_exec\s*\(|passthru\s*\(|assert\s*\(\s*\$)/i', $contents );
			// A tiny index.php ("Silence is golden") is the recommended directory-listing guard, not a risk.
			if ( ! $matches && 'index.php' === strtolower( $file->getFilename() ) && $file->getSize() < 256 ) {
				continue;
			}
			++$count;
			if ( $matches ) {
				$suspicious[] = 'uploads/' . ltrim( substr( wp_normalize_path( $file->getPathname() ), strlen( wp_normalize_path( $uploads['basedir'] ) ) ), '/' );
				if ( count( $suspicious ) >= 10 ) {
					break;
				}
			}
			if ( $count >= 500 ) {
				break;
			}
		}

		if ( $suspicious ) {
			return SmartSite_Guardian_Finding::make(
				'uploads_php',
				$title,
				'warning',
				'medium',
				/* translators: %s: comma-separated list of files. */
				sprintf( __( 'Heuristic patterns found in: %s', 'smartsite-guardian' ), implode( ', ', $suspicious ) ),
				__( 'Review manually. These patterns can be legitimate and are not proof of malware. Consider blocking PHP execution in uploads at server level.', 'smartsite-guardian' )
			);
		}
		if ( $count ) {
			return SmartSite_Guardian_Finding::make(
				'uploads_php',
				$title,
				'warning',
				'low',
				/* translators: %d: number of files. */
				sprintf( __( 'Found %d PHP file(s) in uploads; none matched the selected heuristic patterns.', 'smartsite-guardian' ), $count ),
				__( 'The uploads folder normally contains no PHP. Check where these files came from and block PHP execution in uploads at server level.', 'smartsite-guardian' )
			);
		}
		return SmartSite_Guardian_Finding::make( 'uploads_php', $title, 'pass', 'info', __( 'No PHP files found in the uploads folder.', 'smartsite-guardian' ), __( 'This limited heuristic scan cannot detect all malware.', 'smartsite-guardian' ) );
	}

	/**
	 * Directories to baseline: the plugins directory and every installed theme,
	 * each resolved through the theme's own registered theme root.
	 *
	 * @return array<string,string> Map of label prefix => absolute directory.
	 */
	private function baseline_roots() {
		$roots = array( 'plugins/' => WP_PLUGIN_DIR );
		foreach ( wp_get_themes() as $stylesheet => $theme ) {
			$roots[ 'themes/' . $stylesheet . '/' ] = $theme->get_stylesheet_directory();
		}
		return $roots;
	}

	/**
	 * Lists plugin and theme files eligible for hashing.
	 *
	 * @return array<string,string> Map of stable label (e.g. plugins/akismet/akismet.php) => absolute path, sorted by label.
	 */
	private function baseline_files() {
		$files = array();
		foreach ( $this->baseline_roots() as $prefix => $base ) {
			if ( ! $base || ! is_dir( $base ) || ! is_readable( $base ) ) {
				continue;
			}
			$base     = trailingslashit( wp_normalize_path( $base ) );
			$iterator = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $base, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::LEAVES_ONLY );
			foreach ( $iterator as $file ) {
				if ( $file->isFile() && ! $file->isLink() && $file->isReadable() && $file->getSize() <= self::MAX_FILE_SIZE ) {
					$path = wp_normalize_path( $file->getPathname() );
					$files[ $prefix . substr( $path, strlen( $base ) ) ] = $path;
				}
			}
		}
		ksort( $files, SORT_STRING );
		return $files;
	}

	/**
	 * Hashes the next batch of plugin/theme files and compares with the stored baseline.
	 *
	 * @return array<string,mixed>
	 */
	private function file_baseline() {
		global $wpdb;
		$title  = __( 'Plugin/theme file baseline', 'smartsite-guardian' );
		$table  = SmartSite_Guardian_Storage::hashes_table();
		$files  = $this->baseline_files();
		$labels = array_keys( $files );
		$total  = count( $files );
		if ( ! $total ) {
			return SmartSite_Guardian_Finding::make( 'file_baseline', $title, 'warning', 'low', __( 'No plugin or theme files could be read.', 'smartsite-guardian' ), __( 'Check filesystem permissions.', 'smartsite-guardian' ) );
		}

		$known = array();
		foreach ( (array) $wpdb->get_results( $wpdb->prepare( 'SELECT path_hash, sha256 FROM %i', $table ), ARRAY_A ) as $row ) {
			$known[ $row['path_hash'] ] = $row['sha256'];
		}

		$offset = absint( get_option( 'smartsite_guardian_baseline_offset', 0 ) );
		if ( $offset >= $total ) {
			$offset = 0;
		}
		$start   = microtime( true );
		$now     = current_time( 'mysql' );
		$checked = 0;
		$added   = 0;
		$changed = array();
		$limit   = min( self::BATCH_SIZE, $total );

		while ( $checked < $limit && ( microtime( true ) - $start ) < self::TIME_BUDGET ) {
			$relative = $labels[ ( $offset + $checked ) % $total ];
			$path     = $files[ $relative ];
			$key      = md5( $relative );
			++$checked;
			$hash = hash_file( 'sha256', $path );
			if ( ! $hash ) {
				continue;
			}
			if ( ! isset( $known[ $key ] ) ) {
				$wpdb->insert(
					$table,
					array(
						'path_hash'  => $key,
						'file_path'  => $relative,
						'sha256'     => $hash,
						'first_seen' => $now,
						'last_seen'  => $now,
					),
					array( '%s', '%s', '%s', '%s', '%s' )
				);
				++$added;
			} elseif ( ! hash_equals( $known[ $key ], $hash ) ) {
				$wpdb->update(
					$table,
					array(
						'sha256'    => $hash,
						'last_seen' => $now,
					),
					array( 'path_hash' => $key ),
					array( '%s', '%s' ),
					array( '%s' )
				);
				$changed[] = $relative;
			}
		}
		update_option( 'smartsite_guardian_baseline_offset', ( $offset + $checked ) % $total, false );

		$coverage = sprintf(
			/* translators: 1: files checked in this scan, 2: total files, 3: files newly added to the baseline. */
			__( 'Checked %1$d of %2$d plugin/theme files in this scan (%3$d new to the baseline). The next scan continues with the following files.', 'smartsite-guardian' ),
			$checked,
			$total,
			$added
		);
		if ( $changed ) {
			return SmartSite_Guardian_Finding::make(
				'file_baseline',
				$title,
				'warning',
				'medium',
				$coverage . ' ' . sprintf(
					/* translators: 1: number of changed files, 2: comma-separated list of files. */
					__( '%1$d file(s) changed since they were last hashed: %2$s', 'smartsite-guardian' ),
					count( $changed ),
					implode( ', ', array_slice( $changed, 0, 10 ) )
				),
				__( 'Check whether changes came from trusted updates or administrator actions. Changed hashes are not automatically malicious.', 'smartsite-guardian' )
			);
		}
		return SmartSite_Guardian_Finding::make( 'file_baseline', $title, 'pass', 'info', $coverage, __( 'Review changes after updates. The first pass over each file creates its baseline.', 'smartsite-guardian' ) );
	}
}
