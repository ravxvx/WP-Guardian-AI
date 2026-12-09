<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }
class SGA_Integrity {
	public function run() {
		return array( $this->core_checksums(), $this->uploads_php(), $this->file_baseline() );
	}
	private function finding( $id, $title, $status, $severity, $description, $recommendation ) {
		$weight = ( 'high' === $severity ? 12 : ( 'medium' === $severity ? 7 : ( 'low' === $severity ? 3 : 0 ) ) );
		return compact( 'id', 'title', 'status', 'severity', 'weight', 'description', 'recommendation' );
	}
	private function core_checksums() {
		if ( ! function_exists( 'get_core_checksums' ) ) { require_once ABSPATH . 'wp-admin/includes/update.php'; }
		$checksums = get_core_checksums( get_bloginfo( 'version' ), get_locale() );
		if ( ! is_array( $checksums ) || empty( $checksums ) ) {
			return $this->finding( 'core_checksums', 'Core file integrity', 'warning', 'low', 'Official WordPress checksums could not be retrieved.', 'Retry with outbound access to WordPress.org. Custom core builds may not match official checksums.' );
		}
		$changed = array();
		foreach ( $checksums as $relative => $expected ) {
			$path = ABSPATH . ltrim( $relative, '/' );
			if ( ! is_file( $path ) || ! is_readable( $path ) || ! hash_equals( strtolower( $expected ), strtolower( (string) md5_file( $path ) ) ) ) { $changed[] = $relative; }
			if ( count( $changed ) >= 20 ) { break; }
		}
		if ( $changed ) {
			return $this->finding( 'core_checksums', 'Core file integrity', 'warning', 'high', 'Core files differ from official checksums or are missing: ' . implode( ', ', $changed ), 'Confirm whether changes are expected. Back up the site and consider reinstalling the same WordPress version. Do not overwrite custom files blindly.' );
		}
		return $this->finding( 'core_checksums', 'Core file integrity', 'pass', 'info', 'Checked core files match the available official checksums.', 'Repeat after core updates.' );
	}
	private function uploads_php() {
		$uploads = wp_upload_dir();
		if ( empty( $uploads['basedir'] ) || ! is_dir( $uploads['basedir'] ) ) {
			return $this->finding( 'uploads_php', 'PHP files in uploads', 'warning', 'low', 'Uploads directory is unavailable.', 'Check uploads configuration and filesystem permissions.' );
		}
		$iterator = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $uploads['basedir'], FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::LEAVES_ONLY );
		$count = 0; $suspicious = array();
		foreach ( $iterator as $file ) {
			if ( ! $file->isFile() || $file->isLink() || 'php' !== strtolower( $file->getExtension() ) || ! $file->isReadable() || $file->getSize() > 524288 ) { continue; }
			++$count;
			$contents = file_get_contents( $file->getPathname(), false, null, 0, 524288 );
			if ( is_string( $contents ) && preg_match( '/\b(eval\s*\(|base64_decode\s*\(|gzinflate\s*\(|shell_exec\s*\(|passthru\s*\()/i', $contents ) ) {
				$suspicious[] = str_replace( trailingslashit( ABSPATH ), '', $file->getPathname() );
				if ( count( $suspicious ) >= 10 ) { break; }
			}
			if ( $count >= 500 ) { break; }
		}
		if ( $suspicious ) {
			return $this->finding( 'uploads_php', 'PHP files in uploads', 'warning', 'medium', 'Heuristic patterns found in: ' . implode( ', ', $suspicious ), 'Review manually. These patterns can be legitimate and are not proof of malware. Consider blocking PHP execution in uploads at server level.' );
		}
		return $this->finding( 'uploads_php', 'PHP files in uploads', 'pass', 'info', $count ? 'Inspected ' . $count . ' PHP file(s); no selected heuristic patterns found.' : 'No PHP files found in inspected uploads tree.', 'This limited heuristic scan cannot detect all malware.' );
	}
	private function file_baseline() {
		global $wpdb;
		$table = $wpdb->prefix . 'sga_file_hashes';
		$checked = 0; $changed = array();
		foreach ( array( WP_CONTENT_DIR . '/plugins', WP_CONTENT_DIR . '/themes' ) as $base ) {
			if ( ! is_dir( $base ) || ! is_readable( $base ) ) { continue; }
			$iterator = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $base, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::LEAVES_ONLY );
			foreach ( $iterator as $file ) {
				if ( ! $file->isFile() || $file->isLink() || ! $file->isReadable() || $file->getSize() > 2097152 ) { continue; }
				$relative = ltrim( str_replace( WP_CONTENT_DIR, '', $file->getPathname() ), '/' );
				$hash = hash_file( 'sha256', $file->getPathname() );
				if ( ! $hash ) { continue; }
				$old = $wpdb->get_var( $wpdb->prepare( "SELECT sha256 FROM {$table} WHERE file_path = %s", $relative ) );
				if ( null === $old ) {
					$wpdb->insert( $table, array( 'file_path'=>$relative, 'sha256'=>$hash, 'first_seen'=>current_time('mysql'), 'last_seen'=>current_time('mysql') ), array('%s','%s','%s','%s') );
				} else {
					if ( ! hash_equals( $old, $hash ) && count($changed)<10 ) { $changed[] = $relative; }
					$wpdb->update( $table, array('sha256'=>$hash,'last_seen'=>current_time('mysql')), array('file_path'=>$relative), array('%s','%s'), array('%s') );
				}
				++$checked;
				if ( $checked >= 1500 ) { break 2; }
			}
		}
		if ( ! $checked ) { return $this->finding('file_baseline','Plugin/theme file baseline','warning','low','No plugin or theme files could be hashed.','Check filesystem permissions. Each run is limited to 1,500 eligible files.'); }
		if ( $changed ) { return $this->finding('file_baseline','Plugin/theme file baseline','warning','medium','Files changed since the previous baseline: '.implode(', ',$changed),'Check whether changes came from trusted updates or administrator actions. Changed hashes are not automatically malicious.'); }
		return $this->finding('file_baseline','Plugin/theme file baseline','pass','info','Hashed '.$checked.' plugin/theme files. First scan creates a baseline.','Review changes after updates; each run processes at most 1,500 files.');
	}
}
