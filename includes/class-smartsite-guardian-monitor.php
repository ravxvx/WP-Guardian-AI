<?php
/**
 * SSL and DNS checks.
 *
 * @package SmartSite_Guardian
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * TLS certificate and email DNS record checks.
 */
class SmartSite_Guardian_Monitor {

	/**
	 * Runs all monitor checks.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	public function run() {
		return array_merge( array( $this->ssl_check() ), $this->dns_checks() );
	}

	/**
	 * Verifies the site's TLS certificate and its expiry.
	 *
	 * @return array<string,mixed>
	 */
	private function ssl_check() {
		$title = __( 'SSL certificate', 'smartsite-guardian' );
		$host  = wp_parse_url( home_url(), PHP_URL_HOST );
		if ( ! $host || ! function_exists( 'stream_socket_client' ) || ! function_exists( 'openssl_x509_parse' ) ) {
			return SmartSite_Guardian_Finding::make( 'ssl_certificate', $title, 'warning', 'low', __( 'Certificate details could not be inspected on this hosting environment.', 'smartsite-guardian' ), __( 'Check certificate and renewal status in your hosting panel.', 'smartsite-guardian' ) );
		}
		$context = stream_context_create(
			array(
				'ssl' => array(
					'capture_peer_cert' => true,
					'verify_peer'       => true,
					'verify_peer_name'  => true,
					'peer_name'         => $host,
					'SNI_enabled'       => true,
				),
			)
		);
		$errno   = 0;
		$errstr  = '';
		$client  = @stream_socket_client( 'ssl://' . $host . ':443', $errno, $errstr, 5, STREAM_CLIENT_CONNECT, $context ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Connection failures are reported as a finding.
		if ( ! $client ) {
			return SmartSite_Guardian_Finding::make(
				'ssl_certificate',
				$title,
				'warning',
				'high',
				/* translators: 1: host name, 2: error message. */
				sprintf( __( 'A verified TLS connection to %1$s could not be established: %2$s', 'smartsite-guardian' ), $host, sanitize_text_field( $errstr ) ),
				__( 'Verify DNS, firewall, certificate chain and hostname. Reverse-proxy restrictions may affect this test.', 'smartsite-guardian' )
			);
		}
		$params = stream_context_get_params( $client );
		fclose( $client ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing a network socket, not a file.
		$cert = isset( $params['options']['ssl']['peer_certificate'] ) ? openssl_x509_parse( $params['options']['ssl']['peer_certificate'] ) : false;
		if ( ! is_array( $cert ) || empty( $cert['validTo_time_t'] ) ) {
			return SmartSite_Guardian_Finding::make( 'ssl_certificate', $title, 'warning', 'medium', __( 'TLS connected but certificate expiry could not be read.', 'smartsite-guardian' ), __( 'Inspect the certificate in your hosting panel.', 'smartsite-guardian' ) );
		}
		$days = (int) floor( ( $cert['validTo_time_t'] - time() ) / DAY_IN_SECONDS );
		if ( $days < 0 ) {
			return SmartSite_Guardian_Finding::make( 'ssl_certificate', $title, 'warning', 'high', __( 'The certificate appears expired.', 'smartsite-guardian' ), __( 'Renew and install a valid certificate immediately.', 'smartsite-guardian' ) );
		}
		if ( $days <= 30 ) {
			/* translators: %d: number of days. */
			return SmartSite_Guardian_Finding::make( 'ssl_certificate', $title, 'warning', 'medium', sprintf( __( 'The certificate expires in %d day(s).', 'smartsite-guardian' ), $days ), __( 'Renew the certificate and verify automatic renewal.', 'smartsite-guardian' ) );
		}
		/* translators: %d: number of days. */
		return SmartSite_Guardian_Finding::make( 'ssl_certificate', $title, 'pass', 'info', sprintf( __( 'TLS certificate verified; approximately %d day(s) remain.', 'smartsite-guardian' ), $days ), __( 'Monitor renewal and HTTPS redirects.', 'smartsite-guardian' ) );
	}

	/**
	 * Reads TXT records, returning an empty array on failure.
	 *
	 * @param string $name DNS name.
	 * @return array<int,string>
	 */
	private function txt_records( $name ) {
		$records = @dns_get_record( $name, DNS_TXT ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Lookup failures are handled as "not found".
		$values  = array();
		foreach ( (array) $records as $record ) {
			if ( ! empty( $record['txt'] ) ) {
				$values[] = (string) $record['txt'];
			}
		}
		return $values;
	}

	/**
	 * SPF, DMARC and common-selector DKIM checks.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	private function dns_checks() {
		$host = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		$host = (string) preg_replace( '/^www\./', '', $host );
		if ( ! $host || ! function_exists( 'dns_get_record' ) ) {
			return array( SmartSite_Guardian_Finding::make( 'dns_records', __( 'Email DNS records', 'smartsite-guardian' ), 'warning', 'low', __( 'DNS records could not be queried.', 'smartsite-guardian' ), __( 'Check SPF, DKIM and DMARC with your DNS provider.', 'smartsite-guardian' ) ) );
		}

		$spf = false;
		foreach ( $this->txt_records( $host ) as $value ) {
			if ( 0 === stripos( $value, 'v=spf1' ) ) {
				$spf = true;
				break;
			}
		}
		$out   = array();
		$out[] = SmartSite_Guardian_Finding::make(
			'spf_record',
			__( 'SPF record', 'smartsite-guardian' ),
			$spf ? 'pass' : 'warning',
			$spf ? 'info' : 'medium',
			$spf ? __( 'An SPF TXT record was found.', 'smartsite-guardian' ) : __( 'No SPF TXT record was found at the domain apex.', 'smartsite-guardian' ),
			__( 'Publish one valid SPF record covering legitimate mail senders; do not create multiple SPF records.', 'smartsite-guardian' )
		);

		$dmarc = false;
		foreach ( $this->txt_records( '_dmarc.' . $host ) as $value ) {
			if ( 0 === stripos( $value, 'v=DMARC1' ) ) {
				$dmarc = true;
				break;
			}
		}
		$out[] = SmartSite_Guardian_Finding::make(
			'dmarc_record',
			__( 'DMARC record', 'smartsite-guardian' ),
			$dmarc ? 'pass' : 'warning',
			$dmarc ? 'info' : 'medium',
			$dmarc ? __( 'A DMARC TXT record was found.', 'smartsite-guardian' ) : __( 'No DMARC TXT record was found.', 'smartsite-guardian' ),
			__( 'Publish a DMARC policy after identifying legitimate senders. Start with monitoring if unsure.', 'smartsite-guardian' )
		);

		$dkim = false;
		foreach ( array( 'default', 'selector1', 'selector2', 'google', 'k1', 'mail', 's1', 's2' ) as $selector ) {
			if ( $this->txt_records( $selector . '._domainkey.' . $host ) ) {
				$dkim = true;
				break;
			}
		}
		$out[] = SmartSite_Guardian_Finding::make(
			'dkim_record',
			__( 'DKIM record (common selectors)', 'smartsite-guardian' ),
			$dkim ? 'pass' : 'warning',
			$dkim ? 'info' : 'low',
			$dkim ? __( 'A DKIM TXT record was found for a common selector.', 'smartsite-guardian' ) : __( 'No DKIM record found for the limited common selector list. Your provider may use another selector.', 'smartsite-guardian' ),
			__( 'Confirm the exact DKIM selector with your email provider. This test cannot discover every selector.', 'smartsite-guardian' )
		);
		return $out;
	}
}
