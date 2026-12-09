<?php
/**
 * Finding value helper.
 *
 * @package SmartSite_Guardian
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Builds normalised finding arrays and maps severity to score weight.
 */
class SmartSite_Guardian_Finding {

	/**
	 * Score deduction per severity.
	 *
	 * @var array<string,int>
	 */
	const WEIGHTS = array(
		'critical' => 20,
		'high'     => 12,
		'medium'   => 7,
		'low'      => 3,
		'info'     => 0,
	);

	/**
	 * Creates a finding.
	 *
	 * @param string $id             Stable identifier.
	 * @param string $title          Human-readable title.
	 * @param string $status         pass|warning.
	 * @param string $severity       critical|high|medium|low|info.
	 * @param string $description    What was found.
	 * @param string $recommendation What to do.
	 * @return array<string,mixed>
	 */
	public static function make( $id, $title, $status, $severity, $description, $recommendation ) {
		$severity = isset( self::WEIGHTS[ $severity ] ) ? $severity : 'info';
		return array(
			'id'             => $id,
			'title'          => $title,
			'status'         => 'pass' === $status ? 'pass' : 'warning',
			'severity'       => $severity,
			'weight'         => 'pass' === $status ? 0 : self::WEIGHTS[ $severity ],
			'description'    => $description,
			'recommendation' => $recommendation,
		);
	}

	/**
	 * Translated label for a status value.
	 *
	 * @param string $status Status.
	 * @return string
	 */
	public static function status_label( $status ) {
		return 'pass' === $status ? __( 'Pass', 'smartsite-guardian' ) : __( 'Review', 'smartsite-guardian' );
	}

	/**
	 * Translated label for a severity value.
	 *
	 * @param string $severity Severity.
	 * @return string
	 */
	public static function severity_label( $severity ) {
		$labels = array(
			'critical' => __( 'Critical', 'smartsite-guardian' ),
			'high'     => __( 'High', 'smartsite-guardian' ),
			'medium'   => __( 'Medium', 'smartsite-guardian' ),
			'low'      => __( 'Low', 'smartsite-guardian' ),
			'info'     => __( 'Info', 'smartsite-guardian' ),
		);
		return isset( $labels[ $severity ] ) ? $labels[ $severity ] : $labels['info'];
	}
}
