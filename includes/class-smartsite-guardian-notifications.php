<?php
/**
 * Scheduled scans and email notifications.
 *
 * @package SmartSite_Guardian
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * WP-Cron schedule and notification email.
 */
class SmartSite_Guardian_Notifications {

	/**
	 * Cron hook name.
	 */
	const HOOK = 'smartsite_guardian_scheduled_scan';

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public function init() {
		add_filter( 'cron_schedules', array( $this, 'add_schedules' ) );
		add_action( self::HOOK, array( $this, 'run_scheduled_scan' ) );
		add_action( 'init', array( $this, 'ensure_schedule' ) );
	}

	/**
	 * Adds the weekly interval.
	 *
	 * @param array<string,array<string,mixed>> $schedules Schedules.
	 * @return array<string,array<string,mixed>>
	 */
	public function add_schedules( $schedules ) {
		$schedules['smartsite_guardian_weekly'] = array(
			'interval' => WEEK_IN_SECONDS,
			'display'  => __( 'Once weekly (SmartSite Guardian)', 'smartsite-guardian' ),
		);
		return $schedules;
	}

	/**
	 * Restores the event after reactivation if a schedule is configured.
	 *
	 * @return void
	 */
	public function ensure_schedule() {
		$settings = SmartSite_Guardian_Storage::settings();
		if ( 'off' !== $settings['scan_schedule'] && ! wp_next_scheduled( self::HOOK ) ) {
			self::reschedule( $settings['scan_schedule'] );
		}
	}

	/**
	 * Replaces the scheduled event.
	 *
	 * @param string $schedule off|daily|smartsite_guardian_weekly.
	 * @return void
	 */
	public static function reschedule( $schedule ) {
		wp_clear_scheduled_hook( self::HOOK );
		if ( 'daily' === $schedule || 'smartsite_guardian_weekly' === $schedule ) {
			wp_schedule_event( time() + 300, $schedule, self::HOOK );
		}
	}

	/**
	 * Cron callback.
	 *
	 * @return void
	 */
	public function run_scheduled_scan() {
		$settings = SmartSite_Guardian_Storage::settings();
		$result   = ( new SmartSite_Guardian_Scanner() )->run();
		SmartSite_Guardian_Storage::save_scan( $result );

		if ( empty( $settings['email_notifications'] ) || $result['total_issues'] < 1 ) {
			return;
		}
		$to = sanitize_email( (string) $settings['notification_email'] );
		if ( ! is_email( $to ) ) {
			$to = get_option( 'admin_email' );
		}
		/* translators: %d: number of findings. */
		$subject = sprintf( __( '[SmartSite Guardian] %d item(s) need review', 'smartsite-guardian' ), $result['total_issues'] );
		$body    = sprintf(
			/* translators: 1: site name, 2: score, 3: number of findings, 4: admin URL. */
			__( "A scheduled security health scan of %1\$s completed.\n\nScore: %2\$d/100\nItems to review: %3\$d\n\nReview the findings: %4\$s\n\nThis is a diagnostic notification, not a malware alert.", 'smartsite-guardian' ),
			wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ),
			$result['security_score'],
			$result['total_issues'],
			admin_url( 'admin.php?page=smartsite-guardian' )
		);
		wp_mail( $to, $subject, $body );
	}
}
