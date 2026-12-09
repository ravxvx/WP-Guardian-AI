<?php
/**
 * Plugin Name:       SmartSite Guardian – Security Scanner & Health Check
 * Plugin URI:        https://github.com/ravxvx/WP-Guardian-AI
 * Description:       Security scanner and health check: vulnerability alerts, file change detection, core checksums, SSL and email DNS checks, security score and reports.
 * Version:           1.1.1
 * Requires at least: 6.5
 * Requires PHP:      8.1
 * Author:            SmartSite.ie
 * Author URI:        https://smartsite.ie/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       smartsite-guardian
 *
 * @package SmartSite_Guardian
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'SMARTSITE_GUARDIAN_VERSION', '1.1.1' );
define( 'SMARTSITE_GUARDIAN_FILE', __FILE__ );
define( 'SMARTSITE_GUARDIAN_PATH', plugin_dir_path( __FILE__ ) );
define( 'SMARTSITE_GUARDIAN_URL', plugin_dir_url( __FILE__ ) );

require_once SMARTSITE_GUARDIAN_PATH . 'includes/class-smartsite-guardian-finding.php';
require_once SMARTSITE_GUARDIAN_PATH . 'includes/class-smartsite-guardian-storage.php';
require_once SMARTSITE_GUARDIAN_PATH . 'includes/class-smartsite-guardian-activator.php';
require_once SMARTSITE_GUARDIAN_PATH . 'includes/class-smartsite-guardian-integrity.php';
require_once SMARTSITE_GUARDIAN_PATH . 'includes/class-smartsite-guardian-monitor.php';
require_once SMARTSITE_GUARDIAN_PATH . 'includes/class-smartsite-guardian-vulnerability.php';
require_once SMARTSITE_GUARDIAN_PATH . 'includes/class-smartsite-guardian-scanner.php';
require_once SMARTSITE_GUARDIAN_PATH . 'includes/class-smartsite-guardian-reports.php';
require_once SMARTSITE_GUARDIAN_PATH . 'includes/class-smartsite-guardian-notifications.php';
require_once SMARTSITE_GUARDIAN_PATH . 'includes/class-smartsite-guardian-admin.php';

register_activation_hook( __FILE__, array( 'SmartSite_Guardian_Activator', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'SmartSite_Guardian_Activator', 'deactivate' ) );

/**
 * Boots the plugin.
 */
function smartsite_guardian_init() {
	if ( get_option( 'smartsite_guardian_db_version' ) !== SMARTSITE_GUARDIAN_VERSION ) {
		SmartSite_Guardian_Activator::activate();
	}
	$notifications = new SmartSite_Guardian_Notifications();
	$notifications->init();
	if ( is_admin() ) {
		$admin = new SmartSite_Guardian_Admin();
		$admin->init();
	}
}
add_action( 'plugins_loaded', 'smartsite_guardian_init' );
