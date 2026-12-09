<?php
/**
 * Plugin Name: SmartSite WP Guardian AI
 * Plugin URI: https://smartsite.ie/
 * Description: A privacy-first WordPress security health scanner with local checks, findings and a security score.
 * Version: 1.0.0
 * Requires at least: 6.5
 * Requires PHP: 8.1
 * Author: SmartSite.ie
 * Author URI: https://smartsite.ie/
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: smartsite-wp-guardian-ai
 * Domain Path: /languages
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

define( 'SGA_VERSION', '1.0.0' );
define( 'SGA_FILE', __FILE__ );
define( 'SGA_PATH', plugin_dir_path( __FILE__ ) );
define( 'SGA_URL', plugin_dir_url( __FILE__ ) );

require_once SGA_PATH . 'includes/class-sga-activator.php';
require_once SGA_PATH . 'includes/class-sga-scanner.php';
require_once SGA_PATH . 'includes/class-sga-admin.php';

register_activation_hook( __FILE__, array( 'SGA_Activator', 'activate' ) );

function sga_init_plugin() {
	$admin = new SGA_Admin();
	$admin->init();
}
add_action( 'plugins_loaded', 'sga_init_plugin' );
