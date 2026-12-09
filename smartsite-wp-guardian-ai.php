<?php
/**
 * Plugin Name: SmartSite WP Guardian AI
 * Plugin URI: https://smartsite.ie/
 * Description: Privacy-first WordPress security health checks, file integrity, SSL/DNS monitoring and reports.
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
if(!defined('ABSPATH')){exit;}
define('SGA_VERSION','1.0.0');define('SGA_FILE',__FILE__);define('SGA_PATH',plugin_dir_path(__FILE__));define('SGA_URL',plugin_dir_url(__FILE__));
require_once SGA_PATH.'includes/class-sga-activator.php';
require_once SGA_PATH.'includes/class-sga-integrity.php';
require_once SGA_PATH.'includes/class-sga-monitor.php';
require_once SGA_PATH.'includes/class-sga-vulnerability.php';
require_once SGA_PATH.'includes/class-sga-scanner.php';
require_once SGA_PATH.'includes/class-sga-reports.php';
require_once SGA_PATH.'includes/class-sga-notifications.php';
require_once SGA_PATH.'includes/class-sga-admin.php';
register_activation_hook(__FILE__,array('SGA_Activator','activate'));
register_deactivation_hook(__FILE__,function(){wp_clear_scheduled_hook('sga_scheduled_scan');});
function sga_init_plugin(){
	if(get_option('sga_db_version')!==SGA_VERSION){SGA_Activator::activate();}
	$admin=new SGA_Admin();$admin->init();
	$notifications=new SGA_Notifications();$notifications->init();
}
add_action('plugins_loaded','sga_init_plugin');
