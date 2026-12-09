<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class SGA_Admin {
	public function init() {
		add_action('admin_menu',array($this,'register_menu'));
		add_action('admin_enqueue_scripts',array($this,'enqueue_assets'));
		add_action('admin_post_sga_run_scan',array($this,'handle_scan'));
		add_action('admin_post_sga_delete_history',array($this,'delete_history'));
		add_action('admin_post_sga_export_report',array($this,'export_report'));
		add_action('admin_post_sga_save_settings',array($this,'save_settings'));
	}
	public function register_menu() {
		add_menu_page(__('WP Guardian AI','smartsite-wp-guardian-ai'),__('WP Guardian AI','smartsite-wp-guardian-ai'),'manage_options','sga-dashboard',array($this,'render_dashboard'),'dashicons-shield-alt',58);
		add_submenu_page('sga-dashboard',__('Dashboard','smartsite-wp-guardian-ai'),__('Dashboard','smartsite-wp-guardian-ai'),'manage_options','sga-dashboard',array($this,'render_dashboard'));
		add_submenu_page('sga-dashboard',__('Security Scanner','smartsite-wp-guardian-ai'),__('Security Scanner','smartsite-wp-guardian-ai'),'manage_options','sga-scanner',array($this,'render_scanner'));
		add_submenu_page('sga-dashboard',__('Plugin & Theme Security','smartsite-wp-guardian-ai'),__('Plugin & Theme Security','smartsite-wp-guardian-ai'),'manage_options','sga-components',array($this,'render_components'));
		add_submenu_page('sga-dashboard',__('Security Hardening','smartsite-wp-guardian-ai'),__('Security Hardening','smartsite-wp-guardian-ai'),'manage_options','sga-hardening',array($this,'render_hardening'));
		add_submenu_page('sga-dashboard',__('File Integrity','smartsite-wp-guardian-ai'),__('File Integrity','smartsite-wp-guardian-ai'),'manage_options','sga-integrity',array($this,'render_integrity'));
		add_submenu_page('sga-dashboard',__('SSL & DNS Monitor','smartsite-wp-guardian-ai'),__('SSL & DNS Monitor','smartsite-wp-guardian-ai'),'manage_options','sga-monitor',array($this,'render_monitor'));
		add_submenu_page('sga-dashboard',__('Reports','smartsite-wp-guardian-ai'),__('Reports','smartsite-wp-guardian-ai'),'manage_options','sga-reports',array($this,'render_reports'));
		add_submenu_page('sga-dashboard',__('Notifications & Settings','smartsite-wp-guardian-ai'),__('Settings','smartsite-wp-guardian-ai'),'manage_options','sga-settings',array($this,'render_settings'));
	}
	public function enqueue_assets($hook) {
		if(false===strpos($hook,'sga-')){return;}
		wp_enqueue_style('sga-admin',SGA_URL.'assets/css/admin.css',array(),SGA_VERSION);
		wp_enqueue_script('sga-admin',SGA_URL.'assets/js/admin.js',array(),SGA_VERSION,true);
	}
	private function latest_scan() {
		global $wpdb; $table=$wpdb->prefix.'sga_scans';
		return $wpdb->get_row("SELECT * FROM {$table} ORDER BY id DESC LIMIT 1"); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}
	private function history() {
		global $wpdb; $table=$wpdb->prefix.'sga_scans';
		return $wpdb->get_results("SELECT id,scan_date,security_score,total_issues FROM {$table} ORDER BY id DESC LIMIT 10"); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}
	private function findings() {
		$scan=$this->latest_scan();
		return $scan ? (array)json_decode($scan->findings,true) : array();
	}
	private function scan_form() {
		?><form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>"><input type="hidden" name="action" value="sga_run_scan"><?php wp_nonce_field('sga_run_scan'); ?><button class="button button-primary sga-scan-button" type="submit"><?php esc_html_e('Run full security scan','smartsite-wp-guardian-ai'); ?></button></form><?php
	}
	private function header($subtitle='WordPress security health and diagnostics') {
		?><header class="sga-header"><div><p class="sga-eyebrow">SMARTSITE.IE · FREE SECURITY TOOL</p><h1>WP Guardian AI</h1><p><?php echo esc_html($subtitle); ?></p></div><?php $this->scan_form(); ?></header><?php
	}
	private function finding_cards($findings) {
		if(empty($findings)){echo '<p>'.esc_html__('No results yet. Run a full security scan to populate this page.','smartsite-wp-guardian-ai').'</p>';return;}
		echo '<div class="sga-findings">';
		foreach($findings as $f){
			echo '<article class="sga-finding"><div class="sga-finding-top"><h3>'.esc_html($f['title']).'</h3><span class="sga-status sga-status-'.esc_attr($f['status']).'">'.esc_html(strtoupper($f['status'])).' · '.esc_html(strtoupper($f['severity'])).'</span></div>';
			echo '<p>'.esc_html($f['description']).'</p><p class="sga-recommendation"><strong>'.esc_html__('Recommendation:','smartsite-wp-guardian-ai').'</strong> '.esc_html($f['recommendation']).'</p></article>';
		}
		echo '</div>';
	}
	public function handle_scan() {
		if(!current_user_can('manage_options')){wp_die(esc_html__('Not allowed.','smartsite-wp-guardian-ai'));}
		check_admin_referer('sga_run_scan');
		$result=(new SGA_Scanner())->run();
		global $wpdb;$table=$wpdb->prefix.'sga_scans';
		$wpdb->insert($table,array('scan_date'=>$result['scan_date'],'scan_status'=>'completed','security_score'=>$result['security_score'],'total_issues'=>$result['total_issues'],'findings'=>wp_json_encode($result['findings'])),array('%s','%s','%d','%d','%s'));
		$settings=get_option('sga_settings',array());$days=isset($settings['retention_days'])?absint($settings['retention_days']):30;
		if($days>0){$wpdb->query($wpdb->prepare("DELETE FROM {$table} WHERE scan_date < %s",gmdate('Y-m-d H:i:s',time()-DAY_IN_SECONDS*$days)));}
		wp_safe_redirect(add_query_arg('sga_scanned','1',wp_get_referer()?wp_get_referer():admin_url('admin.php?page=sga-dashboard')));exit;
	}
	public function delete_history() {
		if(!current_user_can('manage_options')){wp_die(esc_html__('Not allowed.','smartsite-wp-guardian-ai'));}
		check_admin_referer('sga_delete_history');global $wpdb;$table=$wpdb->prefix.'sga_scans';
		$wpdb->query("TRUNCATE TABLE {$table}"); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		wp_safe_redirect(admin_url('admin.php?page=sga-reports&sga_history_deleted=1'));exit;
	}
	public function export_report() { (new SGA_Reports())->export_latest(); }
	public function save_settings() {
		if(!current_user_can('manage_options')){wp_die(esc_html__('Not allowed.','smartsite-wp-guardian-ai'));}
		check_admin_referer('sga_save_settings');
		$schedule=isset($_POST['scan_schedule'])?sanitize_key(wp_unslash($_POST['scan_schedule'])):'off';
		if(!in_array($schedule,array('off','daily','sga_weekly'),true)){$schedule='off';}
		$email=isset($_POST['notification_email'])?sanitize_email(wp_unslash($_POST['notification_email'])):get_option('admin_email');
		if(!is_email($email)){$email=get_option('admin_email');}
		$settings=array('retention_days'=>isset($_POST['retention_days'])?min(365,absint($_POST['retention_days'])):30,'email_notifications'=>isset($_POST['email_notifications'])?1:0,'external_vulnerability_intel'=>isset($_POST['external_vulnerability_intel'])?1:0,'scan_schedule'=>$schedule,'notification_email'=>$email);
		update_option('sga_settings',$settings);
		SGA_Notifications::reschedule($schedule);
		wp_safe_redirect(admin_url('admin.php?page=sga-settings&sga_saved=1'));exit;
	}
	public function render_dashboard() {
		if(!current_user_can('manage_options')){return;}
		$latest=$this->latest_scan();$history=$this->history();
		?><div class="wrap sga-wrap"><?php $this->header(); ?>
		<?php if(isset($_GET['sga_scanned'])): ?><div class="notice notice-success is-dismissible"><p><?php esc_html_e('Full scan completed. Review the findings below.','smartsite-wp-guardian-ai'); ?></p></div><?php endif; ?>
		<section class="sga-summary">
			<div class="sga-card"><span class="sga-label">Security score</span><strong><?php echo $latest?esc_html($latest->security_score):'—'; ?><small>/100</small></strong><p><?php echo $latest?esc_html($latest->scan_date):esc_html__('Run your first scan.','smartsite-wp-guardian-ai'); ?></p></div>
			<div class="sga-card"><span class="sga-label">Findings</span><strong><?php echo $latest?esc_html($latest->total_issues):'—'; ?></strong><p>Items requiring administrator review</p></div>
			<div class="sga-card"><span class="sga-label">Environment</span><strong><?php echo esc_html(PHP_VERSION); ?></strong><p><?php echo esc_html('WordPress '.get_bloginfo('version')); ?></p></div>
		</section>
		<section class="sga-panel"><h2>Latest security findings</h2><?php $this->finding_cards($this->findings()); ?></section>
		<section class="sga-panel"><h2>Recent scan history</h2><?php $this->history_table($history); ?></section>
		<p class="sga-disclaimer">Diagnostic checks only. This plugin is not a malware scanner, firewall, penetration test or guarantee of security. Review all findings and keep verified backups.</p></div><?php
	}
	private function history_table($history) {
		?><table class="widefat striped"><thead><tr><th>Date</th><th>Score</th><th>Findings</th></tr></thead><tbody><?php
		if($history){foreach($history as $s){echo '<tr><td>'.esc_html($s->scan_date).'</td><td>'.esc_html($s->security_score).'/100</td><td>'.esc_html($s->total_issues).'</td></tr>';}}
		else{echo '<tr><td colspan="3">No scan history yet.</td></tr>';}
		?></tbody></table><?php
	}
	public function render_scanner() {
		if(!current_user_can('manage_options')){return;}
		?><div class="wrap sga-wrap"><?php $this->header('Core, PHP, WordPress configuration, plugin and theme checks'); ?><section class="sga-panel"><h2>Security scanner results</h2><?php $this->finding_cards(array_values(array_filter($this->findings(),function($f){return !in_array($f['id'],array('core_checksums','uploads_php','file_baseline','ssl_certificate','spf_record','dmarc_record','dkim_record','vulnerability_intel'),true)&&0!==strpos($f['id'],'vuln_');}))); ?></section></div><?php
	}
	public function render_components() {
		if(!current_user_can('manage_options')){return;}
		?><div class="wrap sga-wrap"><?php $this->header('Installed plugin and theme updates plus optional known vulnerability intelligence'); ?><section class="sga-panel"><h2>Plugin & Theme Security</h2><?php $this->finding_cards(array_values(array_filter($this->findings(),function($f){return in_array($f['id'],array('plugin_updates','theme_updates'),true)||0===strpos($f['id'],'vuln_')||'vulnerability_intel'===$f['id'];}))); ?><p class="sga-disclaimer">Vulnerability intelligence is optional and disabled by default. When enabled, component slugs are sent to WPVulnerability; versions are compared locally. Private or renamed components may not map correctly. Review advisories before taking action.</p></section></div><?php
	}
	public function render_hardening() {
		if(!current_user_can('manage_options')){return;}
		$ids=array('debug_mode','file_editor','wp_config','auto_updates','https','xmlrpc');
		?><div class="wrap sga-wrap"><?php $this->header('WordPress configuration and hardening recommendations'); ?><section class="sga-panel"><h2>Security Hardening</h2><?php $this->finding_cards(array_values(array_filter($this->findings(),function($f)use($ids){return in_array($f['id'],$ids,true);}))); ?></section></div><?php
	}
	public function render_integrity() {
		if(!current_user_can('manage_options')){return;}
		$ids=array('core_checksums','uploads_php','file_baseline');
		?><div class="wrap sga-wrap"><?php $this->header('Core checksum verification and plugin/theme file change monitoring'); ?><section class="sga-panel"><h2>File integrity results</h2><?php $this->finding_cards(array_values(array_filter($this->findings(),function($f)use($ids){return in_array($f['id'],$ids,true);}))); ?><p class="sga-disclaimer">The first file-hash run establishes a baseline. Changed files may be legitimate updates and are not automatically malware. Each run is resource-limited.</p></section></div><?php
	}
	public function render_monitor() {
		if(!current_user_can('manage_options')){return;}
		$ids=array('ssl_certificate','spf_record','dmarc_record','dkim_record');
		?><div class="wrap sga-wrap"><?php $this->header('TLS certificate and email DNS record checks'); ?><section class="sga-panel"><h2>SSL & DNS results</h2><?php $this->finding_cards(array_values(array_filter($this->findings(),function($f)use($ids){return in_array($f['id'],$ids,true);}))); ?><p class="sga-disclaimer">DKIM detection checks common selectors only. DNS results depend on the resolver available to your hosting environment.</p></section></div><?php
	}
	public function render_reports() {
		if(!current_user_can('manage_options')){return;}
		?><div class="wrap sga-wrap"><?php $this->header('Exportable security reports and scan history'); ?><section class="sga-panel"><h2>Latest report</h2><p>Export the latest scan as a self-contained HTML report. Open it in a browser and use Print → Save as PDF if you need a PDF copy.</p><form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>"><input type="hidden" name="action" value="sga_export_report"><?php wp_nonce_field('sga_export_report'); ?><button class="button button-primary" type="submit">Download HTML report</button></form></section><section class="sga-panel"><div class="sga-panel-heading"><h2>Scan history</h2><form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" onsubmit="return confirm('Delete all scan history?');"><input type="hidden" name="action" value="sga_delete_history"><?php wp_nonce_field('sga_delete_history'); ?><button class="button button-secondary" type="submit">Clear history</button></form></div><?php $this->history_table($this->history()); ?></section></div><?php
	}
	public function render_settings() {
		if(!current_user_can('manage_options')){return;}
		$s=get_option('sga_settings',array());$schedule=isset($s['scan_schedule'])?$s['scan_schedule']:'off';
		?><div class="wrap sga-wrap"><?php $this->header('Scheduled checks, email notifications and data retention'); ?>
		<?php if(isset($_GET['sga_saved'])): ?><div class="notice notice-success is-dismissible"><p>Settings saved.</p></div><?php endif; ?>
		<section class="sga-panel"><h2>Notifications & settings</h2><form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>"><input type="hidden" name="action" value="sga_save_settings"><?php wp_nonce_field('sga_save_settings'); ?>
		<table class="form-table"><tr><th scope="row"><label for="sga_schedule">Automatic scan schedule</label></th><td><select id="sga_schedule" name="scan_schedule"><option value="off" <?php selected($schedule,'off'); ?>>Off</option><option value="daily" <?php selected($schedule,'daily'); ?>>Daily</option><option value="sga_weekly" <?php selected($schedule,'sga_weekly'); ?>>Weekly</option></select><p class="description">Scheduled scans use WP-Cron, which runs when the site receives visits. For reliable scheduling, configure a real server cron.</p></td></tr>
		<tr><th scope="row">Email notifications</th><td><label><input type="checkbox" name="email_notifications" value="1" <?php checked(!empty($s['email_notifications'])); ?>> Email me when a scheduled scan finds items requiring review</label></td></tr>
		<tr><th scope="row">External vulnerability intelligence</th><td><label><input type="checkbox" name="external_vulnerability_intel" value="1" <?php checked(!empty($s['external_vulnerability_intel'])); ?>> Enable lookups against the public WPVulnerability API</label><p class="description">Disabled by default. When enabled and a scan runs, plugin/theme slugs and your WordPress core version (not your site URL, content or credentials) are sent to wpvulnerability.net. Plugin/theme versions are compared locally. The service can see the connecting server IP. Results are cached locally for 12 hours. Review its <a href="https://www.wpvulnerability.com/faq/" target="_blank" rel="noopener noreferrer">FAQ and privacy information</a>.</p></td></tr>
		<tr><th scope="row"><label for="sga_email">Notification email</label></th><td><input class="regular-text" type="email" id="sga_email" name="notification_email" value="<?php echo esc_attr(isset($s['notification_email'])?$s['notification_email']:get_option('admin_email')); ?>"></td></tr>
		<tr><th scope="row"><label for="sga_retention">Scan history retention</label></th><td><input type="number" min="0" max="365" id="sga_retention" name="retention_days" value="<?php echo esc_attr(isset($s['retention_days'])?$s['retention_days']:30); ?>"> days <p class="description">0 disables automatic cleanup. Cleanup runs after manual scans.</p></td></tr></table>
		<?php submit_button('Save settings'); ?></form></section>
		<section class="sga-panel"><h2>Privacy</h2><p>Scan results are stored in this WordPress database. The core version check contacts api.wordpress.org; SSL and DNS checks query the site's host and DNS records. Findings are not sent to SmartSite.</p></section></div><?php
	}
}
