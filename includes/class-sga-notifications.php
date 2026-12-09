<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }
class SGA_Notifications {
	public function init() {
		add_filter('cron_schedules',array($this,'add_schedules'));
		add_action('sga_scheduled_scan',array($this,'run_scheduled_scan'));
	}
	public function add_schedules($schedules) {
		$schedules['sga_weekly']=array('interval'=>WEEK_IN_SECONDS,'display'=>__('Once Weekly (Guardian)','smartsite-wp-guardian-ai'));
		return $schedules;
	}
	public static function reschedule($schedule) {
		wp_clear_scheduled_hook('sga_scheduled_scan');
		if('daily'===$schedule||'sga_weekly'===$schedule){wp_schedule_event(time()+300,$schedule,'sga_scheduled_scan');}
	}
	public function run_scheduled_scan() {
		$settings=get_option('sga_settings',array());
		$result=(new SGA_Scanner())->run();
		global $wpdb; $table=$wpdb->prefix.'sga_scans';
		$wpdb->insert($table,array('scan_date'=>$result['scan_date'],'scan_status'=>'completed','security_score'=>$result['security_score'],'total_issues'=>$result['total_issues'],'findings'=>wp_json_encode($result['findings'])),array('%s','%s','%d','%d','%s'));
		if(!empty($settings['email_notifications'])&&$result['total_issues']>0){
			$to=!empty($settings['notification_email'])?sanitize_email($settings['notification_email']):get_option('admin_email');
			if(is_email($to)){wp_mail($to,sprintf('[WP Guardian AI] %d item(s) need review',$result['total_issues']),"A scheduled security health scan completed.\n\nScore: ".$result['security_score']."/100\nFindings: ".$result['total_issues']."\n\nOpen WordPress Dashboard → WP Guardian AI to review.\n\nThis is a diagnostic notification, not a malware alert.");}
		}
	}
}
