<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class SGA_Scanner {
	public function run() {
		$findings = array();
		$checks = array(
			array('wordpress_version','WordPress version',10,array($this,'check_wordpress_version')),
			array('debug_mode','Debug mode',12,array($this,'check_debug_mode')),
			array('file_editor','Dashboard file editor',8,array($this,'check_file_editor')),
			array('https','HTTPS configuration',10,array($this,'check_https')),
			array('xmlrpc','XML-RPC endpoint',5,array($this,'check_xmlrpc')),
			array('admin_count','Administrator accounts',5,array($this,'check_admin_count')),
			array('plugin_updates','Plugin updates',12,array($this,'check_plugin_updates')),
			array('theme_updates','Theme updates',8,array($this,'check_theme_updates')),
			array('php_version','PHP version',10,array($this,'check_php_version')),
			array('uploads_index','Uploads directory index',5,array($this,'check_uploads_index')),
			array('wp_config','wp-config protection',8,array($this,'check_wp_config')),
			array('auto_updates','Automatic core updates',4,array($this,'check_auto_updates')),
		);
		foreach($checks as $check){
			$result=call_user_func($check[3]);
			$findings[]=array_merge(array('id'=>$check[0],'title'=>$check[1],'weight'=>$check[2]),$result);
		}
		$findings=array_merge($findings,(new SGA_Integrity())->run(),(new SGA_Monitor())->run(),(new SGA_Vulnerability())->run());
		$score=100; $issues=0;
		foreach($findings as $finding){
			if('pass'!==$finding['status']){ $score-=(int)$finding['weight']; ++$issues; }
		}
		return array('scan_date'=>current_time('mysql'),'security_score'=>max(0,min(100,$score)),'total_issues'=>$issues,'findings'=>$findings);
	}
	private function result($status,$severity,$description,$recommendation){return array('status'=>$status,'severity'=>$severity,'description'=>$description,'recommendation'=>$recommendation);}
	private function check_wordpress_version(){
		$latest=get_transient('sga_wp_latest_version');
		if(false===$latest){
			$response=wp_remote_get('https://api.wordpress.org/core/version-check/1.7/',array('timeout'=>4,'redirection'=>2));
			if(!is_wp_error($response)&&200===wp_remote_retrieve_response_code($response)){
				$data=json_decode(wp_remote_retrieve_body($response),true);
				if(!empty($data['offers'][0]['current'])){$latest=sanitize_text_field($data['offers'][0]['current']);set_transient('sga_wp_latest_version',$latest,6*HOUR_IN_SECONDS);}
			}
		}
		if($latest&&version_compare(get_bloginfo('version'),$latest,'<')){return $this->result('warning','medium','An update may be available. Installed: '.get_bloginfo('version').'; latest reported: '.$latest.'.','Back up the site, then update WordPress from Dashboard → Updates.');}
		return $this->result('pass','info','Installed WordPress version: '.get_bloginfo('version').'. Remote comparison is best-effort.','Keep WordPress updated and review official release notes.');
	}
	private function check_debug_mode(){
		if(defined('WP_DEBUG')&&WP_DEBUG){return $this->result('warning','high','WP_DEBUG is enabled.','Disable debugging on production sites. If logging is required, prevent public access to the log.');}
		return $this->result('pass','info','WP_DEBUG is not enabled or is false.','Keep debugging disabled on production sites.');
	}
	private function check_file_editor(){
		if(defined('DISALLOW_FILE_EDIT')&&DISALLOW_FILE_EDIT){return $this->result('pass','info','The built-in dashboard file editor is disabled.','Keep this setting unless your deployment workflow requires otherwise.');}
		return $this->result('warning','medium','The built-in dashboard file editor may be available.','Consider define( "DISALLOW_FILE_EDIT", true ); in wp-config.php after checking your workflow.');
	}
	private function check_https(){
		if(is_ssl()&&'https'===wp_parse_url(home_url(),PHP_URL_SCHEME)){return $this->result('pass','info','WordPress reports HTTPS for this site.','Verify redirects and certificate renewal with your hosting provider.');}
		return $this->result('warning','high','The current request or WordPress home URL does not confirm HTTPS.','Configure a valid TLS certificate and HTTPS redirects. Review reverse-proxy settings if TLS terminates upstream.');
	}
	private function check_xmlrpc(){
		if(!(bool)apply_filters('xmlrpc_enabled',true)){return $this->result('pass','info','The XML-RPC authentication filter reports disabled.','Keep disabled only if integrations do not require it.');}
		return $this->result('warning','low','XML-RPC authentication appears enabled. This is not automatically a vulnerability.','If unused, consider disabling XML-RPC at application or server level.');
	}
	private function check_admin_count(){
		$users=count_users();$count=isset($users['avail_roles']['administrator'])?(int)$users['avail_roles']['administrator']:0;
		if($count>2){return $this->result('warning','medium','There are '.$count.' administrator accounts.','Review accounts and remove or downgrade those that no longer need elevated access.');}
		return $this->result('pass','info','Administrator account count: '.$count.'.','Use individual accounts and strong authentication.');
	}
	private function check_plugin_updates(){
		require_once ABSPATH.'wp-admin/includes/update.php';wp_update_plugins();$updates=get_site_transient('update_plugins');$count=($updates&&!empty($updates->response))?count($updates->response):0;
		if($count){return $this->result('warning','medium',$count.' plugin update(s) are available.','Review changelogs, back up the site and update maintained plugins.');}
		return $this->result('pass','info','No plugin updates are currently reported.','Continue checking updates regularly.');
	}
	private function check_theme_updates(){
		require_once ABSPATH.'wp-admin/includes/update.php';wp_update_themes();$updates=get_site_transient('update_themes');$count=($updates&&!empty($updates->response))?count($updates->response):0;
		if($count){return $this->result('warning','low',$count.' theme update(s) are available.','Review changelog and back up the site before updating.');}
		return $this->result('pass','info','No theme updates are currently reported.','Keep active themes maintained.');
	}
	private function check_php_version(){
		if(version_compare(PHP_VERSION,'8.1','<')){return $this->result('warning','high','PHP '.PHP_VERSION.' is below this plugin’s supported baseline of 8.1.','Plan an upgrade to a currently supported PHP release after compatibility testing.');}
		return $this->result('pass','info','PHP version: '.PHP_VERSION.'.','Use a PHP branch still receiving security updates.');
	}
	private function check_uploads_index(){
		$uploads=wp_upload_dir();if(empty($uploads['basedir'])||!is_dir($uploads['basedir'])){return $this->result('warning','low','Uploads directory is unavailable.','Check uploads configuration and filesystem permissions.');}
		if(file_exists(trailingslashit($uploads['basedir']).'index.php')){return $this->result('pass','info','An index.php file exists in uploads.','Also configure the web server to prevent directory listing; this check cannot verify server-level behaviour.');}
		return $this->result('warning','low','No index.php file was found in uploads. This does not prove directory listing is enabled.','Verify directory listing is disabled in Apache, Nginx or LiteSpeed configuration.');
	}
	private function check_wp_config(){
		$config=ABSPATH.'wp-config.php';
		if(!is_readable($config)){return $this->result('warning','low','wp-config.php could not be inspected.','Verify file permissions manually.');}
		$perms=@fileperms($config);if(false===$perms){return $this->result('warning','low','wp-config.php permissions could not be read.','Review permissions with your hosting provider.');}
		$mode=substr(sprintf('%o',$perms),-4);
		if(in_array($mode,array('0644','0664','0666','0777'),true)){return $this->result('warning','medium','wp-config.php has mode '.$mode.'.','Ask your host whether more restrictive permissions such as 640 or 600 are suitable for this server. Do not change permissions blindly.');}
		return $this->result('pass','info','wp-config.php permissions appear restrictive ('.$mode.').','Confirm the web server can still read the file and keep backups protected.');
	}
	private function check_auto_updates(){
		if(defined('AUTOMATIC_UPDATER_DISABLED')&&AUTOMATIC_UPDATER_DISABLED){return $this->result('warning','low','WordPress automatic updater is disabled by configuration.','Use a documented patching process if automatic updates are disabled.');}
		if(defined('WP_AUTO_UPDATE_CORE')&&false===WP_AUTO_UPDATE_CORE){return $this->result('warning','low','Automatic core updates are explicitly disabled.','Ensure core security updates are applied promptly through a managed process.');}
		return $this->result('pass','info','No global setting disabling WordPress automatic updates was detected.','Review update policy and ensure backups and staging tests are in place.');
	}
}
