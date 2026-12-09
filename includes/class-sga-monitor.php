<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }
class SGA_Monitor {
	public function run() { return array_merge( $this->ssl_check(), $this->dns_checks() ); }
	private function finding( $id, $title, $status, $severity, $description, $recommendation ) {
		$weight = ( 'high' === $severity ? 12 : ( 'medium' === $severity ? 7 : ( 'low' === $severity ? 3 : 0 ) ) );
		return compact( 'id','title','status','severity','weight','description','recommendation' );
	}
	private function ssl_check() {
		$host = wp_parse_url( home_url(), PHP_URL_HOST );
		if ( ! $host || ! function_exists('stream_socket_client') || ! function_exists('openssl_x509_parse') ) {
			return array($this->finding('ssl_certificate','SSL certificate','warning','low','Certificate details could not be inspected on this hosting environment.','Check certificate and renewal status in your hosting panel.'));
		}
		$context = stream_context_create(array('ssl'=>array('capture_peer_cert'=>true,'verify_peer'=>true,'verify_peer_name'=>true,'peer_name'=>$host,'SNI_enabled'=>true)));
		$client = @stream_socket_client('ssl://'.$host.':443',$errno,$errstr,5,STREAM_CLIENT_CONNECT,$context);
		if (!$client) { return array($this->finding('ssl_certificate','SSL certificate','warning','high','A verified TLS connection to '.$host.' could not be established: '.sanitize_text_field($errstr),'Verify DNS, firewall, certificate chain and hostname. Reverse-proxy restrictions may affect this test.')); }
		$params=stream_context_get_params($client); fclose($client);
		$cert=isset($params['options']['ssl']['peer_certificate'])?openssl_x509_parse($params['options']['ssl']['peer_certificate']):false;
		if (!is_array($cert)||empty($cert['validTo_time_t'])) { return array($this->finding('ssl_certificate','SSL certificate','warning','medium','TLS connected but certificate expiry could not be read.','Inspect the certificate in your hosting panel.')); }
		$days=(int)floor(($cert['validTo_time_t']-time())/DAY_IN_SECONDS);
		if($days<0){return array($this->finding('ssl_certificate','SSL certificate','warning','high','The certificate appears expired.','Renew and install a valid certificate immediately.'));}
		if($days<=30){return array($this->finding('ssl_certificate','SSL certificate','warning','medium','The certificate expires in '.$days.' day(s).','Renew the certificate and verify automatic renewal.'));}
		return array($this->finding('ssl_certificate','SSL certificate','pass','info','TLS certificate verified; approximately '.$days.' day(s) remain.','Monitor renewal and HTTPS redirects.'));
	}
	private function dns_checks() {
		$host=strtolower((string)wp_parse_url(home_url(),PHP_URL_HOST)); $host=preg_replace('/^www\./','',$host);
		if(!$host||!function_exists('dns_get_record')){return array($this->finding('dns_records','Email DNS records','warning','low','DNS records could not be queried.','Check SPF, DKIM and DMARC with your DNS provider.'));}
		$txt=@dns_get_record($host,DNS_TXT); $spf=false;
		foreach((array)$txt as $record){$v=isset($record['txt'])?$record['txt']:'';if(0===stripos($v,'v=spf1')){$spf=true;break;}}
		$out=array($this->finding('spf_record','SPF record',$spf?'pass':'warning',$spf?'info':'medium',$spf?'An SPF TXT record was found.':'No SPF TXT record was found at the domain apex.','Publish one valid SPF record covering legitimate mail senders; do not create multiple SPF records.'));
		$dmarc_records=@dns_get_record('_dmarc.'.$host,DNS_TXT); $dmarc=false;
		foreach((array)$dmarc_records as $record){if(!empty($record['txt'])&&0===stripos($record['txt'],'v=DMARC1')){$dmarc=true;break;}}
		$out[]=$this->finding('dmarc_record','DMARC record',$dmarc?'pass':'warning',$dmarc?'info':'medium',$dmarc?'A DMARC TXT record was found.':'No DMARC TXT record was found.','Publish a DMARC policy after identifying legitimate senders. Start with monitoring if unsure.');
		$dkim=false;
		foreach(array('default','selector1','selector2','google','k1','mail') as $selector){$records=@dns_get_record($selector.'._domainkey.'.$host,DNS_TXT);if(!empty($records)){$dkim=true;break;}}
		$out[]=$this->finding('dkim_record','DKIM record (common selectors)',$dkim?'pass':'warning',$dkim?'info':'low',$dkim?'A DKIM TXT record was found for a common selector.':'No DKIM record found for the limited common selector list. Your provider may use another selector.','Confirm the exact DKIM selector with your email provider. This test cannot discover every selector.');
		return $out;
	}
}
