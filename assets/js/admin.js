/* global smartsiteGuardian */
( function () {
	'use strict';
	document.addEventListener( 'DOMContentLoaded', function () {
		document.querySelectorAll( '.ssguard-scan-form' ).forEach( function ( form ) {
			form.addEventListener( 'submit', function () {
				var button = form.querySelector( 'button[type="submit"]' );
				if ( button ) {
					button.disabled = true;
					button.textContent = smartsiteGuardian.scanning;
				}
			} );
		} );
		document.querySelectorAll( 'form[data-ssguard-confirm]' ).forEach( function ( form ) {
			form.addEventListener( 'submit', function ( event ) {
				// eslint-disable-next-line no-alert
				if ( ! window.confirm( form.getAttribute( 'data-ssguard-confirm' ) ) ) {
					event.preventDefault();
				}
			} );
		} );
	} );
}() );
