(function () {
	'use strict';
	document.addEventListener('DOMContentLoaded', function () {
		document.querySelectorAll('form[action*="admin-post.php"]').forEach(function (form) {
			if (form.querySelector('input[name="action"][value="sga_run_scan"]')) {
				form.addEventListener('submit', function () {
					var button = form.querySelector('button[type="submit"]');
					if (button) { button.disabled = true; button.textContent = 'Scanning…'; }
				});
			}
		});
	});
}());
