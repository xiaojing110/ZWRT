'use strict';

export function validate_http_url(url) {
	// The ucode anchors also match individual lines. Require the whole field.
	return type(url) == 'string' && length(url) <= 512 &&
		match(url, /^https?:\/\/(\]|[A-Za-z0-9._~:\/?#[@!$&()*+,;=%-])+$/)?.[0] === url;
}
