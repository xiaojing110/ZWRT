'use strict';

import { validate_http_url } from '../root/usr/share/flowproxy/url.uc';

let limit = 'https://example.test/';
while (length(limit) < 512)
	limit += 'a';

for (let url in [
	'http://example.test',
	'https://[2001:db8::1]:8443/list?id=a%20b&rev=2',
	'https://example.test/~feed/v1.2/data[1]?lang=zh-CN#ipv4',
	limit
])
	assert(validate_http_url(url));

for (let url in [
	null, false, 42, '', 'https://', 'ftp://example.test/', limit + 'a',
	'http://example.test/list one', 'http://example.test/list' + "\n",
	"first line\nhttps://example.test/list",
	"https://example.test/a\nhttps://example.test/b"
])
	assert(!validate_http_url(url));

print("Flowproxy URL checks passed\n");
