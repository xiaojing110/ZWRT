// SPDX-License-Identifier: MIT
/* From luci-app-lumen, with OpenSSL and json-c headers:
 * cc -std=c11 -ffunction-sections -Wl,--gc-sections tests/dynv6-retry.c src/http_client.c -ljson-c -o dynv6-retry
 * ./dynv6-retry
 */
#include "../src/lumend.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static time_t mock_now;
static int status[4], calls, waits, writes;

static unsigned mock_sleep(unsigned sec)
{
	assert(sec == 1);
	waits++;
	mock_now += sec;
	return 0;
}

static int mock_http(const lumen_http_req_t *req, lumen_http_resp_t *resp)
{
	assert(calls < 4 && req->timeout_sec > 0 && req->timeout_sec <= 10);
	if (strcmp(req->method, "GET"))
		writes++;
	memset(resp, 0, sizeof(*resp));
	resp->status = status[calls++];
	resp->ok = resp->status == 200;
	resp->body = strdup("test response");
	if (resp->ok) {
		resp->json = json_tokener_parse(strstr(req->url, "/records") ?
			"[{\"id\":2,\"type\":\"A\",\"name\":\"host\",\"data\":\"192.0.2.1\"}]" :
			"[{\"id\":1,\"name\":\"example.com\"}]");
	}
	/* Match http_client.c, including 0 for parsed HTTP errors. */
	return resp->status > 0 ? 0 : -1;
}

#define time(p) mock_now
#define sleep mock_sleep
#define lumen_http_perform mock_http
#include "../src/dns_rest.c"

static int run(const char *host, bool del, int a, int b, int c, int d)
{
	char err[192];
	status[0] = a; status[1] = b; status[2] = c; status[3] = d;
	calls = waits = 0;
	return dns_dynv6(del, "", "", "", "", host, "A", "192.0.2.1", err, sizeof(err));
}

int main(void)
{
	const char *host = "host.example.com";
	const int transient[] = { 0, 500, 502, 503, 504 };
	for (size_t i = 0; i < sizeof(transient) / sizeof(*transient); i++) {
		/* Both zone lookup and record list recover exactly once. */
		assert(run(host, false, transient[i], 200, transient[i], 200) == 0);
		assert(calls == 4 && waits == 2);
	}
	assert(run(host, false, 200, 503, 503, 200) != 0 && calls == 3 && waits == 1);
	assert(run(host, false, 404, 200, 200, 0) != 0 && calls == 1 && !waits);
	assert(run(host, false, 200, 501, 200, 0) != 0 && calls == 2 && !waits);

	/* Neither the mutating GET nor DELETE may repeat on a parsed 503. */
	assert(run("test.dynv6.net", false, 503, 200, 0, 0) != 0 && calls == 1 && !waits);
	run(host, true, 200, 200, 503, 200);
	assert(calls == 3 && !waits);

	char err[192];
	/* POST/PATCH must verify the previous write before trying another. */
	for (int id = 0; id <= 1; id++) {
		calls = waits = writes = 0;
		status[0] = 503;
		status[1] = 200;
		assert(dynv6_write_record(1, NULL, "host", "A", "192.0.2.1", id,
		                          mock_now + 30, err, sizeof(err)) == 0);
		assert(calls == 2 && writes == 1 && !waits);
	}

	struct json_object *arr = NULL;
	calls = waits = 0;
	status[0] = 503;
	assert(dynv6_list_records(1, NULL, mock_now + 1, &arr, err, sizeof(err)) != 0);
	assert(calls == 1 && !waits && strstr(err, "503"));
	puts("Dynv6 retry tests passed");
}
