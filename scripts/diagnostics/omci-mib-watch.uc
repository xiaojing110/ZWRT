#!/usr/bin/ucode
// SPDX-License-Identifier: GPL-2.0-only
// ucode omci-mib-watch.uc [seconds]  |  ucode omci-mib-watch.uc --stdin
// Replay one compact zte-ponctl omci-dump --json --redact snapshot per line.
// Keep the source snapshots private. Only this script's JSON lines are a report.
// Relative times start at the oldest retained frame, including pre-start history.
// TX means local capture after a successful send call, not receipt at the OLT.
// Untrusted frames break this observer's state. The driver may still queue an
// RX frame marked mic_ok=false. Neither a gap nor a filter proves packet loss.
// ambiguous counts overlapping requests beyond the first for a key. Once
// ambiguous, responses do not contribute timing or establish a record count.
'use strict';

const fs = require('fs');
const UPLOAD = 13, NEXT = 14, RESET = 15, PERIOD_MS = 250;
// Emit at most one ordinary Next row per 64 requests, plus a partial row
// at each reset, new upload, discontinuity or end of capture.
let interrupted = false;
let stats = {
	snapshots: 0, frames: 0, missed: 0, breaks: 0, bad_frames: 0, bad_mic: 0,
	reset_rx: 0, upload_rx: 0, next_rx: 0, paired: 0, rx_only: 0, tx_only: 0,
	ambiguous: 0, ambiguous_tx: 0
};
let base = null, last_ns = null, total = null;
let pending = {}, recent = {}, want = null, expected = null, batch = null;

function emit(row) {
	// Compare with /proc/uptime even when the initial snapshot was empty
	// or a new capture window was started after a counter reset.
	if (base !== null && (row.ms !== null || row.from_ms !== null))
		row.origin_ms = int(base / 1000000);
	print(row, '\n');
	fs.stdout.flush();
}

function uint(n, max) {
	return type(n) == 'int' && n >= 0 && n <= max;
}

function finish_batch() {
	if (batch)
		emit(batch);
	batch = null;
}

function discard_requests() {
	for (let k in keys(pending))
		stats.rx_only += pending[k].left;
	pending = {};
}

function boundary(reason, missed) {
	finish_batch();
	discard_requests();
	recent = {};
	want = expected = null;
	stats.breaks++;
	stats.missed += missed;
	emit({ event: reason, missed });
}

function be16(hex, pos) {
	return int(substr(hex, 2 * pos, 4), 16);
}

// Only ONU Data 2/0. Validate metadata against the PDU before using any
// fields. The capture has no CRC/MIC trailer and at most 64 bytes of hex.
function decode(f) {
	const tx = f.dir === 'TX';
	const ext = f.dev_id === '0x0b';
	const op = f.action;
	if (!uint(f.tci, 65535) || (!tx && f.dir !== 'RX') || f.ak !== tx ||
	    (!ext && f.dev_id !== '0x0a') || !uint(f.len, 1980) ||
	    type(f.hex) != 'string' || type(f.mic_ok) != 'bool')
		return null;

	const redacted = substr(f.hex, -14) == '***REDACTED***';
	const h = redacted ? substr(f.hex, 0, length(f.hex) - 14) : f.hex;
	if (redacted) {
		if (!tx || op != NEXT || length(h) < (ext ? 36 : 28) ||
		    length(h) >= 2 * min(f.len, 64))
			return null;
	}
	else if (length(h) != 2 * min(f.len, 64))
		return null;

	if (!match(h, /^[0-9a-fA-F]+$/) || length(h) % 2 || length(h) < 20 ||
	    be16(h, 0) != f.tci || be16(h, 4) != 2 || be16(h, 6) != 0 ||
	    be16(h, 2) != (op + (tx ? 32 : 64)) * 256 + (ext ? 11 : 10))
		return null;

	const size = ext ? be16(h, 8) : 32;
	if (f.len != (ext ? 10 + size : 44))
		return null;
	const word = (!tx && op == NEXT) || (tx && op == UPLOAD);
	if ((word && size < 2) || (tx && op == RESET && size < 1))
		return null;

	// A Next response starts with ME data, never a sequence number.
	return { tx, ext, op, tci: f.tci, ns: f.mono_ns,
	         value: word ? be16(h, ext ? 10 : 8) : null };
}

function observe(f) {
	// A contradictory header or malformed metadata must not let an omitted
	// Reset leave a stale transaction or an old Upload count in effect.
	const mib = f.class_id === 2 && f.entity_id === 0 &&
	            uint(f.action, RESET) && f.action >= UPLOAD;
	if (!mib && (type(f.hex) != 'string' ||
	             !match(f.hex, /^[0-9a-fA-F]{4}[24][d-fD-F]0[aAbB]00020000/)))
		return;
	const p = mib ? decode(f) : null;
	if (!p || !f.mic_ok) {
		const reason = p ? 'bad_mic' : 'bad_frames';
		stats[reason]++;
		boundary(p ? 'untrusted_mic' : 'untrusted_frame', 0);
		return;
	}

	const ms = int((p.ns - base) / 1000000);
	const key = sprintf('%d/%d/%d', p.tci, p.op, p.ext ? 1 : 0);
	const tci = sprintf('0x%04x', p.tci);
	const op = p.op == RESET ? 'reset' : p.op == UPLOAD ? 'upload' : 'next';

	if (!p.tx) {
		const prior = pending[key];
		if (prior !== null) {
			stats.ambiguous++;
			delete pending[key];
		}
		else if (length(keys(pending)) >= 32)
			boundary('pending_limit', 0);
		if (p.op != NEXT) {
			finish_batch();
			discard_requests();
		}
		// After overlapping RX, neither the first nor a later TX can be
		// assigned a unique round trip. Keep only the outstanding count.
		const ambiguous = prior !== null;
		pending[key] = ambiguous ? { ambiguous, left: prior.left + 1 }
		                         : { ns: p.ns, seq: p.value, left: 1 };
		stats[op + '_rx']++;
		if (p.op != NEXT) {
			// Match repeats by action, device format and TCI. A repeated
			// identifier does not establish that this was a retransmission.
			const prev = recent[key];
			if (length(keys(recent)) >= 32)
				recent = {};
			recent[key] = p.ns;
			emit({ event: op + '_rx', ms, tci, extended: p.ext, ambiguous,
			       same_tci_ms: prev === null ? null : int((p.ns - prev) / 1000000) });
			want = expected = null;
			return;
		}
		if (!batch)
			batch = { event: 'next', from_ms: ms, first: p.value, requests: 0,
			          repeated: 0, skipped: 0, outside: 0, responses: 0,
			          ambiguous: 0, ambiguous_tx: 0 };
		batch.requests++;
		if (ambiguous)
			batch.ambiguous++;
		batch.last = p.value;
		batch.to_ms = ms;
		if (expected !== null && p.value != expected) {
			if (p.value < expected)
				batch.repeated++;
			else
				batch.skipped++;
			batch.irregular_tci = tci;
			batch.irregular_seq = p.value;
		}
		if (want !== null && p.value >= want)
			batch.outside++;
		expected = p.value + 1;
		return;
	}

	const start = pending[key];
	if (start === null) {
		stats.tx_only++;
		return;
	}
	start.left--;
	if (!start.left)
		delete pending[key];
	if (start.ambiguous)
		stats.ambiguous_tx++;
	else
		stats.paired++;
	const us = start.ambiguous ? null : int((p.ns - start.ns) / 1000);
	if (p.op == NEXT) {
		if (start.ambiguous)
			batch.ambiguous_tx++;
		else {
			batch.responses++;
			if (batch.max_us === null || us > batch.max_us) {
				batch.max_us = us;
				batch.slowest_tci = tci;
				batch.slowest_seq = start.seq;
			}
		}
		if (batch.requests >= 64 && !length(keys(pending)))
			finish_batch();
		return;
	}
	if (start.ambiguous) {
		emit({ event: op + '_tx', ms, tci, ambiguous: true });
		return;
	}
	if (p.op == UPLOAD) {
		want = p.value;
		expected = 0;
	}
	emit({ event: op + '_tx', ms, tci, rx_tx_us: us, records: p.value });
}

function snapshot(line) {
	const s = json(line);
	if (type(s) != 'object' || !uint(s.total_captured, 4294967295) ||
	    !uint(s.count, 32) || type(s.frames) != 'array' || length(s.frames) != s.count)
		die('snapshot');
	const count = s.count;
	const frames = s.frames;
	let ns = null;
	for (let f in frames) {
		if (type(f) != 'object' || !uint(f.mono_ns, 9223372036854775807) ||
		    (ns !== null && f.mono_ns < ns))
			die('timestamp');
		ns = f.mono_ns;
	}

	// GET_OMCI_CAP returns oldest first. Count all frames, including OAM and
	// unrelated MEs, before filtering. The counter is a wrapping uint32.
	let fresh = count;
	if (total === null)
		emit({ event: 'initial', retained: count });
	else {
		let delta = (s.total_captured - total + 4294967296) % 4294967296;
		if (delta > 2147483647 ||
		    (delta < count && last_ns !== null && frames[count - delta - 1].mono_ns != last_ns) ||
		    (ns !== null && last_ns !== null && ns < last_ns)) {
			boundary('counter_reset', 0);
			base = last_ns = null;
		}
		else if (delta > count)
			boundary('ring_gap', delta - count);
		else
			fresh = delta;
	}
	total = s.total_captured;
	stats.snapshots++;
	stats.frames += fresh;
	for (let i = count - fresh; i < count; i++) {
		const f = frames[i];
		if (base === null)
			base = f.mono_ns;
		last_ns = f.mono_ns;
		observe(f);
	}
}

function millis() {
	const t = clock(true);
	return t[0] * 1000 + int(t[1] / 1000000);
}

function watch() {
	if (length(ARGV) == 1 && ARGV[0] == '--stdin') {
		let line;
		while (!interrupted && (line = fs.stdin.read('line')) !== null)
			snapshot(line);
		return;
	}
	const arg = ARGV[0] ?? '60';
	const seconds = int(arg, 10);
	if (length(ARGV) > 1 || !uint(seconds, 1800) || seconds < 1 || sprintf('%d', seconds) !== arg)
		die('duration');

	const end = millis() + seconds * 1000;
	let due = millis();
	while (!interrupted && millis() < end) {
		const p = fs.popen('zte-ponctl omci-dump --json --redact 2>/dev/null', 'r');
		if (!p)
			die('dump');
		let raw = p.read('all');
		const rc = p.close();
		if (rc != 0 || !raw)
			die('dump');
		snapshot(raw);
		due += PERIOD_MS;
		const now = millis();
		if (due <= now)
			due = now + PERIOD_MS;
		if (!interrupted && now < end)
			sleep(min(end, due) - now);
	}
}

let failed = false;
try {
	signal('INT', () => { interrupted = true; });
	signal('TERM', () => { interrupted = true; });
	watch();
	if (!interrupted && !stats.snapshots)
		die('no snapshots');
}
catch (e) {
	// Exception text may contain JSON, a device path or an entire raw frame.
	failed = !interrupted;
}
finish_batch();
discard_requests();
emit({ event: 'summary', interrupted, failed, stats });
if (failed)
	exit(1);
