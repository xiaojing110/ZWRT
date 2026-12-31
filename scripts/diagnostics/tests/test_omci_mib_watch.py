#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay synthetic --redact snapshots. No PON device or live dump needed."""
import json
from pathlib import Path
import subprocess
import sys

UCODE = sys.argv[1] if len(sys.argv) > 1 else "ucode"
HERE = Path(__file__).resolve().parent
TOOL = HERE / "omci-mib-watch.uc"
if not TOOL.is_file():
    TOOL = HERE.parent / TOOL.name
SECRET = "synthetic-private-marker"
ORIGIN = 987654321123000
UPLOAD, NEXT, RESET = 13, 14, 15


def frame(ms, op=RESET, tci=1, *, tx=False, ext=False, data=b"", redact=False,
          cls=2, instance=0):
    """Dump entries contain a PDU without the 4-byte wire trailer."""
    mt = (32 if tx else 64) | op
    dev = 11 if ext else 10
    header = (word(tci) + bytes([mt, dev]) + word(cls) + word(instance))
    pdu = header + (word(len(data)) + data if ext else data.ljust(32, b"\0") + word(0) + word(40))
    raw = pdu[:64].hex()
    if redact:
        assert tx and op == NEXT
        raw = raw[:36 if ext else 28] + "***REDACTED***"
    return dict(mono_ns=ORIGIN + ms * 1_000_000, dir="TX" if tx else "RX",
                len=len(pdu), mic_ok=True, tci=tci, dev_id=f"0x{dev:02x}", class_id=cls,
                entity_id=instance, action=op, me_name=SECRET, action_name=SECRET,
                ak=tx, hex=raw)


def word(n):
    return n.to_bytes(2, "big")


def snap(frames, total=None):
    return dict(count=min(len(frames), 32), frames=frames[-32:],
                total_captured=len(frames) if total is None else total)


def run(*snapshots, bad=False, args=("--stdin",)):
    text = "".join((s if isinstance(s, str) else json.dumps(s)) + "\n" for s in snapshots)
    cp = subprocess.run([UCODE, str(TOOL), *args], text=True, input=text,
                        capture_output=True, timeout=20)
    # Only synthetic fixtures are passed to the child. Do not echo failing input.
    assert SECRET not in cp.stdout + cp.stderr and SECRET.encode().hex() not in cp.stdout
    assert "REDACTED" not in cp.stdout and "mono_ns" not in cp.stdout
    assert not cp.stderr, "diagnostic emitted stderr"
    assert cp.returncode == int(bad), (cp.returncode, cp.stdout[:160])
    events = [json.loads(line) for line in cp.stdout.splitlines()]
    assert events[-1]["event"] == "summary" and events[-1]["failed"] == bad
    return events[:-1], events[-1]["stats"]


def rows(events, kind):
    return [e for e in events if e["event"] == kind]


def normal_upload(ext):
    # Upload Next TX starts with ME metadata, not the requested sequence.
    metadata = word(256) + word(0) + word(0x20)
    payload = (word(4) if ext else b"") + metadata + b"test"
    stream = [
        frame(0, RESET, 0x2320, ext=ext),
        frame(2, RESET, 0x2320, ext=ext, tx=True, data=b"\0"),
        frame(4000, RESET, 0x2320, ext=ext),
        frame(4001, RESET, 0x2320, ext=ext, tx=True, data=b"\0"),
        frame(4010, UPLOAD, 0x8001, ext=ext),
        frame(4011, UPLOAD, 0x8001, ext=ext, tx=True, data=word(2)),
        frame(4012, NEXT, 5, ext=ext, data=word(0)),
        frame(4013, NEXT, 6, ext=ext, data=word(1)),
        frame(4014, NEXT, 6, ext=ext, tx=True, data=payload, redact=True),
        frame(4018, NEXT, 5, ext=ext, tx=True, data=payload, redact=True),
    ]
    ev, st = run(snap(stream[:3]), snap(stream[:3]), snap(stream[:7]), snap(stream))
    assert st["frames"] == 10 and st["paired"] == 5 and st["bad_frames"] == 0
    assert st["rx_only"] == st["tx_only"] == st["bad_mic"] == 0
    assert [x["same_tci_ms"] for x in rows(ev, "reset_rx")] == [None, 4000]
    assert rows(ev, "reset_tx")[0]["rx_tx_us"] == 2000
    timed = [e for e in ev if "ms" in e or "from_ms" in e]
    assert timed and all(e["origin_ms"] == ORIGIN // 1_000_000 for e in timed)
    assert rows(ev, "reset_rx")[1]["origin_ms"] + rows(ev, "reset_rx")[1]["ms"] == ORIGIN // 1_000_000 + 4000
    assert rows(ev, "upload_tx")[0]["records"] == 2
    step, = rows(ev, "next")
    assert step["first"] == 0 and step["last"] == 1
    assert step["requests"] == step["responses"] == 2
    assert step["max_us"] == 6000 and step["slowest_seq"] == 0
    assert step["slowest_tci"] == "0x0005" and step["outside"] == step["skipped"] == 0


def boundaries():
    stream = [frame(0, UPLOAD), frame(1, UPLOAD, tx=True, data=word(3))]
    for i, seq in enumerate([0, 1, 1, 3, 65535]):
        stream += [frame(2 + 2 * i, NEXT, i, data=word(seq)),
                   frame(3 + 2 * i, NEXT, i, tx=True)]
    stream += [frame(20, RESET, 2), frame(21, RESET, 2), frame(23, RESET, 2, tx=True),
               frame(24, UPLOAD, 3), frame(25, UPLOAD, 3, tx=True, ext=True, data=word(1))]
    ev, st = run(snap(stream))
    step, = rows(ev, "next")
    assert step["outside"] == step["skipped"] == 2 and step["repeated"] == 1
    assert step["irregular_seq"] == 65535
    reply, = rows(ev, "reset_tx")
    assert reply["ambiguous"] and "rx_tx_us" not in reply
    assert st["ambiguous"] == st["ambiguous_tx"] == 1
    assert st["rx_only"] == 2 and st["tx_only"] == 1


def filtering():
    unrelated = frame(0, op=9, cls=256, data=SECRET.encode())
    oam = dict(mono_ns=ORIGIN, dir="RX", len=64, summary=SECRET, hex=SECRET.encode().hex())
    short = frame(1, NEXT, ext=True, data=b"\0")
    mismatch = dict(frame(2, RESET), tci=2)
    trunc = dict(frame(3, NEXT), hex="00014e0a00020000")
    lying = dict(frame(4, NEXT, ext=True, data=word(3)), len=11)
    bad_ack = dict(frame(5, NEXT, tx=True), ak=False)
    bad_mic = dict(frame(6, RESET), mic_ok=False)
    stream = [unrelated, oam, frame(0, op=11), frame(0, op=12),
              frame(0, cls=256), frame(0, instance=1), short, mismatch, trunc,
              lying, bad_ack, bad_mic, frame(7, tx=True)]
    ev, st = run(snap(stream))
    assert len(ev) == 7 and st["bad_frames"] == 5 and st["bad_mic"] == 1
    assert len(rows(ev, "untrusted_frame")) == 5 and len(rows(ev, "untrusted_mic")) == 1
    assert st["paired"] == st["reset_rx"] == 0 and st["tx_only"] == 1


def untrusted():
    # Filtering is a boundary in the report. It says nothing about whether the
    # daemon received the frame. Do not carry over TCI, count, or sequence state.
    for bad in [
        dict(frame(5), mic_ok=False),
        dict(frame(5, UPLOAD), mic_ok=False),
        dict(frame(5, NEXT, data=word(1)), mic_ok=False),
        dict(frame(5), hex="0001"),
        dict(frame(5), action=9),
        dict(frame(5, UPLOAD), class_id=256),
        dict(frame(5, NEXT, ext=True, data=word(1)), len=10),
    ]:
        stream = [
            frame(0, RESET), frame(1, RESET, tx=True),
            frame(2, UPLOAD), frame(3, UPLOAD, tx=True, data=word(2)),
            frame(4, NEXT, 8, data=word(0)), bad, frame(6, NEXT, 8, tx=True),
            frame(7, NEXT, 9, data=word(7)), frame(8, NEXT, 9, tx=True),
            frame(9, RESET),
        ]
        ev, st = run(snap(stream[:5]), snap(stream))
        assert st["rx_only"] == 2 and st["tx_only"] == 1 and st["paired"] == 3
        assert st["breaks"] == 1 and st["missed"] == 0
        assert st["bad_mic"] + st["bad_frames"] == 1
        old, new = rows(ev, "next")
        assert old["responses"] == 0 and "max_us" not in old
        assert new["responses"] == 1 and new["outside"] == new["skipped"] == 0
        assert rows(ev, "reset_rx")[-1]["same_tci_ms"] is None


def ambiguous():
    # Two in-flight requests leave both replies ambiguous. Once both
    # responses arrive, reuse of a completed TCI can again be timed.
    for op in (RESET, UPLOAD, NEXT):
        stream = [
            frame(20, op, data=word(0)), frame(21, op, data=word(0)),
            frame(23, op, tx=True, data=word(42)), frame(25, op, tx=True, data=word(43)),
            frame(26, op, data=word(1)), frame(27, op, tx=True, data=word(2)),
        ]
        ev, st = run(snap(stream[:2]), snap(stream[:3]), snap(stream))
        assert st["ambiguous"] == 1 and st["ambiguous_tx"] == 2
        assert st["paired"] == 1 and st["rx_only"] == st["tx_only"] == 0
        if op == NEXT:
            b, = rows(ev, "next")
            assert b["ambiguous"] == 1 and b["ambiguous_tx"] == 2 and b["responses"] == 1
            assert b["max_us"] == 1000 and b["slowest_seq"] == 1
            partial, _ = run(snap(stream[:4]))
            b, = rows(partial, "next")
            assert not {"max_us", "slowest_seq", "slowest_tci"}.intersection(b)
        else:
            name = "reset" if op == RESET else "upload"
            tx = rows(ev, name + "_tx")
            for e in tx[:2]:
                assert e["ambiguous"] and "rx_tx_us" not in e and "records" not in e
            assert tx[2]["rx_tx_us"] == 1000
            assert [x["same_tci_ms"] for x in rows(ev, name + "_rx")] == [None, 1, 5]

    # A response with an ambiguous record count cannot set the Next range.
    ev, _ = run(snap([frame(0, UPLOAD), frame(1, UPLOAD),
                      frame(2, UPLOAD, tx=True, data=word(1)),
                      frame(3, NEXT, data=word(9))]))
    assert rows(ev, "next")[0]["outside"] == rows(ev, "next")[0]["skipped"] == 0


def ring():
    # A uint32 wrap need not lose frames. Identical samples add nothing.
    a = [frame(0, RESET)]
    b = a + [frame(1, RESET, tx=True), frame(2, NEXT, data=word(0))]
    c = [frame(10 + i, 9) for i in range(31)] + [frame(41, NEXT, tx=True)]
    ev, st = run(snap(a, 0xfffffffe), snap(b, 0), snap(b, 0), snap(c, 37),
                 snap([frame(0)], 1))
    assert st["frames"] == 36 and st["breaks"] == 2 and st["missed"] == 5
    assert st["rx_only"] == 2 and st["tx_only"] == 1 and st["paired"] == 1
    assert len(rows(ev, "counter_reset")) == len(rows(ev, "ring_gap")) == 1
    stream, snapshots = [], []
    for i in range(150):
        stream += [frame(2 * i, NEXT, i, data=word(i)), frame(2 * i + 1, NEXT, i, tx=True)]
        if len(stream) % 20 == 0:
            snapshots.append(snap(stream))
    ev, st = run(*snapshots)
    assert st["paired"] == st["next_rx"] == 150 and st["missed"] == 0
    assert len(rows(ev, "next")) == 3


def main():
    normal_upload(False)
    normal_upload(True)
    boundaries()
    filtering()
    untrusted()
    ambiguous()
    ring()
    run("{bad-" + SECRET, bad=True)
    run(dict(count=33, frames=[], total_captured=33), bad=True)
    run(snap([frame(3), frame(2)]), bad=True)
    run(snap([frame(0)], -1), bad=True)
    run(bad=True)
    for invalid in ["0", "1801", "-1", "3x", SECRET]:
        run(bad=True, args=(invalid,))
    _, st = run(snap([]))
    assert st["snapshots"] == 1 and st["frames"] == 0
    print("PASS OMCI MIB watcher replay, privacy, malformed input, ring loss and wrap")


if __name__ == "__main__":
    main()
