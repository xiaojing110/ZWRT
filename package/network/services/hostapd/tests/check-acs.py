"""Validate isolated hostapd ACS behavior from the test-acs.c output."""
from pathlib import Path
import math
import sys

# Channel, scan-result lookups, expected factor on channel one (if measured).
expected = {
    "primary_80_all": (40, 0, 0),
    "primary_80_list": (40, 0, 0),
    "primary_40_all": (1, 1, 0),
    "primary_40_list": (0, 1, 0),
    "single_completion": (1, 1, 0),
    "layout_80_width_limited": (40, 1, 1),
    "list_only_invalid_allowed": (36, 1, 1),
    "normal": (36, 0, .3),
    "no_noise": (36, 0, .3),
    "rx_only": (36, 0, .3),
    "rx_tx": (40, 0, 1/3),
    "valid_idle": (36, 0, 1e-19),
    "zero_time": (40, 0, 0),
    "missing_time": (40, 0, 0),
    "missing_busy_rx": (40, 0, 0),
    "tx_eq_time": (40, 0, 0),
    "tx_gt_time": (40, 0, 0),
    "mixed": (40, 0, .6),
    "all_unusable": (40, 1, 1),
    "all_unusable_any_mode": (40, 1, 1),
    "all_unusable_no_bss_results": (0, 1, 0),
    "tx_gt_busy": (40, 0, 0),
    "busy_gt_time": (40, 0, 0),
    "busy_eq_time": (40, 0, 1),
    "rx_gt_window": (40, 0, 0),
    "rx_eq_window": (40, 0, 1),
    "busy_preferred": (36, 0, .3),
    "mixed_invalid_busy": (36, 0, .2),
    "segment_chanlist": (100, 0, .1),
    "segment_freqlist": (100, 0, .1),
    "segment_eht": (100, 0, .8),
    "valid_tx": (36, 0, 1/6),
    "layout_20_normal": (1, 0, .25),
    "layout_20_empty": (6, 0, 0),
    "layout_80_normal": (36, 0, .25),
    "layout_80_empty": (100, 0, 0),
    "layout_80_partial": (100, 0, 0),
    "layout_160_normal": (36, 0, .25),
    "layout_160_empty": (100, 0, 0),
    "layout_160_partial": (100, 0, 0),
    "after_bss_fallback": (36, 1, .1),
}
# The auxiliary field normally contains the survey noise floor. For the
# repeated and EHT trials it captures stale BSS state and the puncture bitmap.
expected_aux = {"after_bss_fallback": 0, "segment_eht": 1 << 1}
# A successful HT40 completion and the chosen secondary offset.
for mode in ("any", "a"):
    for pos, primary, secondary in (("upper", 40, -1), ("lower", 36, 1)):
        name = f"ht40_5g_{pos}_{mode}"
        expected[name] = (primary, 0, 1)
        expected_aux[name] = secondary
failed = set()
seen = set()
for line in Path(sys.argv[1]).read_text().splitlines():
    name, ch, scans, first, second, aux = line.split()
    if name in seen or name not in expected:
        sys.exit(f"Unexpected scenario {name}")
    seen.add(name)
    want_ch, want_scans, want_score = expected[name]
    if (int(ch) != want_ch or int(scans) != want_scans
            or not math.isclose(float(first), want_score, rel_tol=3e-5)
            or not math.isfinite(float(second)) or float(second) < 0
            or int(aux) != expected_aux.get(name, -95)):
        print("FAIL", line)
        failed.add(name)
failed.update(set(expected) - seen)
print(f"{len(expected) - len(failed)}/{len(expected)} ACS checks passed")
sys.exit(int(bool(failed)))
