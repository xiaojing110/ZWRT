/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef ZMESH_BTM_H
#define ZMESH_BTM_H

#include "zmesh_common.h"

#include <stdio.h>
#include <string.h>

/* The IR carries a 13-byte Neighbor Report, optionally followed by the
 * three-byte Candidate Preference subelement. Validate before using the
 * string in either a control command or a JSON array. */
static inline bool zmesh_btm_candidate_valid(const char *hex)
{
	size_t n = hex ? strnlen(hex, 33U) : 0U;

	return (n == 26U || (n == 32U && memcmp(hex + 26, "0301", 4U) == 0)) &&
	       strspn(hex, "0123456789abcdefABCDEF") == n;
}

/* hostapd reads the BSSID Information word as a number (wire order LE),
 * but the optional subelements after the PHY type as verbatim hex. */
static inline zmesh_err_t zmesh_format_btm_neighbor(const char *hex, uint8_t op_override,
						    char *out, size_t cap)
{
	unsigned op, ch, phy;
	int n;

	if (!zmesh_btm_candidate_valid(hex) || !out ||
	    sscanf(hex + 20, "%2x%2x%2x", &op, &ch, &phy) != 3)
		return ZMESH_ERR_INVAL;
	n = snprintf(out, cap,
		     "neighbor=%.2s:%.2s:%.2s:%.2s:%.2s:%.2s,0x%.2s%.2s%.2s%.2s,%u,%u,%u%s%.6s",
		     hex, hex + 2, hex + 4, hex + 6, hex + 8, hex + 10,
		     hex + 18, hex + 16, hex + 14, hex + 12,
		     op_override ? op_override : op, ch, phy, hex[26] ? "," : "", hex + 26);
	return n > 0 && (size_t)n < cap ? ZMESH_OK : ZMESH_ERR_NOSPC;
}

#endif /* ZMESH_BTM_H */
