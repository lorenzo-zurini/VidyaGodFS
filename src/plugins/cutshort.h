/* cutshort.h - the one message a plugin refuses a container CUT SHORT with (arc-cutshort, 28 December): a file whose
 * head is the format's own but which ends before the format says it does (shared-mime-info's test samples, cut to their
 * first 131,072 bytes). RAR 8, CAB 9 and ZIP 7 recognise such a file and refuse it in list and decode with exactly
 *
 *     cut short: the format says N bytes, the file has M
 *
 * N and M decimal byte counts (N what the format states, or the least it can be; M the container's size), and nothing
 * before or after it, so a host can match it: the builder's `unreadable` rows match VG_CUT_SHORT, the fixed part. The
 * host may put the plugin's name before it ("RAR: cut short: ..."); that is the host's, not the plugin's. */
#ifndef VG_CUTSHORT_H
#define VG_CUTSHORT_H

#include <stdint.h>
#include <stdio.h>

#define VG_CUT_SHORT "cut short: the format says "

static inline void vg_cut_short(char *err, size_t errlen, uint64_t says, uint64_t has)
{
    if (err && errlen)
        snprintf(err, errlen, VG_CUT_SHORT "%llu bytes, the file has %llu", (unsigned long long)says, (unsigned long long)has);
}

#endif
