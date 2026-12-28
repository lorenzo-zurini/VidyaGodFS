/* sap.c - the SAP format plugin, version 1 (vgplugin.h): Resident Evil 2's PC sound archives (Common/Sound/<group>/<name>.sap,
 * Pl0 and Pl1 Voice/stage<n>/v<nnn>.sap: 1,047 files in the PC release). It is a listed-only format: every sound is one range of
 * the archive, so list gives VG_IN_CONTAINER extents and there is no decode, no encoder and no record. It reads no side
 * inputs.
 *
 * THE FORMAT (read from all 1,047 real files; no published description). An 8-byte header (two 32-bit words the game
 * reads, 01 00 00 00 ..., FF 3F FF 00 ...: not interpreted, it stays in the archive), then whole RIFF WAVE files back to
 * back to the archive's exact end, each its "RIFF", its 32-bit size and that many bytes (0 to 28 sounds an archive: 747
 * hold one, 16 hold none and are only the header). The census's preflight had taken them for plain data (low entropy, no
 * known structure: the header hides the first RIFF); the audit of 12-22 found the sounds inside.
 *
 * MEMBERS: every sound by its place, "0000.wav", "0001.wav", ... (one path part), its bytes the whole RIFF file (so a
 * sound is found by its CID wherever else it lies loose).
 *
 * RECORD: none (listed only; layout SAP/1 names this listing, which never changes within this version).
 *
 * Recognised: at least 20 bytes, "RIFF" at 8 and "WAVE" at 16, and RIFF files that walk exactly to the end (each
 * "RIFF" ... "WAVE", at most VG_MAX_MEMBERS of them). An archive of the header alone holds nothing and is not this
 * plugin's.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SAP_HEAD 8u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "sap: ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* the sounds' ranges (at, n), walked from the header to the end: their count, or -1 when the walk does not reach the
 * archive's exact end (why in err) */
static long walk(const vg_reader *c, vgarc_entry *e, size_t cap, char *err, size_t errlen)
{
    if (c->size < SAP_HEAD + 12) { seterr(err, errlen, "too small for a header and one sound"); return -1; }
    uint64_t at = SAP_HEAD;
    long k = 0;
    while (at < c->size) {
        unsigned char h[12];
        if (c->size - at < 12 || c->read(c->ctx, at, h, 12) != VG_OK) { seterr(err, errlen, "bytes at %llu that are no whole RIFF file", (unsigned long long)at); return -1; }
        if (memcmp(h, "RIFF", 4) != 0 || memcmp(h + 8, "WAVE", 4) != 0) { seterr(err, errlen, "no RIFF WAVE file at %llu", (unsigned long long)at); return -1; }
        const uint64_t n = 8ull + rd32(h + 4);
        if (n > c->size - at) { seterr(err, errlen, "sound %ld at %llu runs past the archive's end", k, (unsigned long long)at); return -1; }
        if ((size_t)k >= VG_MAX_MEMBERS) { seterr(err, errlen, "more than %u sounds", VG_MAX_MEMBERS); return -1; }
        if (e && (size_t)k < cap) { e[k].at = at; e[k].n = n; }
        ++k;
        at += n;
    }
    return k;
}

static int sap_recognise(const vg_reader *c)
{
    unsigned char h[20];
    if (c->size < SAP_HEAD + 12 || c->read(c->ctx, 0, h, 20) != VG_OK) return 0;
    if (memcmp(h + 8, "RIFF", 4) != 0 || memcmp(h + 16, "WAVE", 4) != 0) return 0;
    return walk(c, NULL, 0, NULL, 0) > 0;
}

static int sap_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    const long n = walk(c, NULL, 0, err, errlen);
    if (n <= 0) { if (n == 0) seterr(err, errlen, "no sound"); return VG_ERR; }
    vgarc_entry *e = calloc((size_t)n, sizeof *e);
    char *names = malloc((size_t)n * 16);
    int rc = VG_ERR;
    if (!e || !names) { seterr(err, errlen, "out of memory"); goto done; }
    if (walk(c, e, (size_t)n, err, errlen) != n) goto done;
    for (long i = 0; i < n; ++i) {
        char *nm = names + 16 * i;
        int w = snprintf(nm, 16, "%04ld.wav", i);
        e[i].name = (const unsigned char *)nm;
        e[i].name_n = (size_t)w;
    }
    rc = vgarc_emit(e, (size_t)n, VGARC_FLAT, VG_IN_CONTAINER, "sap", fn, user, err, errlen);
done:
    free(names);
    free(e);
    return rc;
}

const vg_plugin vg_plugin_sap = {
    VG_PLUGIN_ABI,
    "SAP",
    1,
    "Resident Evil 2 (PC) sound archive (.sap): an 8-byte header, then whole RIFF WAVE files back to back, listed",
    sap_recognise,
    sap_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
