/* scuas.c - the SCUAS format plugin, version 1 (vgplugin.h): Splinter Cell: Double Agent's (Xbox) sound packages
 * (adv/Packages/Sounds/<map>.uas: 8 files, 197 MB, 3,040 sounds). Not Unreal packages despite the name (no 0x9E2A83C1
 * tag): Ubisoft's own sound tables with the sounds as whole RIFF WAVE files. A listed-only format: every sound is one
 * range of the package, so list gives VG_IN_CONTAINER extents and there is no decode, no encoder and no record. It reads
 * no side inputs.
 *
 * THE FORMAT (little-endian; read from the 8 real packages, no published description). A table (a count, then records
 * of the sound banks and the sounds: a name such as "SVS_Ship_ADeck" + 0xA7 + "(1621319)", engine pointers, and each
 * sound's start, data start and end), then RIFF WAVE files back to back (Xbox ADPCM, format 0x69), then in most packages
 * a second table of 30,168 bytes (the shared sounds' records) and more RIFF WAVE files to the end. The tables are not
 * read: the sounds are found by their own RIFF headers, one after the other (a RIFF's size field and 8 bytes give where
 * the next one is), and a stretch that is not a RIFF (a table) is skipped to the next "RIFF" that has "WAVE" after it.
 *
 * MEMBERS: every RIFF WAVE file by its place, "0000.wav", "0001.wav", ... (more digits past 9999). The tables stay in the
 * container.
 *
 * Recognised: a count of 1 to 4,096 at 0, a RIFF WAVE file within the first 64 KiB, at least 2 of them, every stretch
 * between them (and before the first) under 64 KiB, the last file ending exactly at the package's end. A loose test for
 * other files' first bytes alone: the converter gives SCUAS the .uas files of Ubisoft's Xbox games only.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "scuas"
#define UA_GAP 65536u
#define UA_MAX (1u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, WHO ": ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* the first "RIFF....WAVE" at or after `from`, within UA_GAP bytes: its offset, or UINT64_MAX */
static uint64_t next_riff(const vg_reader *c, uint64_t from)
{
    static const size_t W = UA_GAP + 12;
    if (from >= c->size) return UINT64_MAX;
    const size_t n = c->size - from < W ? (size_t)(c->size - from) : W;
    unsigned char *b = malloc(n);
    uint64_t r = UINT64_MAX;
    if (!b || c->read(c->ctx, from, b, n) != VG_OK) { free(b); return UINT64_MAX; }
    for (size_t i = 0; i + 12 <= n && i <= UA_GAP; ++i)
        if (b[i] == 'R' && !memcmp(b + i, "RIFF", 4) && !memcmp(b + i + 8, "WAVE", 4)) { r = from + i; break; }
    free(b);
    return r;
}

static int walk(const vg_reader *c, vgarc_entry **out, uint32_t *nout, char *err, size_t errlen)
{
    unsigned char h[12];
    *out = NULL;
    if (c->size < 64 || c->read(c->ctx, 0, h, 4) != VG_OK || le32(h) == 0 || le32(h) > 4096) { seterr(err, errlen, "not a sound package (a count of sound banks at 0)"); return VG_ERR; }
    size_t cap = 256, n = 0;
    vgarc_entry *e = malloc(cap * sizeof *e);
    if (!e) { seterr(err, errlen, "out of memory"); return VG_ERR; }
    uint64_t at = next_riff(c, 0);
    if (at == UINT64_MAX) { seterr(err, errlen, "no RIFF WAVE file in the first 64 KiB"); goto bad; }
    while (at < c->size) {
        if (c->size - at < 12 || c->read(c->ctx, at, h, 12) != VG_OK || memcmp(h, "RIFF", 4) != 0 || memcmp(h + 8, "WAVE", 4) != 0) {
            const uint64_t q = next_riff(c, at);
            if (q == UINT64_MAX) { seterr(err, errlen, "%llu bytes at %llu are neither a RIFF WAVE file nor a table before one", (unsigned long long)(c->size - at), (unsigned long long)at); goto bad; }
            at = q;
            continue;
        }
        const uint64_t len = 8 + (uint64_t)le32(h + 4);
        if (len > c->size - at) { seterr(err, errlen, "the RIFF file at %llu runs past the end", (unsigned long long)at); goto bad; }
        if (n == cap) {
            if (cap >= UA_MAX) { seterr(err, errlen, "more than %u sounds", UA_MAX); goto bad; }
            cap *= 2;
            vgarc_entry *q = realloc(e, cap * sizeof *e);
            if (!q) { seterr(err, errlen, "out of memory"); goto bad; }
            e = q;
        }
        memset(&e[n], 0, sizeof e[n]);
        e[n].at = at; e[n].n = len;
        ++n;
        at += len;
    }
    if (n < 2) { seterr(err, errlen, "one sound alone"); goto bad; }
    *out = e; *nout = (uint32_t)n;
    return VG_OK;
bad:
    free(e);
    return VG_ERR;
}

static int ua_recognise(const vg_reader *c)
{
    vgarc_entry *e;
    uint32_t n;
    if (walk(c, &e, &n, NULL, 0) != VG_OK) return 0;
    free(e);
    return 1;
}

static int ua_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgarc_entry *e;
    uint32_t n;
    if (walk(c, &e, &n, err, errlen) != VG_OK) return VG_ERR;
    char *names = malloc((size_t)n * 16);
    int rc = VG_ERR;
    if (!names) { seterr(err, errlen, "out of memory"); goto done; }
    unsigned w = 4;
    for (uint32_t k = n - 1; k >= 10000; k /= 10) ++w;
    for (uint32_t i = 0; i < n; ++i) {
        char *nm = names + 16 * (size_t)i;
        e[i].name = (const unsigned char *)nm;
        e[i].name_n = (size_t)snprintf(nm, 16, "%0*u.wav", (int)w, i);
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
done:
    free(names);
    free(e);
    return rc;
}

const vg_plugin vg_plugin_scuas = {
    VG_PLUGIN_ABI,
    "SCUAS",
    1,
    "Splinter Cell: Double Agent (Xbox) sound package (.uas: Ubisoft sound tables and RIFF WAVE files back to back), listed",
    ua_recognise,
    ua_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
