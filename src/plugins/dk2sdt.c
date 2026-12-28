/* dk2sdt.c - the DK2SDT format plugin, version 1 (vgplugin.h): Dungeon Keeper 2's sound banks (Data/Sound/Sfx/…, .sdt:
 * the effects' and the speech's MPEG audio clips). Listed only: every clip is one range of the bank. It reads no side
 * inputs.
 *
 * THE FORMAT (little-endian), as read from all 343 distinct banks of the game: the number of clips (32-bit), an offset
 * per clip (32-bit), the first right after the table; per clip at its offset a 40-byte header: its length (40), the
 * clip's data length, its name (16 bytes, NUL-ended: the file name it was made from, cut to 15 characters), and four
 * 32-bit fields (a format word, 0, the decoded length, 0); then its data (MPEG-1/2 audio frames). Each clip ends exactly
 * where the next one begins, the last at the bank's end.
 * MEMBERS: every clip named by its name (a later one of the same name gets "~2"), its range the data after its header;
 * a clip with no data is an empty member. Recognised: a table that fits, the first clip right after it, and every
 * clip's header and data reaching exactly to the next clip (the last to the end).
 */
#include "arcnames.h"
#include "recwin.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "dk2sdt"

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}
static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int parse(const vg_reader *c, vgarc_entry **out, size_t *nout, unsigned char **names, char *err, size_t errlen)
{
    unsigned char h[4];
    if (c->size < 4 || c->size > UINT32_MAX || rd(c, 0, h, 4) != VG_OK) { seterr(err, errlen, WHO ": not a Dungeon Keeper 2 sound bank"); return VG_ERR; }
    const uint32_t n = le32(h);
    if (!n || n > VG_MAX_MEMBERS || 4ull + 4ull * n + 40ull * n > c->size) { seterr(err, errlen, WHO ": a bank of %u clips does not fit", n); return VG_ERR; }
    unsigned char *t = malloc(4u * (size_t)n), *nm = malloc(16u * (size_t)n);
    vgarc_entry *e = calloc(n, sizeof *e);
    int rc = VG_ERR;
    if (!t || !nm || !e) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    if (rd(c, 4, t, 4u * (size_t)n) != VG_OK) { seterr(err, errlen, WHO ": the table does not read"); goto done; }
    if (le32(t) != 4ull + 4ull * n) { seterr(err, errlen, WHO ": the first clip is not right after the table"); goto done; }
    for (uint32_t i = 0; i < n; ++i) {
        const uint64_t o = le32(t + 4 * (size_t)i), next = i + 1 < n ? le32(t + 4 * (size_t)i + 4) : c->size;
        unsigned char ch[24];
        if (next < o || next - o < 40 || rd(c, o, ch, 24) != VG_OK || le32(ch) != 40 || 40ull + le32(ch + 4) != next - o) {
            seterr(err, errlen, WHO ": clip %u does not reach the next one exactly", i);
            goto done;
        }
        memcpy(nm + 16 * (size_t)i, ch + 8, 16);
        size_t k = 0;
        while (k < 16 && ch[8 + k]) ++k;
        e[i].name = nm + 16 * (size_t)i;
        e[i].name_n = k;
        e[i].n = le32(ch + 4);
        e[i].at = e[i].n ? o + 40 : 0;
    }
    *out = e;
    *nout = n;
    *names = nm;
    e = NULL;
    nm = NULL;
    rc = VG_OK;
done:
    free(t);
    free(e);
    free(nm);
    return rc;
}

/* (arc-recmem, 12-23) parse's answer with the table walked through a window (recwin.h), no tables made: parse allocated
 * 60 bytes for each clip the first word says (38 MB of a 97 MB TimeSplitters file) before reading the table. */
static int sdt_recognise(const vg_reader *c)
{
    unsigned char h[8];
    if (c->size < 8 || c->size > UINT32_MAX || rd(c, 0, h, 8) != VG_OK) return 0;
    const uint32_t n = le32(h);
    if (!n || n > VG_MAX_MEMBERS || 4ull + 4ull * n + 40ull * n > c->size || le32(h + 4) != 4ull + 4ull * n) return 0;
    recwin w, wc;   /* (one window over the table, one over the clips' heads) */
    if (recwin_open(&w, c, RECWIN_DEFAULT)) return 0;
    if (recwin_open(&wc, c, 4096)) { recwin_close(&w); return 0; }
    int ok = 1;
    for (uint32_t i = 0; i < n && ok; ++i) {
        const unsigned char *x = recwin_at(&w, 4 + 4ull * i, i + 1 < n ? 8 : 4), *ch;
        if (!x) { ok = 0; break; }
        const uint64_t o = le32(x), next = i + 1 < n ? le32(x + 4) : c->size;
        if (next < o || next - o < 40 || !(ch = recwin_at(&wc, o, 24)) || le32(ch) != 40 || 40ull + le32(ch + 4) != next - o) ok = 0;
    }
    recwin_close(&w);
    recwin_close(&wc);
    return ok;
}
static int sdt_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgarc_entry *e;
    size_t n;
    unsigned char *nm;
    if (parse(c, &e, &n, &nm, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
    free(e);
    free(nm);
    return rc;
}

const vg_plugin vg_plugin_dk2sdt = {
    VG_PLUGIN_ABI, "DK2SDT", 1,
    "Dungeon Keeper 2 sound bank (.sdt): named MPEG audio clips, each a range",
    sdt_recognise, sdt_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
