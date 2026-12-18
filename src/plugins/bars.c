/* bars.c - the BARS format plugin, version 1 (listed only): Nintendo's audio resource sets (Breath of the Wild on Wii U
 * and Switch, Tears of the Kingdom, other games of their sound library). Each sound is a metadata block (AMTA) and its
 * audio (BWAV on Switch, FWAV or FSTP on Wii U), listed as ranges of the file: read in place, nothing decoded, so a
 * sound can be replaced alone. It reads no side inputs.
 *
 * THE FORMAT. A header: "BARS", the file's size, a byte order mark (FF FE: little-endian, Switch; FE FF: big-endian, Wii
 * U), a version (1.01, 1.02), the number of sounds; then that many CRC-32s of the sounds' names (sorted); then, per
 * sound, the offset of its AMTA block and of its audio (FFFFFFFF: none). An AMTA block begins "AMTA", the byte order
 * mark, its version and its size; its strings hold the sound's name.
 *
 * MEMBERS: per sound "<name>.amta" (the AMTA block, its stated size) and "<name>.<audio>" (bwav, bfwav, bfstp or bin by
 * the audio's magic): from its offset to the next place any block of the file begins, or the file's end. A sound's name is
 * the string in its AMTA block whose CRC-32 is the sound's entry in the table (so no AMTA version's layout is assumed);
 * none: its hash in hex. Two sounds sharing one audio list it twice. Refused: an offset or a block past the file's end,
 * more sounds than the file could hold.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define BARS_MAX 65536u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t u32(const unsigned char *p, int be) { return be ? (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3] : (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0]; }
static unsigned u16(const unsigned char *p, int be) { return be ? (unsigned)p[0] << 8 | p[1] : (unsigned)p[1] << 8 | p[0]; }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

static int bars_recognise(const vg_reader *c)
{
    unsigned char h[16];
    if (c->size < 16 || rd(c, 0, h, 16) != VG_OK || memcmp(h, "BARS", 4) != 0) return 0;
    int be = h[8] == 0xFE && h[9] == 0xFF;
    if (!be && !(h[8] == 0xFF && h[9] == 0xFE)) return 0;
    unsigned v = u16(h + 10, be);
    uint32_t n = u32(h + 12, be);
    return (v == 0x0101 || v == 0x0102) && n <= BARS_MAX && 16 + (uint64_t)n * 12 <= c->size;
}

static int cmp_u64(const void *a, const void *b) { uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b; return x < y ? -1 : x > y; }

static int bars_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (!bars_recognise(c)) { seterr(err, errlen, "bars: not a BARS file"); return VG_ERR; }
    unsigned char h[16];
    rd(c, 0, h, 16);
    const int be = h[8] == 0xFE;
    const uint32_t n = u32(h + 12, be);
    int rc = VG_ERR;
    unsigned char *t = malloc((size_t)n * 12 + 1);
    uint64_t *starts = calloc((size_t)n * 2 + 1, sizeof *starts);
    vgarc_entry *e = calloc((size_t)n * 2 + 1, sizeof *e);
    char *names = calloc((size_t)n * 3 + 1, 300);         /* per sound 600 bytes (its name, its AMTA name), then 300 (its audio name) */
    unsigned char *blk = NULL;
    if (!t || !starts || !e || !names) { seterr(err, errlen, "bars: out of memory"); goto done; }
    if (rd(c, 16, t, (size_t)n * 12) != VG_OK) { seterr(err, errlen, "bars: its tables do not read"); goto done; }
    /* where every block begins: an audio runs to the next of them */
    size_t ns = 0;
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t a = u32(t + (size_t)n * 4 + (size_t)i * 8, be), w = u32(t + (size_t)n * 4 + (size_t)i * 8 + 4, be);
        if (a >= c->size || (w != 0xFFFFFFFFu && w >= c->size)) { seterr(err, errlen, "bars: sound %u lies past the file's end", i); goto done; }
        starts[ns++] = a;
        if (w != 0xFFFFFFFFu) starts[ns++] = w;
    }
    qsort(starts, ns, sizeof *starts, cmp_u64);
    size_t ne = 0;
    for (uint32_t i = 0; i < n; ++i) {
        const uint32_t hash = u32(t + (size_t)i * 4, be);
        const uint32_t a = u32(t + (size_t)n * 4 + (size_t)i * 8, be), w = u32(t + (size_t)n * 4 + (size_t)i * 8 + 4, be);
        unsigned char ah[12];
        if (rd(c, a, ah, 12) != VG_OK || memcmp(ah, "AMTA", 4) != 0) { seterr(err, errlen, "bars: sound %u's AMTA block is not one", i); goto done; }
        const uint32_t asz = u32(ah + 8, be);
        if (asz < 12 || asz > c->size - a || asz > (1u << 20)) { seterr(err, errlen, "bars: sound %u's AMTA block runs past the file's end", i); goto done; }
        /* the name: the string of the block whose CRC-32 is the table's */
        free(blk);
        blk = malloc(asz);
        if (!blk || rd(c, a, blk, asz) != VG_OK) { seterr(err, errlen, "bars: sound %u's AMTA block does not read", i); goto done; }
        char *nm = names + (size_t)i * 600;
        nm[0] = 0;
        for (uint32_t s = 12; s < asz && !nm[0];) {
            uint32_t k = s;
            while (k < asz && blk[k] >= 0x20 && blk[k] < 0x7F) ++k;
            if (k < asz && blk[k] == 0 && k - s >= 1 && k - s < 256 && (uint32_t)crc32(0, blk + s, (uInt)(k - s)) == hash) { memcpy(nm, blk + s, k - s); nm[k - s] = 0; }
            s = k + 1;
        }
        if (!nm[0]) snprintf(nm, 256, "%08x", hash);
        char *an = nm + 290;
        snprintf(an, 300, "%s.amta", nm);
        e[ne].name = (const unsigned char *)an; e[ne].name_n = strlen(an); e[ne].at = a; e[ne].n = asz; ++ne;
        if (w != 0xFFFFFFFFu) {
            unsigned char m[4] = { 0 };
            rd(c, w, m, 4);
            const char *ext = !memcmp(m, "BWAV", 4) ? "bwav" : !memcmp(m, "FWAV", 4) ? "bfwav" : !memcmp(m, "FSTP", 4) ? "bfstp" : "bin";
            uint64_t end = c->size;
            for (size_t j = 0; j < ns; ++j) if (starts[j] > w) { end = starts[j]; break; }
            char *wn = names + (size_t)n * 600 + (size_t)i * 300;
            snprintf(wn, 300, "%s.%s", nm, ext);
            e[ne].name = (const unsigned char *)wn; e[ne].name_n = strlen(wn); e[ne].at = w; e[ne].n = end - w; ++ne;
        }
    }
    rc = vgarc_emit(e, ne, VGARC_FLAT, VG_IN_CONTAINER, "bars", fn, user, err, errlen);
done:
    free(t); free(starts); free(e); free(names); free(blk);
    return rc;
}

const vg_plugin vg_plugin_bars = {
    VG_PLUGIN_ABI, "BARS", 1,
    "Nintendo audio resource set (BARS: Breath of the Wild, Tears of the Kingdom): each sound's AMTA metadata and its "
    "audio (BWAV, FWAV, FSTP) as ranges of the file, named by the strings whose CRC-32 the set's table holds",
    bars_recognise, bars_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
