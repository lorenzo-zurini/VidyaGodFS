/* esbar.c - the ESBAR format plugin, version 1 (vgplugin.h): Ensemble Studios' .bar archives, as Age of Mythology and The
 * Titans ship them (AOM/<folder>/<name>.BAR on the discs: models, textures, sounds, animations, scenarios; 17 files on
 * the library's three discs, 0.72 GB) and Age of Empires III ships them ("ESPN": art, sound and data .bar files inside
 * its cabinets and its trial's). A listed-only format: every file is one range of the archive, so list gives
 * VG_IN_CONTAINER extents and there is no decode, no encoder and no record. It reads no side inputs.
 *
 * AGE OF MYTHOLOGY (little-endian; read from the 17 real archives): a 28-byte header (two zero words, a checksum, the
 * number of files N, the directory's name bytes, the directory's offset D, 8); the files from 28, back to back; the
 * directory at D, to the end: N 32-bit offsets of the entries (from the end of these offsets), then the entries, each
 * the file's offset and its size twice (32-bit), 8 bytes of date (a 16-bit year, the month, the day, the hour, the
 * minute, the second, 0) and its name, NUL-terminated ("spc\aomsp01.scn": a '\' separates folders).
 *
 * AGE OF EMPIRES III (little-endian; read from the trial's 8 archives): a 292-byte header ("ESPN", 2, 0x44332211, 264
 * zero bytes, a checksum, the number of files N, the directory's offset D and a zero word); the files from 292; at D the root's name (a 32-bit count of UTF-16
 * characters, then them), N again, then N entries: the file's offset, its size twice, a 16-byte SYSTEMTIME, the name's
 * length in UTF-16 characters and the name (UTF-16; '\' separates folders), to the end of the archive.
 *
 * MEMBERS: every file by its name (an Age of Empires III name converted from UTF-16 to UTF-8), its range from its
 * offset. The header, the dates and the directory stay in the container.
 *
 * Recognised (Age of Mythology): two zero words, 1 to 1,048,576 files, D after the header, the directory reading to
 * exactly the end, every entry's two sizes equal, every file after the header and before D, and the names NUL-terminated
 * inside the directory. (Age of Empires III): "ESPN" and version 2, and the directory read the same way.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "esbar"
#define BAR_MAX (1u << 20)
#define DIR_MAX (256u << 20)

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

/* a parsed archive: the entries (names point into nm) */
typedef struct bar { vgarc_entry *e; uint32_t n; unsigned char *dir, *nm; } bar;
static void bar_free(bar *B) { free(B->e); free(B->dir); free(B->nm); memset(B, 0, sizeof *B); }

/* UTF-16LE to UTF-8 (no surrogates kept apart: a lone one becomes U+FFFD) */
static size_t utf16to8(const unsigned char *s, uint32_t chars, unsigned char *o)
{
    size_t k = 0;
    for (uint32_t i = 0; i < chars; ++i) {
        uint32_t c = (uint32_t)s[2 * i] | (uint32_t)s[2 * i + 1] << 8;
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < chars) {
            const uint32_t d = (uint32_t)s[2 * i + 2] | (uint32_t)s[2 * i + 3] << 8;
            if (d >= 0xDC00 && d < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (d - 0xDC00); ++i; }
            else c = 0xFFFD;
        } else if (c >= 0xD800 && c < 0xE000) c = 0xFFFD;
        if (c < 0x80) o[k++] = (unsigned char)c;
        else if (c < 0x800) { o[k++] = (unsigned char)(0xC0 | c >> 6); o[k++] = (unsigned char)(0x80 | (c & 63)); }
        else if (c < 0x10000) { o[k++] = (unsigned char)(0xE0 | c >> 12); o[k++] = (unsigned char)(0x80 | ((c >> 6) & 63)); o[k++] = (unsigned char)(0x80 | (c & 63)); }
        else { o[k++] = (unsigned char)(0xF0 | c >> 18); o[k++] = (unsigned char)(0x80 | ((c >> 12) & 63)); o[k++] = (unsigned char)(0x80 | ((c >> 6) & 63)); o[k++] = (unsigned char)(0x80 | (c & 63)); }
    }
    return k;
}

static int check_file(const vg_reader *c, uint64_t first, uint64_t D, uint32_t i, uint64_t o, uint64_t s1, uint64_t s2, char *err, size_t errlen)
{
    if (s1 != s2 || (s1 && (o < first || o > D || s1 > D - o))) {
        seterr(err, errlen, "file %u (%llu bytes at %llu) lies outside the archive's files", i, (unsigned long long)s1, (unsigned long long)o);
        return 0;
    }
    (void)c;
    return 1;
}

/* P NULL: only check */
static int parse(const vg_reader *c, bar *B, char *err, size_t errlen)
{
    memset(B, 0, sizeof *B);
    unsigned char h[292];
    if (c->size < 28 || c->read(c->ctx, 0, h, 28) != VG_OK) { seterr(err, errlen, "too small for a .bar"); return VG_ERR; }
    const int espn = !memcmp(h, "ESPN", 4);
    uint32_t n;
    uint64_t D, first;
    if (espn) {
        if (c->size < 292 || c->read(c->ctx, 0, h, 292) != VG_OK || le32(h + 4) != 2) { seterr(err, errlen, "not an Age of Empires III .bar (\"ESPN\", 2)"); return VG_ERR; }
        n = le32(h + 280); D = le32(h + 284); first = 292;
    } else {
        if (le32(h) != 0 || le32(h + 4) != 0) { seterr(err, errlen, "not a .bar (no zero words, no \"ESPN\")"); return VG_ERR; }
        n = le32(h + 12); D = le32(h + 20); first = 28;
    }
    if (n == 0 || n > BAR_MAX || D < first || D >= c->size || c->size - D > DIR_MAX) {
        seterr(err, errlen, "%u files and a directory at %llu do not fit", n, (unsigned long long)D);
        return VG_ERR;
    }
    const size_t dn = (size_t)(c->size - D);
    B->dir = malloc(dn + 1);
    B->e = calloc(n, sizeof *B->e);
    if (!B->dir || !B->e) { seterr(err, errlen, "out of memory"); goto bad; }
    if (c->read(c->ctx, D, B->dir, dn) != VG_OK) { seterr(err, errlen, "the directory does not read"); goto bad; }
    const unsigned char *d = B->dir;
    if (!espn) {
        if ((uint64_t)n * 4 > dn) { seterr(err, errlen, "the directory's offsets do not fit"); goto bad; }
        const size_t base = 4 * (size_t)n;
        size_t end = base;
        for (uint32_t i = 0; i < n; ++i) {
            const uint64_t p = base + (uint64_t)le32(d + 4 * i);
            if (p + 21 > dn) { seterr(err, errlen, "entry %u lies outside the directory", i); goto bad; }
            const unsigned char *x = d + p;
            const unsigned char *z = memchr(x + 20, 0, dn - (size_t)p - 20);
            if (!z) { seterr(err, errlen, "entry %u's name is not terminated", i); goto bad; }
            if (!check_file(c, first, D, i, le32(x), le32(x + 4), le32(x + 8), err, errlen)) goto bad;
            B->e[i].name = x + 20;
            B->e[i].name_n = (size_t)(z - (x + 20));
            B->e[i].n = le32(x + 4);
            B->e[i].at = B->e[i].n ? le32(x) : 0;
            if ((size_t)(z - d) + 1 > end) end = (size_t)(z - d) + 1;
        }
        if (end != dn) { seterr(err, errlen, "the directory does not end at the archive's end (%zu of %zu bytes)", end, dn); goto bad; }
    } else {
        size_t p = 0;
        if (dn < 8) goto short_dir;
        const uint32_t rl = le32(d);
        if ((uint64_t)rl * 2 + 8 > dn) goto short_dir;
        p = 4 + 2 * (size_t)rl;
        if (le32(d + p) != n) { seterr(err, errlen, "the directory's count (%u) is not the header's (%u)", le32(d + p), n); goto bad; }
        p += 4;
        B->nm = malloc(dn * 2 + 1);
        if (!B->nm) { seterr(err, errlen, "out of memory"); goto bad; }
        size_t k = 0;
        for (uint32_t i = 0; i < n; ++i) {
            if (dn - p < 32) goto short_dir;
            const unsigned char *x = d + p;
            const uint32_t l = le32(x + 28);
            if ((uint64_t)l * 2 > dn - p - 32) goto short_dir;
            if (!check_file(c, first, D, i, le32(x), le32(x + 4), le32(x + 8), err, errlen)) goto bad;
            const size_t w = utf16to8(x + 32, l, B->nm + k);
            B->e[i].name = B->nm + k;
            B->e[i].name_n = w;
            k += w;
            B->e[i].n = le32(x + 4);
            B->e[i].at = B->e[i].n ? le32(x) : 0;
            p += 32 + 2 * (size_t)l;
        }
        if (p != dn) { seterr(err, errlen, "the directory does not end at the archive's end (%zu of %zu bytes)", p, dn); goto bad; }
    }
    B->n = n;
    return VG_OK;
short_dir:
    seterr(err, errlen, "the directory is cut short");
bad:
    bar_free(B);
    return VG_ERR;
}

static int bar_recognise(const vg_reader *c)
{
    unsigned char h[8];
    if (c->size < 28 || c->read(c->ctx, 0, h, 8) != VG_OK) return 0;
    if (memcmp(h, "ESPN", 4) != 0 && (le32(h) != 0 || le32(h + 4) != 0)) return 0;
    bar B;
    if (parse(c, &B, NULL, 0) != VG_OK) return 0;
    bar_free(&B);
    return 1;
}

static int bar_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    bar B;
    if (parse(c, &B, err, errlen) != VG_OK) return VG_ERR;
    const int rc = vgarc_emit(B.e, B.n, 0, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
    bar_free(&B);
    return rc;
}

const vg_plugin vg_plugin_esbar = {
    VG_PLUGIN_ABI,
    "ESBAR",
    1,
    "Ensemble Studios .bar archive (Age of Mythology: a 28-byte header, files, a directory of named entries at the end; Age of Empires III: \"ESPN\", UTF-16 names), listed",
    bar_recognise,
    bar_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
