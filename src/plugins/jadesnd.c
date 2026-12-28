/* jadesnd.c - the JADESND format plugin, version 1 (vgplugin.h): the Jade engine's sound banks (Beyond Good & Evil: 89
 * of the .bin files in sally_clean.bf's ROOT/Bin, 7,894 sounds). LISTED: every member is ranges of the bank. It reads no
 * side inputs.
 *
 * THE FORMAT (little-endian). A count N; N pairs of a 32-bit key (the sound's BigFile key) and a 32-bit word W; N RIFF
 * WAVE headers back to back, each ending right after its "data" chunk's 8-byte head (the samples are not there); then the
 * samples of every sound whose W is 0, in the headers' order, each its "data" size; then zeros to the end. A sound whose
 * W is not 0 (8 in all 127 such sounds) has its header here and its samples elsewhere (not in the bank).
 *
 * MEMBERS (names flat, in bytewise order; a key met twice gets "~2", "~3" after the name):
 *   "<key, 8 hex digits>.wav" for a sound whose W is 0: two extents, its header and its samples: a whole WAV file;
 *   "<key>.wavhead" for the others: the header alone.
 *
 * Recognised: N of 1 to 65536, every header a RIFF WAVE whose chunks walk to a "data" chunk inside the bank, the samples
 * of the W-0 sounds inside the bank and only zeros after them.
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define JS_MAX 65536u

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

typedef struct snd {
    char name[32], base[24];
    uint64_t ord;                  /* its place in the bank */
    uint64_t hat, hn, dat, dn;     /* header and samples (dn 0 and dat 0: none here) */
} snd;

static int by_name(const void *a, const void *b) { return strcmp(((const snd *)a)->name, ((const snd *)b)->name); }
static int by_name_ord(const void *a, const void *b)
{
    const snd *x = a, *y = b;
    int c = strcmp(x->base, y->base);
    return c ? c : (x->ord < y->ord ? -1 : x->ord > y->ord);
}

/* the sounds (malloc'd, *n of them; NULL when it is not a bank) */
static snd *walk(const vg_reader *c, size_t *count)
{
    unsigned char h[4];
    if (c->size < 4 + 8 + 12 || c->read(c->ctx, 0, h, 4) != VG_OK) return NULL;
    uint64_t n = le32(h);
    if (n == 0 || n > JS_MAX || 4 + 8 * n + 12 > c->size) return NULL;
    unsigned char *t = malloc((size_t)(8 * n));
    snd *s = calloc((size_t)n, sizeof *s);
    int ok = t && s && c->read(c->ctx, 4, t, (size_t)(8 * n)) == VG_OK;
    uint64_t p = 4 + 8 * n;
    for (uint64_t i = 0; i < n && ok; ++i) {
        unsigned char r[12];
        if (c->size - p < 12 || c->read(c->ctx, p, r, 12) != VG_OK || memcmp(r, "RIFF", 4) || memcmp(r + 8, "WAVE", 4)) { ok = 0; break; }
        uint64_t q = p + 12;
        for (;;) {                                   /* the chunks to "data" */
            unsigned char ch[8];
            if (c->size - q < 8 || c->read(c->ctx, q, ch, 8) != VG_OK) { ok = 0; break; }
            uint64_t cs = le32(ch + 4);
            q += 8;
            if (!memcmp(ch, "data", 4)) { s[i].dn = cs; break; }
            if (cs + (cs & 1) > c->size - q) { ok = 0; break; }
            q += cs + (cs & 1);
        }
        if (!ok) break;
        s[i].hat = p;
        s[i].hn = q - p;
        snprintf(s[i].base, sizeof s[i].base, "%08X.%s", le32(t + 8 * i), le32(t + 8 * i + 4) ? "wavhead" : "wav");
        memcpy(s[i].name, s[i].base, sizeof s[i].base);
        p = q;
    }
    for (uint64_t i = 0; i < n && ok; ++i) {        /* the samples of the W-0 sounds, in order */
        if (le32(t + 8 * i + 4)) { s[i].dn = 0; continue; }
        if (s[i].dn > c->size - p) { ok = 0; break; }
        s[i].dat = p;
        p += s[i].dn;
    }
    unsigned char z[4096];
    while (ok && p < c->size) {                      /* zeros to the end */
        size_t k = c->size - p < sizeof z ? (size_t)(c->size - p) : sizeof z;
        if (c->read(c->ctx, p, z, k) != VG_OK) { ok = 0; break; }
        for (size_t i = 0; i < k; ++i) if (z[i]) { ok = 0; break; }
        p += k;
    }
    free(t);
    if (!ok) { free(s); return NULL; }
    /* a name met again gets ~2, ~3 in directory order: sort by name and then place (stable), suffix the repeats */
    for (uint64_t i = 0; i < n; ++i) s[i].ord = i;
    qsort(s, (size_t)n, sizeof *s, by_name_ord);
    for (uint64_t i = 1, k = 2; i < n; ++i) {
        if (!strcmp(s[i].base, s[i - 1].base)) snprintf(s[i].name, sizeof s[i].name, "%s~%llu", s[i].base, (unsigned long long)k++);
        else k = 2;
    }
    qsort(s, (size_t)n, sizeof *s, by_name);
    *count = (size_t)n;
    return s;
}

static int js_recognise(const vg_reader *c)
{
    /* (arc-recmem, 12-23) the first sound's RIFF WAVE head checked before walk allocates for every sound the first word
     * says (6.8 MB for a Skies of Arcadia file that was not a bank): walk refuses a bank without it all the same */
    unsigned char h[4], r[12];
    if (c->size < 4 + 8 + 12 || c->read(c->ctx, 0, h, 4) != VG_OK) return 0;
    const uint64_t p0 = 4 + 8 * (uint64_t)le32(h);
    if (p0 > c->size || c->size - p0 < 12 || c->read(c->ctx, p0, r, 12) != VG_OK || memcmp(r, "RIFF", 4) || memcmp(r + 8, "WAVE", 4)) return 0;
    size_t n;
    snd *s = walk(c, &n);
    free(s);
    return s != NULL;
}

static int js_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    size_t n;
    snd *s = walk(c, &n);
    if (!s) { seterr(err, errlen, "jadesnd: not a Jade sound bank (keys, WAVE headers, the samples)"); return VG_ERR; }
    int rc = VG_OK;
    for (size_t i = 0; i < n && rc == VG_OK; ++i) {
        vg_extent x[2] = { { s[i].hat, s[i].hn }, { s[i].dat, s[i].dn } };
        vg_member m = { s[i].name, s[i].hn + s[i].dn, VG_FILE, VG_IN_CONTAINER, NULL, s[i].dn ? 2u : 1u, x };
        rc = fn(user, &m);
    }
    free(s);
    if (rc == VG_STOP) return VG_OK;
    if (rc != VG_OK) seterr(err, errlen, "jadesnd: the listing was refused");
    return rc;
}

/* ---- arc-small5-b (12-22): Beyond Good & Evil's sound banks ---- */
const vg_plugin vg_plugin_jadesnd = {
    VG_PLUGIN_ABI, "JADESND", 1,
    "Jade engine sound bank (Beyond Good & Evil .bin: keys, WAVE headers, then the samples): each sound as a WAV file, listed",
    js_recognise, js_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
