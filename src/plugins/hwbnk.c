/* hwbnk.c - the HWBNK format plugin, version 1 (vgplugin.h): Relic's sound banks of Homeworld and Homeworld: Cataclysm
 * (soundfx/guns.bnk, ships.bnk, specialeffects.bnk, ui.bnk inside the games' .big files: "BNK0"; 8 banks, 13.7 MB). A
 * listed-only format: every sound is one range of the bank, so list gives VG_IN_CONTAINER extents and there is no
 * decode, no encoder and no record. It reads no side inputs.
 *
 * THE FORMAT (little-endian; read from the 8 real banks, no published description): "BNK0", a 32-bit word, the number of
 * sounds N, then N 56-byte "PCH0" patches: "PCH0", two 32-bit words, the sound's offset and its length (32-bit each), then
 * the patch's playing parameters (loop points, the WAVEFORMAT); the sounds follow the patches, each after 4 bytes of its
 * own, the last ending at the bank's end.
 *
 * MEMBERS: every sound by its patch's place, "000.pcm", "001.pcm", ... (as many digits as the last needs, at least 3),
 * its range the patch's offset and length (its samples as the game plays them). The header, the patches and the 4 bytes
 * before each sound stay in the container.
 *
 * Recognised: "BNK0", 1 to 65,536 patches whose table fits, every patch "PCH0", every sound after the patches and inside
 * the bank, the sounds apart (in offset order, none running over the next).
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "hwbnk"
#define HB_MAX 65536u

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

typedef struct span { uint64_t at, n; } span;
static int by_at(const void *a, const void *b) { const span *x = a, *y = b; return x->at < y->at ? -1 : x->at > y->at; }

static int table(const vg_reader *c, unsigned char **t, uint32_t *n, char *err, size_t errlen)
{
    unsigned char h[12];
    span *s = NULL;
    *t = NULL;
    if (c->size < 12 || c->read(c->ctx, 0, h, 12) != VG_OK || memcmp(h, "BNK0", 4) != 0) { seterr(err, errlen, "not a Homeworld sound bank (\"BNK0\")"); return 0; }
    *n = le32(h + 8);
    if (*n == 0 || *n > HB_MAX || 12 + 56ull * *n > c->size) { seterr(err, errlen, "%u patches whose table does not fit", *n); return 0; }
    const uint64_t end = 12 + 56ull * *n;
    *t = malloc(56 * (size_t)*n);
    s = calloc(*n, sizeof *s);
    if (!*t || !s) { seterr(err, errlen, "out of memory"); goto bad; }
    if (c->read(c->ctx, 12, *t, 56 * (size_t)*n) != VG_OK) { seterr(err, errlen, "the patches do not read"); goto bad; }
    for (uint32_t i = 0; i < *n; ++i) {
        const unsigned char *e = *t + 56 * (size_t)i;
        s[i].at = le32(e + 12); s[i].n = le32(e + 16);
        if (memcmp(e, "PCH0", 4) != 0) { seterr(err, errlen, "patch %u is not a \"PCH0\"", i); goto bad; }
        if (s[i].at < end || s[i].at > c->size || s[i].n > c->size - s[i].at) { seterr(err, errlen, "sound %u (%llu bytes at %llu) lies outside the sounds", i, (unsigned long long)s[i].n, (unsigned long long)s[i].at); goto bad; }
    }
    qsort(s, *n, sizeof *s, by_at);
    for (uint32_t i = 1; i < *n; ++i)
        if (s[i - 1].at + s[i - 1].n > s[i].at) { seterr(err, errlen, "two sounds overlap at %llu", (unsigned long long)s[i].at); goto bad; }
    free(s);
    return 1;
bad:
    free(s);
    free(*t);
    *t = NULL;
    return 0;
}

static int hb_recognise(const vg_reader *c)
{
    unsigned char *t;
    uint32_t n;
    if (!table(c, &t, &n, NULL, 0)) return 0;
    free(t);
    return 1;
}

static int hb_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char *t;
    uint32_t n;
    if (!table(c, &t, &n, err, errlen)) return VG_ERR;
    vgarc_entry *e = calloc(n, sizeof *e);
    char *names = malloc((size_t)n * 16);
    int rc = VG_ERR;
    if (!e || !names) { seterr(err, errlen, "out of memory"); goto done; }
    unsigned w = 3;
    for (uint32_t k = n - 1; k >= 1000; k /= 10) ++w;
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *x = t + 56 * (size_t)i;
        char *nm = names + 16 * (size_t)i;
        e[i].name = (const unsigned char *)nm;
        e[i].name_n = (size_t)snprintf(nm, 16, "%0*u.pcm", (int)w, i);
        e[i].n = le32(x + 16);
        e[i].at = e[i].n ? le32(x + 12) : 0;
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
done:
    free(names);
    free(e);
    free(t);
    return rc;
}

const vg_plugin vg_plugin_hwbnk = {
    VG_PLUGIN_ABI,
    "HWBNK",
    1,
    "Homeworld sound bank (\"BNK0\": 56-byte \"PCH0\" patches naming each sound's offset and length), listed",
    hb_recognise,
    hb_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
