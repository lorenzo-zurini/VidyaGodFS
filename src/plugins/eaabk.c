/* eaabk.c - the EAABK format plugin, version 1 (vgplugin.h): Electronic Arts' audio banks (.abk, "ABKC"), as Need for
 * Speed: Underground ships them (Sound/CAR_<n>/ENG_<n>/<name>.abk and Sound/TURBO/<name>.abk: 60 files): an engine module (the bank's
 * sound scripts and its compiled code) with a "BNKl" sound bank inside it. A listed-only format: every sound's data is
 * one range of the file, so list gives VG_IN_CONTAINER extents and there is no decode, no encoder and no record. It reads
 * no side inputs. (The census had judged these plain, "EA audio streams"; the plain audit of 12-22 found the bank.)
 *
 * THE FORMAT (little-endian; read from the real files, no published description). The ABKC header: "ABKC", 1, 1, ...;
 * the file's size at 0x14 and the bank's offset B at 0x18 (32-bit each; the rest of the module is not interpreted). At B
 * the BNKl bank: "BNKl", its version (16-bit: 5), the number of slots N (16-bit), the bank's size S (32-bit, from B),
 * 8 bytes, then from B + 20 N 32-bit offsets, each from its own position to the slot's sound header (0: an empty slot;
 * slot 0 is empty in every bank seen: N - 1 sounds). A sound
 * header is EA's PT patch: "PT\0\0", then tags until FF (a tag byte, a length byte, that many bytes of a big-endian
 * value; FC, FD and FE open sub-patches and carry no length). Tag 0x88 is where the sound's data begins, from B.
 *
 * MEMBERS: every sound's data, named by its slot, "<slot>.snd" (zero-padded to the width of the last slot), its range
 * from its data's start to the next other data start in bank order (or the bank's end, B + S; two slots naming the same
 * data, as NFSU2's and NFSMW's engine banks do, get the same range): the bytes the game
 * plays (16-bit PCM in the files seen, codec tag 0xA0 = 8), with the padding to the next sound. The module, the bank's
 * header and slot table, the sound headers and anything after the bank stay in the container.
 *
 * Recognised: "ABKC" at 0, the size at 0x14 equal to the file's, "BNKl" at B, the bank inside the file, at least one
 * sound, every sound header read to its FF inside the bank and every data start inside the bank, after the headers. Bounds: at most 4096 slots, 256 tags a header.
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ABK_MAX_SLOTS 4096u
#define ABK_MAX_TAGS 256u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "eaabk: ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t rd16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t rd32(const unsigned char *p) { return rd16(p) | rd16(p + 2) << 16; }

typedef struct snd { uint32_t slot; uint64_t at, n; } snd;

/* the sounds (slot, data start, size), sorted by data start; their count, or -1 (why in err) */
static long walk(const vg_reader *c, snd **out, char *err, size_t errlen)
{
    *out = NULL;
    unsigned char h[32];
    if (c->size < 64 || c->read(c->ctx, 0, h, 32) != VG_OK || memcmp(h, "ABKC", 4) != 0) { seterr(err, errlen, "not an ABKC bank"); return -1; }
    if (rd32(h + 0x14) != c->size) { seterr(err, errlen, "the header's size %u is not the file's", rd32(h + 0x14)); return -1; }
    const uint64_t B = rd32(h + 0x18);
    unsigned char b[16];
    if (B < 32 || B > c->size - 16 || c->read(c->ctx, B, b, 16) != VG_OK || memcmp(b, "BNKl", 4) != 0) { seterr(err, errlen, "no BNKl bank where the header says"); return -1; }
    const uint32_t n = rd16(b + 6);
    const uint64_t S = rd32(b + 8);
    if (n == 0 || n > ABK_MAX_SLOTS || S < 20 + 4ull * n || S > c->size - B) { seterr(err, errlen, "a bank of %u slots and %llu bytes that does not fit", n, (unsigned long long)S); return -1; }
    unsigned char *bank = malloc((size_t)S);
    snd *s = calloc(n, sizeof *s);
    long k = -1;
    if (!bank || !s) { seterr(err, errlen, "out of memory"); goto done; }
    if (c->read(c->ctx, B, bank, (size_t)S) != VG_OK) { seterr(err, errlen, "the bank does not read"); goto done; }
    uint64_t hdr_end = 20 + 4ull * n;
    long m = 0;
    for (uint32_t i = 0; i < n; ++i) {
        const uint64_t rel = rd32(bank + 20 + 4 * i);
        if (!rel) continue;
        uint64_t p = 20 + 4ull * i + rel;
        if (p > S - 4 || memcmp(bank + p, "PT\0\0", 4) != 0) { seterr(err, errlen, "slot %u's header is not a PT patch", i); goto done; }
        p += 4;
        uint64_t data = UINT64_MAX;
        unsigned tags = 0;
        for (;;) {
            if (p >= S || ++tags > ABK_MAX_TAGS) { seterr(err, errlen, "slot %u's header runs past the bank", i); goto done; }
            const unsigned t = bank[p++];
            if (t == 0xFF) break;
            if (t == 0xFC || t == 0xFD || t == 0xFE) continue;
            if (p >= S) { seterr(err, errlen, "slot %u's header runs past the bank", i); goto done; }
            const unsigned l = bank[p++];
            if (l > 8 || l > S - p) { seterr(err, errlen, "slot %u's tag %02X of %u bytes", i, t, l); goto done; }
            uint64_t v = 0;
            for (unsigned q = 0; q < l; ++q) v = v << 8 | bank[p + q];
            p += l;
            if (t == 0x88 && data == UINT64_MAX) data = v;
        }
        if (data == UINT64_MAX) { seterr(err, errlen, "slot %u names no data", i); goto done; }
        if (p > hdr_end) hdr_end = p;
        s[m].slot = i;
        s[m].at = data;
        ++m;
    }
    if (m == 0) { seterr(err, errlen, "no sound"); goto done; }
    /* (sort by data start; slots are few) */
    for (long i = 1; i < m; ++i) for (long j = i; j > 0 && s[j - 1].at > s[j].at; --j) { snd t = s[j]; s[j] = s[j - 1]; s[j - 1] = t; }
    for (long i = 0; i < m; ++i)
        if (s[i].at < hdr_end || s[i].at >= S) { seterr(err, errlen, "slot %u's data at %llu is not after the headers and inside the bank", s[i].slot, (unsigned long long)s[i].at); goto done; }
    for (long i = 0; i < m; ++i) {
        long j = i + 1;
        while (j < m && s[j].at == s[i].at) ++j;   /* (slots that share one sound's data: the same range) */
        const uint64_t end = j < m ? s[j].at : S;
        s[i].n = end - s[i].at;
    }
    for (long i = 0; i < m; ++i) s[i].at += B;
    k = m;
    *out = s;
    s = NULL;
done:
    free(bank);
    free(s);
    return k;
}

static int eaabk_recognise(const vg_reader *c)
{
    snd *s;
    const long n = walk(c, &s, NULL, 0);
    free(s);
    return n > 0;
}

static int by_slot(const void *a, const void *b)
{
    const snd *x = a, *y = b;
    return x->slot < y->slot ? -1 : x->slot > y->slot;
}

static int eaabk_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    snd *s;
    const long n = walk(c, &s, err, errlen);
    if (n <= 0) return VG_ERR;
    qsort(s, (size_t)n, sizeof *s, by_slot);   /* (names zero-padded to one width: slot order is path order) */
    int w = 1;
    for (uint32_t v = s[n - 1].slot; v >= 10; v /= 10) ++w;
    int r = VG_OK;
    for (long i = 0; i < n && r == VG_OK; ++i) {
        char nm[32];
        snprintf(nm, sizeof nm, "%0*u.snd", w, s[i].slot);
        vg_extent x = { s[i].at, s[i].n };
        vg_member m = { nm, s[i].n, VG_FILE, VG_IN_CONTAINER, NULL, 1, &x };
        r = fn(user, &m);
    }
    free(s);
    return r == VG_STOP ? VG_OK : r;
}

const vg_plugin vg_plugin_eaabk = {
    VG_PLUGIN_ABI,
    "EAABK",
    1,
    "Electronic Arts audio bank (.abk, \"ABKC\" with a \"BNKl\" sound bank: Need for Speed: Underground): each sound's "
    "data by its slot, listed",
    eaabk_recognise,
    eaabk_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
