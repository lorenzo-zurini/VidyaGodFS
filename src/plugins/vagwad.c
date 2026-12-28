/* vagwad.c - the VAGWAD format plugin, version 1 (vgplugin.h): the voice-stream files of Naughty Dog's Jak and Daxter
 * games on the PlayStation 2 (VAG/VAGWAD.<language>: Jak and Daxter 6 files of 174 MB, Jak II 7 of 493 MB, Jak 3 7 of
 * 385 MB and VAGWAD.INT of 1.09 GB; 12 GB in all). A listed-only format: every stream is one range of the file, so list
 * gives VG_IN_CONTAINER extents and there is no decode, no encoder and no record. It reads no side inputs: the game's
 * own table (VAG/VAGDIR.AYB: the streams' names and places) is not needed, as every stream begins with its own header
 * and the streams follow one another in a fixed way.
 *
 * THE FORMAT (read from the 20 real files, no published description). The streams lie back to back, each beginning at
 * a 2,048-byte boundary, the space after a stream's end and before the next boundary, and any whole sectors before the
 * next stream, zeros. A stream begins with a 48-byte Sony VAG header: "VAGp" with big-endian fields (Jak and Daxter) or
 * "pGAV" with little-endian ones (Jak II, Jak 3); at 12 the data's size S, at 16 the sample rate, at 32 a 16-byte name
 * ("Stereo" or "Mono" in the pGAV files). A mono stream is the header and S bytes of PSX ADPCM: 48 + S bytes. A stereo
 * stream (pGAV, "Stereo") holds its two channels in alternating 8,192-byte blocks, left then right, each channel
 * beginning with its own header (the right one at 8,192): S is both channels' data together, so a channel is 48 + S/2
 * bytes in K = ceil((48 + S/2) / 8192) blocks and the stream 2 x K x 8,192 bytes (its last blocks zero-padded).
 * (In Jak 3 some stereo streams are followed by one more zero block pair; it is padding like any other.)
 *
 * MEMBERS: every stream by its place, "0000.vag", "0001.vag", ... (more digits past 9999), its header and data as the
 * game reads them (a stereo stream's two channels interleaved as on the disc). The padding stays in the container.
 *
 * Recognised: a valid header at 0 (the magic, S of 16 bytes or more and a multiple of 16 (32 for stereo), a rate of
 * 4,000 to 96,000), the stream inside the file, and a second valid stream after zero padding within 64 KiB of its end
 * (a lone .vag file is a sound, not this format). Refused when listing: a sector between streams that is neither zeros
 * nor a valid stream, a stream that runs past the file's end, more than 1,048,576 streams. Each stream is read by its
 * header alone (48 bytes; 96 for a stereo one) plus the padding sectors after it.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VW_SECTOR 2048u
#define VW_BLOCK 8192u
#define VW_MAX (1u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "vagwad: ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t rdbe(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint32_t rdle(const unsigned char *p) { return (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0]; }

/* the stream at `at`: 1 with its length when a valid stream begins there and fits, 0 when no stream begins there,
 * -1 when a header is there but the stream is bad (why in err) */
static int stream_at(const vg_reader *c, uint64_t at, uint64_t *len, char *err, size_t errlen)
{
    unsigned char h[48];
    if (at + 48 > c->size || c->read(c->ctx, at, h, 48) != VG_OK) return 0;
    int le;
    if (!memcmp(h, "VAGp", 4)) le = 0;
    else if (!memcmp(h, "pGAV", 4)) le = 1;
    else return 0;
    const uint32_t s = le ? rdle(h + 12) : rdbe(h + 12), rate = le ? rdle(h + 16) : rdbe(h + 16);
    const int stereo = le && !memcmp(h + 32, "Stereo", 6);
    if (s < 16 || s % (stereo ? 32u : 16u) || rate < 4000 || rate > 96000) {
        seterr(err, errlen, "the stream at %llu has a bad header (size %u, rate %u)", (unsigned long long)at, s, rate);
        return -1;
    }
    uint64_t n;
    if (stereo) {
        const uint64_t k = (48 + (uint64_t)s / 2 + VW_BLOCK - 1) / VW_BLOCK;
        n = 2 * k * VW_BLOCK;
        unsigned char r[48];
        if (at + VW_BLOCK + 48 > c->size || c->read(c->ctx, at + VW_BLOCK, r, 48) != VG_OK || memcmp(r, h, 32) != 0) {
            seterr(err, errlen, "the stereo stream at %llu has no right channel's header at %u", (unsigned long long)at, VW_BLOCK);
            return -1;
        }
    } else {
        n = 48 + (uint64_t)s;
    }
    if (n > c->size - at) { seterr(err, errlen, "the stream at %llu (%llu bytes) runs past the file's end", (unsigned long long)at, (unsigned long long)n); return -1; }
    *len = n;
    return 1;
}

static int allzero(const unsigned char *p, size_t n) { for (size_t i = 0; i < n; ++i) if (p[i]) return 0; return 1; }

/* the next stream at or after `at` (a sector boundary): skips zero sectors. 1 with *next, 0 at the file's end (only zeros
 * left), -1 refused (err) */
static int next_stream(const vg_reader *c, uint64_t at, uint64_t limit, uint64_t *next, uint64_t *len, char *err, size_t errlen)
{
    unsigned char z[VW_SECTOR];
    while (at < c->size && at < limit) {
        int r = stream_at(c, at, len, err, errlen);
        if (r) { *next = at; return r; }
        const size_t n = c->size - at < VW_SECTOR ? (size_t)(c->size - at) : VW_SECTOR;
        if (c->read(c->ctx, at, z, n) != VG_OK || !allzero(z, n)) {
            seterr(err, errlen, "the sector at %llu is neither zeros nor a stream", (unsigned long long)at);
            return -1;
        }
        at += VW_SECTOR;
    }
    return 0;
}

static uint64_t up(uint64_t x) { return (x + VW_SECTOR - 1) / VW_SECTOR * VW_SECTOR; }

static int vw_recognise(const vg_reader *c)
{
    uint64_t len, len2, at2;
    if (stream_at(c, 0, &len, NULL, 0) != 1) return 0;
    const uint64_t from = up(len);
    return next_stream(c, from, from + 65536, &at2, &len2, NULL, 0) == 1;
}

static int vw_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    size_t cap = 1024, n = 0;
    vgarc_entry *e = malloc(cap * sizeof *e);
    char *names = NULL;
    int rc = VG_ERR;
    if (!e) { seterr(err, errlen, "out of memory"); return VG_ERR; }
    uint64_t at = 0, len;
    int r = stream_at(c, 0, &len, err, errlen);
    if (r != 1) { if (!r) seterr(err, errlen, "no stream header at 0 (\"VAGp\" or \"pGAV\")"); goto done; }
    for (;;) {
        if (n == cap) {
            if (cap >= VW_MAX) { seterr(err, errlen, "more than %u streams", VW_MAX); goto done; }
            cap *= 2;
            vgarc_entry *q = realloc(e, cap * sizeof *e);
            if (!q) { seterr(err, errlen, "out of memory"); goto done; }
            e = q;
        }
        memset(&e[n], 0, sizeof e[n]);
        e[n].at = at; e[n].n = len;
        n++;
        r = next_stream(c, up(at + len), UINT64_MAX, &at, &len, err, errlen);
        if (r < 0) goto done;
        if (!r) break;
    }
    if (n < 2) { seterr(err, errlen, "one stream alone (a .vag sound, not a stream file)"); goto done; }
    unsigned w = 4;
    for (size_t k = n - 1; k >= 10000; k /= 10) ++w;
    names = malloc(n * 16);
    if (!names) { seterr(err, errlen, "out of memory"); goto done; }
    for (size_t i = 0; i < n; ++i) {
        char *nm = names + 16 * i;
        e[i].name = (const unsigned char *)nm;
        e[i].name_n = (size_t)snprintf(nm, 16, "%0*zu.vag", (int)w, i);
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, "vagwad", fn, user, err, errlen);
done:
    free(names);
    free(e);
    return rc;
}

const vg_plugin vg_plugin_vagwad = {
    VG_PLUGIN_ABI,
    "VAGWAD",
    1,
    "Jak and Daxter / Jak II / Jak 3 voice-stream file (VAGWAD.<lang>: VAG streams back to back at 2,048-byte boundaries, stereo ones in 8 KiB channel blocks), listed",
    vw_recognise,
    vw_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
