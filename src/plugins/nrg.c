/* nrg.c - the NRG format plugin, version 1 (vgplugin.h): a Nero Burning ROM disc image, its tracks listed. It is a
 * listed-only format: each track's sectors lie in the image as they are, one range each, so list gives VG_IN_CONTAINER
 * extents and there is no decode and no encoder. A track is then the CDSECTOR plugin's (raw 2352-byte sectors) or the
 * ISO9660 plugin's (2048-byte sectors). It reads no side inputs.
 *
 * THE FORMAT (big-endian). The tracks' sectors come first, back to back. The image ends in a FOOTER pointing at a chain
 * of CHUNKS: "NER5" and a 64-bit offset (the last 12 bytes: Nero 5.5 and later), or "NERO" and a 32-bit offset (the last
 * 8 bytes: older). A chunk is a 4-byte id, a 32-bit size, then its data; the chain runs chunk after chunk to "END!".
 * The table of contents is a DAOX chunk (DAOI in the old form) per disc-at-once session: 20 bytes (the size again, the
 * catalogue number, the TOC type), the first and the last track number, then per track 42 bytes (DAOI: 30): its ISRC
 * (12), its sector size (16 bits), its mode (16 bits), 2 bytes, and the offsets of its index 0, its index 1 and its end
 * (64 bits each; DAOI: 32). A track-at-once image has an ETN2 chunk (ETNF in the old form) instead: per track its
 * offset and length (64 bits each; ETNF: 32), its mode, its start sector and 4 more bytes (32 bits each).
 *
 * MEMBERS: "Track NN.bin" per track in chain order, numbered from 01 across sessions, its bytes from index 0 (its pregap)
 * to its end, as a Redump track's .bin holds them (an audio track's samples are little-endian, as a .bin's); ".iso" for
 * a track of 2048-byte sectors (mode 0). The chunks and anything outside the tracks belong to no member.
 *
 * Hostile input: at most 4096 chunks and 99 tracks a chunk; every chunk within the image before the footer, every
 * track's range ordered (index 0 <= index 1 <= end) and within the sectors' area (before the chain). A track running past
 * it, or a chain that does not reach END!, is refused.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_CHUNKS 4096u
#define MAX_TRACKS 99u
#define MAX_ALL_TRACKS 990u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint64_t be(const unsigned char *p, int n) { uint64_t v = 0; for (int i = 0; i < n; ++i) v = v << 8 | p[i]; return v; }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* the chain's first chunk and where the footer begins; 0 when there is no footer */
static int footer(const vg_reader *r, uint64_t *chain, uint64_t *foot)
{
    unsigned char t[12];
    if (r->size < 12 || rd(r, r->size - 12, t, 12)) return 0;
    if (memcmp(t, "NER5", 4) == 0) { *chain = be(t + 4, 8); *foot = r->size - 12; }
    else if (memcmp(t + 4, "NERO", 4) == 0) { *chain = be(t + 8, 4); *foot = r->size - 8; }
    else return 0;
    return *chain + 8 <= *foot;
}

static int nrg_recognise(const vg_reader *r)
{
    uint64_t chain, foot;
    return footer(r, &chain, &foot);
}

typedef struct trk { uint64_t at, end; uint32_t size; } trk;

static int nrg_list(const vg_reader *r, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint64_t at, foot;
    if (!footer(r, &at, &foot)) { seterr(err, errlen, "NRG: no Nero footer"); return VG_ERR; }
    const uint64_t data_end = at;
    trk *t = malloc(sizeof *t * MAX_ALL_TRACKS);
    unsigned char *buf = NULL;
    size_t nt = 0, ndao = 0, netn = 0;
    int rc = VG_ERR, ended = 0;
    if (!t) { seterr(err, errlen, "NRG: out of memory"); return VG_ERR; }
    for (unsigned c = 0; c < MAX_CHUNKS && !ended; ++c) {
        unsigned char h[8];
        if (at + 8 > foot || rd(r, at, h, 8)) { seterr(err, errlen, "NRG: the chunk chain runs past the footer"); goto done; }
        const uint64_t size = be(h + 4, 4);
        if (size > foot - at - 8) { seterr(err, errlen, "NRG: chunk %.4s runs past the footer", (const char *)h); goto done; }
        const int daox = memcmp(h, "DAOX", 4) == 0, daoi = memcmp(h, "DAOI", 4) == 0;
        const int etn2 = memcmp(h, "ETN2", 4) == 0, etnf = memcmp(h, "ETNF", 4) == 0;
        if (memcmp(h, "END!", 4) == 0) ended = 1;
        else if (daox || daoi || etn2 || etnf) {
            free(buf);
            buf = malloc(size ? (size_t)size : 1);
            if (!buf || rd(r, at + 8, buf, (size_t)size)) { seterr(err, errlen, "NRG: a chunk does not read"); goto done; }
            if (daox || daoi) {
                const size_t w = daox ? 8 : 4, entry = 18 + 3 * w;
                if (size < 22 || buf[20] > buf[21] || buf[21] > MAX_TRACKS) { seterr(err, errlen, "NRG: a DAO chunk is damaged"); goto done; }
                const unsigned n = (unsigned)buf[21] - buf[20] + 1u;
                if (22 + (uint64_t)n * entry > size || nt + n > MAX_ALL_TRACKS) { seterr(err, errlen, "NRG: a DAO chunk is damaged"); goto done; }
                for (unsigned i = 0; i < n; ++i) {
                    const unsigned char *e = buf + 22 + (size_t)i * entry;
                    const uint64_t i0 = be(e + 18, (int)w), i1 = be(e + 18 + w, (int)w), end = be(e + 18 + 2 * w, (int)w);
                    t[nt].at = i0; t[nt].end = end; t[nt].size = (uint32_t)be(e + 12, 2);
                    if (i0 > i1 || i1 > end) { seterr(err, errlen, "NRG: track %zu's indexes are out of order", nt + 1); goto done; }
                    nt++;
                }
                ndao++;
            } else {
                const size_t w = etn2 ? 8 : 4, entry = 2 * w + 12;
                if (size % entry || nt + size / entry > MAX_ALL_TRACKS) { seterr(err, errlen, "NRG: an ETN chunk is damaged"); goto done; }
                for (size_t i = 0; i < size / entry; ++i) {
                    const unsigned char *e = buf + i * entry;
                    const uint64_t off = be(e, (int)w), len = be(e + w, (int)w);
                    const uint32_t mode = (uint32_t)be(e + 2 * w, 4);
                    if (len > UINT64_MAX - off) { seterr(err, errlen, "NRG: track %zu is out of range", nt + 1); goto done; }
                    t[nt].at = off; t[nt].end = off + len; t[nt].size = mode == 0 ? 2048 : 2352;
                    nt++;
                }
                netn++;
            }
        }
        at += 8 + size;
    }
    if (!ended) { seterr(err, errlen, "NRG: the chunk chain does not end"); goto done; }
    if (ndao && netn) { seterr(err, errlen, "NRG: both disc-at-once and track-at-once tables"); goto done; }
    vgarc_entry *e = calloc(nt ? nt : 1, sizeof *e);
    char (*names)[32] = malloc((nt ? nt : 1) * sizeof *names);
    if (!e || !names) { free(e); free(names); seterr(err, errlen, "NRG: out of memory"); goto done; }
    for (size_t i = 0; i < nt; ++i) {
        if (t[i].end > data_end) { free(e); free(names); seterr(err, errlen, "NRG: track %zu runs past the sectors", i + 1); goto done; }
        snprintf(names[i], sizeof names[i], "Track %02u.%s", (unsigned)(i + 1), t[i].size == 2048 ? "iso" : "bin");
        e[i].name = (const unsigned char *)names[i];
        e[i].name_n = strlen(names[i]);
        e[i].at = t[i].at;
        e[i].n = t[i].end - t[i].at;
        e[i].kind = VG_FILE;
    }
    rc = vgarc_emit(e, nt, VGARC_FLAT, VG_IN_CONTAINER, "nrg", fn, user, err, errlen);
    free(e);
    free(names);
done:
    free(t);
    free(buf);
    return rc;
}

const vg_plugin vg_plugin_nrg = {
    VG_PLUGIN_ABI, "NRG", 1,
    "Nero Burning ROM disc image (NER5 and NERO footers; DAO and TAO tables): its tracks, listed, not coded",
    nrg_recognise, nrg_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};
