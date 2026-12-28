/* easchl.c - the EASCHL format plugin, versions 1 and 2 (vgplugin.h): Electronic Arts' banks of SCHl audio streams, named
 * .big though they are no BIG archive (Need for Speed: Most Wanted's SOUND/SPEECH/copspeech.big and
 * SOUND/STREAMS/NISAudio.big, Underground 2's speech/UG2_Speech.big and speech/nisaudio.big inside SDATA/sdat.viv). A
 * listed-only format: every stream is one range of the bank (VG_IN_CONTAINER), so there is no decode and no encoder. It
 * reads no side inputs.
 *
 * THE FORMAT, as read from those banks: EA's audio streams ("ASF": the SCHl family, little-endian on PC) back to back.
 * A stream is a run of BLOCKS, each a 4-byte tag and its size (32-bit, the block's 8 header bytes included): a header
 * block "SCHl" (its PT patch: codec, rate, channels), a count block "SCCl", data blocks "SCDl" (EA-XA ADPCM: a lossy
 * codec's bits, which are the data), maybe others of the "SC?l" family, and an end block "SCEl". The game finds a stream
 * by its offset (its .csi/.idx/.evt beside the bank say which), so streams start on 256-byte boundaries in the banks
 * seen; the bytes between one stream's end and the next one's "SCHl" (zeros, or what memory held: 8 to 2388 bytes in the
 * banks seen) and the bytes after the last stream (zeros) belong to no stream and are kept with the bank as they are.
 *
 * MEMBERS: every stream, "<its offset in 8 or more lowercase hexadecimal digits>.asf" (its blocks, "SCHl" to "SCEl").
 * The next stream is the first "SCHl" after a stream's end whose blocks run to an "SCEl"; a stream whose blocks break
 * before its "SCEl" (a tag not "SC?l", a size under 8 or past the bank's end) refuses the bank.
 * Recognised: a stream at byte 0 whose blocks run to its "SCEl", and a second stream's "SCHl" within 64 KiB after it (a
 * lone stream is an audio file, not a bank).
 *
 * VERSION 2: also a first stream after a head of fewer than 64 KiB (the first "SCHl" there); the head stays in the bank.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EA_GAP_LOOK (64u << 10)   /* recognise: the second stream within this many bytes */
#define EA_CHUNK (64u << 10)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int rd(const vg_reader *c, uint64_t at, void *buf, size_t n)
{
    if (at > c->size || n > c->size - at) return VG_ERR;
    return n ? c->read(c->ctx, at, buf, n) : VG_OK;
}

/* The stream whose "SCHl" is at `at`: its end (just past its "SCEl") in *end. 1: a whole stream; 0: not one (*bad: the
 * offset where its blocks break). -1: a read failed. */
static int stream_at(const vg_reader *c, uint64_t at, uint64_t *end, uint64_t *bad)
{
    unsigned char h[8];
    uint64_t p = at;
    for (int first = 1;; first = 0) {
        if (c->size - p < 8) { *bad = p; return 0; }
        if (rd(c, p, h, 8) != VG_OK) return -1;
        const uint32_t n = rd32(h + 4);
        if (h[0] != 'S' || h[1] != 'C' || h[3] != 'l' || h[2] < 'A' || h[2] > 'Z' || n < 8 || n > c->size - p ||
            (first && h[2] != 'H') || (!first && h[2] == 'H')) { *bad = p; return 0; }
        p += n;
        if (h[2] == 'E') { *end = p; return 1; }
    }
}

/* The next "SCHl" at or after `from` (only within `look` bytes when look is not 0): its offset, or c->size when none. */
static uint64_t next_schl(const vg_reader *c, uint64_t from, uint64_t look, unsigned char *buf)
{
    uint64_t p = from, stop = look && c->size - from > look ? from + look : c->size;
    while (p + 4 <= stop) {
        size_t k = stop - p < EA_CHUNK + 3 ? (size_t)(stop - p) : EA_CHUNK + 3;
        if (rd(c, p, buf, k) != VG_OK) return c->size;
        for (size_t i = 0; i + 4 <= k; i++)
            if (buf[i] == 'S' && buf[i + 1] == 'C' && buf[i + 2] == 'H' && buf[i + 3] == 'l') return p + i;
        p += k - 3;
    }
    return c->size;
}

/* (version 2) where the first stream begins: 0, or the first "SCHl" within EA_GAP_LOOK bytes (a head before it, as
 * Need for Speed: Most Wanted's SOUND/PFDATA/MW_Music.mus has: FA CE A5 8C and zeros, 256 bytes). c->size when none. */
static uint64_t first_stream(const vg_reader *c, int v2, unsigned char *buf)
{
    uint64_t end, bad;
    if (stream_at(c, 0, &end, &bad) == 1 || !v2) return 0;
    const uint64_t at = next_schl(c, 0, EA_GAP_LOOK, buf);
    return at < c->size && stream_at(c, at, &end, &bad) == 1 ? at : c->size;
}

static int ea_recognise_v(const vg_reader *c, int v2)
{
    uint64_t end, bad;
    if (c->size < 16) return 0;
    unsigned char *b0 = malloc(EA_CHUNK + 3);
    if (!b0) return 0;
    const uint64_t at = first_stream(c, v2, b0);
    free(b0);
    if (at >= c->size || stream_at(c, at, &end, &bad) != 1 || end >= c->size) return 0;
    unsigned char *buf = malloc(EA_CHUNK + 3);
    if (!buf) return 0;
    const uint64_t nx = next_schl(c, end, EA_GAP_LOOK, buf);
    free(buf);
    return nx < c->size;
}
static int ea_recognise(const vg_reader *c) { return ea_recognise_v(c, 0); }
static int ea_recognise2(const vg_reader *c) { return ea_recognise_v(c, 1); }

typedef struct eastream { uint64_t at, n; } eastream;

static int ea_list_v(const vg_reader *c, int v2, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char *buf = malloc(EA_CHUNK + 3);
    eastream *s = NULL;
    char *names = NULL;
    vgarc_entry *e = NULL;
    size_t ns = 0, cap = 0;
    int rc = VG_ERR;
    if (!buf) { seterr(err, errlen, "easchl: out of memory"); goto done; }
    const uint64_t first = c->size < 16 ? 0 : first_stream(c, v2, buf);
    for (uint64_t p = first < c->size ? first : 0; p < c->size;) {
        uint64_t end, bad;
        const int r = stream_at(c, p, &end, &bad);
        if (r < 0) { seterr(err, errlen, "easchl: the bank does not read"); goto done; }
        if (r == 0) {
            if (p == first || p == 0) { seterr(err, errlen, "easchl: no SCHl stream at the bank's start"); goto done; }
            seterr(err, errlen, "easchl: the stream at %llu breaks at %llu before its SCEl", (unsigned long long)p, (unsigned long long)bad);
            goto done;
        }
        if (ns == cap) {
            cap = cap ? cap * 2 : 256;
            eastream *q = realloc(s, cap * sizeof *q);
            if (!q) { seterr(err, errlen, "easchl: out of memory"); goto done; }
            s = q;
        }
        if (ns >= VG_MAX_MEMBERS) { seterr(err, errlen, "easchl: more than %u streams", VG_MAX_MEMBERS); goto done; }
        s[ns].at = p; s[ns].n = end - p; ns++;
        p = next_schl(c, end, 0, buf);
    }
    if (ns < 2) { seterr(err, errlen, "easchl: a lone stream is no bank"); goto done; }
    names = malloc(ns * 20);
    e = calloc(ns, sizeof *e);
    if (!names || !e) { seterr(err, errlen, "easchl: out of memory"); goto done; }
    for (size_t i = 0; i < ns; i++) {
        char *nm = names + i * 20;
        e[i].name_n = (size_t)snprintf(nm, 20, "%08llx.asf", (unsigned long long)s[i].at);
        e[i].name = (const unsigned char *)nm;
        e[i].at = s[i].at; e[i].n = s[i].n;
    }
    rc = vgarc_emit(e, ns, VGARC_FLAT, VG_IN_CONTAINER, "easchl", fn, user, err, errlen);
done:
    free(e);
    free(names);
    free(s);
    free(buf);
    return rc;
}

static int ea_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return ea_list_v(c, 0, fn, user, err, errlen); }
static int ea_list2(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return ea_list_v(c, 1, fn, user, err, errlen); }

const vg_plugin vg_plugin_easchl = {
    VG_PLUGIN_ABI, "EASCHL", 1,
    "EA SCHl audio streams back to back (Need for Speed's speech and NIS .big banks), every stream listed by its offset",
    ea_recognise, ea_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

/* VERSION 2 (arc-audit, 12-22) lists as version 1, and a bank whose first stream follows a head of fewer than 64 KiB
 * (Need for Speed: Most Wanted's MW_Music.mus: a 256-byte head, then 534 MB of streams). The head is in no member. */
const vg_plugin vg_plugin_easchl2 = {
    VG_PLUGIN_ABI, "EASCHL", 2,
    "EA SCHl audio streams back to back, as version 1, and after a head (Need for Speed: Most Wanted's interactive music)",
    ea_recognise2, ea_list2, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
