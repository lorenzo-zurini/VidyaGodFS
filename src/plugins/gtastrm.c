/* gtastrm.c - the GTASTRM format plugin, version 1 (vgplugin.h): Grand Theft Auto: San Andreas's radio and cutscene
 * stream files (audio/STREAMS/<name> of the PC release: AA, ADVERTS, AMBIENCE, BEATS, CH, CO, CR, CUTSCENE, DS, HC, MH,
 * MR, NJ, RE, RG, TK; 16 files, 1.19 GB, 1,785 tracks). A coded format over xseg.h: the content is every track's Ogg
 * Vorbis file as it really is; the record keeps the track headers. It reads no side inputs.
 *
 * THE FORMAT (read from the 16 real files; the layout as the modding community describes it). The whole file is XORed
 * with a 16-byte key the game ships in its program (EA 3A C4 A1 9A A8 14 F3 48 B0 D7 23 9D E8 FF F1), the key's index
 * the byte's place in the file modulo 16. Decrypted, the file is TRACKS back to back, each an 8,068-byte header and an
 * Ogg Vorbis file: the header is 1,000 beat entries of 8 bytes (a time and a control word, for the radio's beat
 * tracking), then 8 length slots of 8 bytes (the Ogg file's size and its sample rate, 32-bit little-endian each; the
 * unused slots CD CD CD CD CD CD CD CD: exactly one slot is used, slot 0 or, in BEATS, slot 1), then 01 00 CD CD. The
 * last track ends at the file's end.
 *
 * Each track's Ogg file is a piece of codec kind 1 + p, where p is the key's index at the piece's first byte (the XOR of
 * a piece only needs that phase: 16 kinds, no parameters). Every piece decodes from its own bytes alone, so a read
 * restarts at the track (the largest is 7.1 MB).
 *
 * CONTENT: every track's Ogg file, decrypted, in file order. MEMBERS: every track by its place, "0000.ogg", "0001.ogg",
 * ... (more digits past 9999). RECORD LAYOUT GTASTRM/1 = xseg.h's XSEG/1 with magic "VGGTAST1": the gaps are the track
 * headers as they are (encrypted); no piece has parameters.
 *
 * Recognised: the first track's header decrypts as above (exactly one used length slot, the 01 00 CD CD tail) with "OggS"
 * after it, and the track inside the file. Refused when listing: a track whose header does not read so, a track past
 * the file's end, more than 1,048,576 tracks.
 */
#include "xseg.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "gtastrm"
#define GS_HEAD 8068u
#define GS_MAX (1u << 20)
static const char MAGIC[8] = { 'V', 'G', 'G', 'T', 'A', 'S', 'T', '1' };
static const unsigned char KEY[16] = { 0xEA, 0x3A, 0xC4, 0xA1, 0x9A, 0xA8, 0x14, 0xF3, 0x48, 0xB0, 0xD7, 0x23, 0x9D, 0xE8, 0xFF, 0xF1 };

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

/* ---- the codec: XOR from a phase (kind 1 + phase) -------------------------------------------------------------------- */

static void xor_from(const unsigned char *src, uint64_t n, unsigned phase, unsigned char *dst)
{
    for (uint64_t i = 0; i < n; ++i) dst[i] = (unsigned char)(src[i] ^ KEY[(phase + i) & 15]);
}
#define PHASE_CODEC(p) \
    static int d##p(void *ctx, const unsigned char *src, uint64_t n, unsigned char *dec, uint64_t dn, unsigned char **par, size_t *pn) \
    { (void)ctx; *par = NULL; *pn = 0; if (dn != n) return VG_ERR; xor_from(src, n, p, dec); return VG_OK; } \
    static int m##p(void *ctx, const unsigned char *dec, uint64_t dn, const unsigned char *par, size_t pn, unsigned char *out, uint64_t n) \
    { (void)ctx; (void)par; if (dn != n || pn) return VG_ERR; xor_from(dec, n, p, out); return VG_OK; }
PHASE_CODEC(0) PHASE_CODEC(1) PHASE_CODEC(2) PHASE_CODEC(3) PHASE_CODEC(4) PHASE_CODEC(5) PHASE_CODEC(6) PHASE_CODEC(7)
PHASE_CODEC(8) PHASE_CODEC(9) PHASE_CODEC(10) PHASE_CODEC(11) PHASE_CODEC(12) PHASE_CODEC(13) PHASE_CODEC(14) PHASE_CODEC(15)
static const xs_codec CODECS[17] = {
    { NULL, NULL }, { d0, m0 }, { d1, m1 }, { d2, m2 }, { d3, m3 }, { d4, m4 }, { d5, m5 }, { d6, m6 }, { d7, m7 },
    { d8, m8 }, { d9, m9 }, { d10, m10 }, { d11, m11 }, { d12, m12 }, { d13, m13 }, { d14, m14 }, { d15, m15 },
};

/* ---- the tracks ------------------------------------------------------------------------------------------------------ */

/* the track at `at`: its Ogg file's size, or -1 (why in err) */
static int track_at(const vg_reader *c, uint64_t at, uint64_t *ogg, char *err, size_t errlen)
{
    unsigned char h[GS_HEAD + 4];
    if (c->size - at < GS_HEAD + 4 || c->read(c->ctx, at, h, GS_HEAD + 4) != VG_OK) {
        seterr(err, errlen, "the track at %llu is cut short", (unsigned long long)at);
        return -1;
    }
    unsigned char d[GS_HEAD + 4];
    xor_from(h, GS_HEAD + 4, (unsigned)(at & 15), d);
    uint32_t len = 0;
    int used = 0;
    for (int s = 0; s < 8; ++s) {
        const uint32_t l = le32(d + 8000 + 8 * s);
        if (l != 0xCDCDCDCDu) { len = l; ++used; }
    }
    if (used != 1 || memcmp(d + 8064, "\x01\x00\xCD\xCD", 4) != 0 || memcmp(d + GS_HEAD, "OggS", 4) != 0) {
        seterr(err, errlen, "the track at %llu has no stream header (one length, 01 00 CD CD, then OggS)", (unsigned long long)at);
        return -1;
    }
    if (len < 4 || len > c->size - at - GS_HEAD) {
        seterr(err, errlen, "the track at %llu (%u bytes) runs past the file's end", (unsigned long long)at, len);
        return -1;
    }
    *ogg = len;
    return 0;
}

/* P NULL: only check */
static int parse(const vg_reader *c, xs_parse *P, char *err, size_t errlen)
{
    if (P) memset(P, 0, sizeof *P);
    uint64_t at = 0, ogg;
    uint32_t n = 0;
    while (at < c->size) {
        if (n == GS_MAX) { seterr(err, errlen, "more than %u tracks", GS_MAX); goto bad; }
        if (track_at(c, at, &ogg, err, errlen)) goto bad;
        if (P) {
            char nm[16];
            const int w = snprintf(nm, sizeof nm, "%04u.ogg", n);
            xs_add(P, nm, (size_t)w, at + GS_HEAD, ogg, ogg, 1 + (uint32_t)((at + GS_HEAD) & 15));
        }
        at += GS_HEAD + ogg;
        ++n;
    }
    if (n == 0) { seterr(err, errlen, "no tracks"); goto bad; }
    if (P && P->oom) { seterr(err, errlen, "out of memory"); goto bad; }
    return VG_OK;
bad:
    if (P) xs_parse_free(P);
    return VG_ERR;
}

static int gs_recognise(const vg_reader *c)
{
    uint64_t ogg;
    return c->size > GS_HEAD + 4 && track_at(c, 0, &ogg, NULL, 0) == 0;
}
static int gs_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    xs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = xs_list(&P, c->size, 0, WHO, fn, user, err, errlen);
    xs_parse_free(&P);
    return rc;
}
static int gs_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    xs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = xs_decode(c, &P, MAGIC, WHO, CODECS, 17, NULL, content, record, NULL, err, errlen);
    xs_parse_free(&P);
    return rc;
}
static uint64_t gs_encoded_size(const vg_reader *c, const vg_reader *r, char *e, size_t el) { return xs_encoded_size(MAGIC, WHO, c, r, e, el); }
static void *gs_encoder_open(const vg_reader *c, const vg_reader *r, char *e, size_t el)
{
    return xs_encoder_open(MAGIC, WHO, CODECS, 17, NULL, NULL, c, r, e, el);
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t gtastrm_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_gtastrm = {
    VG_PLUGIN_ABI, "GTASTRM", 1,
    "GTA San Andreas audio/STREAMS file: tracks of an 8,068-byte header and an Ogg Vorbis file, the whole XORed with the game's 16-byte key",
    gs_recognise, gs_list, gs_decode, gs_encoded_size, gs_encoder_open, xs_encode, xs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = gtastrm_record_kept
};

/* ---- record_kept (vgplugin.h): every track's codec (the key's phase, no parameters) is exact; RAW pieces keep their
 * bytes ---- */
static uint64_t gtastrm_record_kept(const vg_reader *record) { return xs_record_kept(MAGIC, record, 0x1FFFEu, NULL); }
