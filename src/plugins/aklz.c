/* aklz.c - the AKLZ format plugin, version 1 (vgplugin.h): Sega's AKLZ compressed files (Skies of Arcadia Legends,
 * GameCube: its .mld, .mlk, .mll, .sml, .sct, .gvr, .dat files). A compression wrapper around one file. Segments, record
 * and listing: segrec.h. It reads no side inputs.
 *
 * THE FORMAT. "AKLZ~?Qd=\xCC\xCC\xCD" (12 bytes), the decoded size (32-bit big-endian), then one LZSS stream to the
 * file's end, as Haruhiko Okumura's LZSS.C writes it (lzsst.h: lzsst_ok_abs): a 4096-byte ring whose first 4078 places
 * are zeros, matches of 3 to 18 bytes by their absolute ring place, flag bytes low bit first, bit set = a literal.
 * LZSS.C made the streams: lzsst_ok_abs with zeros makes every one met bit for bit.
 *
 * CONTENT: the decoded file. MEMBERS: one, "data".
 *
 * RECORD LAYOUT AKLZ/1 (segrec.h: blobs, table, head, trailer magic "VGAKLZ01"; no head). Segments: SR_RAW (the 16-byte
 * header); K_LZ (3): the stream as lzsst_ok_abs makes it from the content (arg 0, no record bytes), or SR_KEEP (a stream
 * it does not make again: kept, its decoded bytes still the content).
 *
 * Bounds: a decoded size of at most SR_MAX_SEG bytes, a stream of at most SR_MAX_SEG bytes.
 */
#include "lzsst.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

enum { K_LZ = SR_CODED };
static const unsigned char MAGIC[12] = { 'A', 'K', 'L', 'Z', '~', '?', 'Q', 'd', '=', 0xCC, 0xCC, 0xCD };

static int head(const vg_reader *c, uint64_t *dn)
{
    unsigned char h[16];
    if (c->size < 17 || sr_rd(c, 0, h, 16) != VG_OK || memcmp(h, MAGIC, 12)) return 0;
    *dn = (uint64_t)h[12] << 24 | (uint64_t)h[13] << 16 | (uint64_t)h[14] << 8 | h[15];
    return *dn <= SR_MAX_SEG && c->size - 16 <= SR_MAX_SEG;
}

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_LZ || s->arg != 0 || s->r_n != 0) { sr_seterr(err, errlen, "aklz: a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i; (void)rec;
    if (lzsst_ok_abs(state, content, (size_t)s->c_n, 0, out, (size_t)s->n) != s->n) { sr_seterr(err, errlen, "aklz: the stream is not made again"); return VG_ERR; }
    return VG_OK;
}

static void *g_new(const unsigned char *h, size_t hn, char *err, size_t errlen)
{
    (void)h;
    if (hn) { sr_seterr(err, errlen, "aklz: the record's head does not read"); return NULL; }
    lzsst *w = lzsst_new();
    if (!w) sr_seterr(err, errlen, "aklz: out of memory");
    return w;
}

static void g_free(void *s) { lzsst_free(s); }

static const sr_plugin SP = { "aklz", { 'V', 'G', 'A', 'K', 'L', 'Z', '0', '1' }, 1, gen, g_new, g_free, g_check };

static int aklz_recognise(const vg_reader *c)
{
    uint64_t dn;
    return head(c, &dn);
}

static int aklz_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint64_t dn;
    if (!head(c, &dn)) { sr_seterr(err, errlen, "aklz: not an AKLZ file (its magic and sizes)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, "aklz: out of memory"); return VG_ERR; }
    int rc = sr_list_add(l, (const unsigned char *)"data", 4, 0, dn, err, errlen);
    if (rc == VG_OK) rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    return rc;
}

static int aklz_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t dn;
    if (!head(c, &dn)) { sr_seterr(err, errlen, "aklz: not an AKLZ file (its magic and sizes)"); return VG_ERR; }
    int rc = VG_ERR;
    const size_t n = (size_t)(c->size - 16);
    unsigned char *src = malloc(n), *dec = malloc(dn ? (size_t)dn : 1);
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (!src || !dec) { sr_seterr(err, errlen, "aklz: out of memory"); goto done; }
    if (sr_rd(c, 16, src, n) != VG_OK) { sr_seterr(err, errlen, "aklz: the file does not read"); goto done; }
    if (lzsst_ok_abs_decode(src, n, 0, dec, (size_t)dn) == SIZE_MAX) { sr_seterr(err, errlen, "aklz: the stream does not decode to its %llu bytes", (unsigned long long)dn); goto done; }
    if (sr_raw(b, c, 0, 16, err, errlen) != VG_OK) goto done;
    int r = sr_check(b, sr_build_count(b), K_LZ, 0, src, n, dec, dn, NULL, 0, err, errlen);
    if (r < 0) goto done;
    if (r && sr_put(b, K_LZ, 0, n, dec, dn, NULL, 0, err, errlen) != VG_OK) goto done;
    if (!r && sr_keep(b, src, n, dec, dn, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, r ? "aklz: made again" : "aklz: kept");
done:
    sr_build_free(b);
    free(src); free(dec);
    return rc;
}

static uint64_t aklz_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *aklz_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int aklz_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void aklz_encoder_close(void *e) { sr_enc_close(e); }

/* ---- arc-codecs (12-21): Sega's AKLZ ---- */
/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t aklz_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_aklz = {
    VG_PLUGIN_ABI, "AKLZ", 1,
    "Sega AKLZ compressed file (Skies of Arcadia Legends): its LZSS made again as LZSS.C makes it; record AKLZ/1",
    aklz_recognise, aklz_list, aklz_decode, aklz_encoded_size, aklz_encoder_open, aklz_encode, aklz_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = aklz_record_kept
};

/* ---- record_kept (vgplugin.h): K_LZ is lzsst_ok_abs's stream (no record bytes): exact; SR_KEEP keeps its bytes ---- */
static uint64_t aklz_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 1u, NULL); }
