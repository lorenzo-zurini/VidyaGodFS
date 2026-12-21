/* rncpk.c - the RNC format plugin, version 1 (vgplugin.h): files packed by Rob Northen's ProPack, method 1 ("RNC\1":
 * Dungeon Keeper's DATA folder .DAT and .RAW files, and many 1990s games). A compression wrapper around one file. Segments, record
 * and listing: segrec.h. It reads no side inputs.
 *
 * THE FORMAT (big-endian). "RNC", the method (1), the decoded size, the packed size (32-bit each), a CRC-16 of the
 * decoded bytes and of the packed bytes, a leeway byte and a chunk count; then the packed stream (rnc.h), then whatever
 * else the file holds (nothing, in the files met).
 *
 * CONTENT: the decoded file. MEMBERS: one, "data".
 *
 * RECORD LAYOUT RNC/1 (segrec.h: blobs, table, head, trailer magic "VGRNC001"; no head). Segments: SR_RAW (the 18-byte
 * header, anything after the stream); K_WORDS (3): the stream made again from its words (rnc.h) and the decoded bytes,
 * its record the words then the stream's bytes past its last word (arg 0); or SR_KEEP. ProPack's packer is closed:
 * the words are what the record keeps of its decisions (the raw literal bytes come back from the content).
 *
 * Bounds: a decoded and a packed size of at most SR_MAX_SEG bytes.
 */
#include "rnc.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

enum { K_WORDS = SR_CODED };

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

static int head(const vg_reader *c, uint64_t *dn, uint64_t *pn)
{
    unsigned char h[18];
    if (c->size < 18 || sr_rd(c, 0, h, 18) != VG_OK || memcmp(h, "RNC\x01", 4)) return 0;
    *dn = be32(h + 4);
    *pn = be32(h + 8);
    return *dn <= SR_MAX_SEG && *pn <= SR_MAX_SEG && *pn >= 2 && *pn <= c->size - 18;
}

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_WORDS || s->arg != 0 || s->r_n > s->n) { sr_seterr(err, errlen, "rnc: a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    if (rnc1_build(rec, (size_t)s->r_n, content, (size_t)s->c_n, out, (size_t)s->n)) { sr_seterr(err, errlen, "rnc: the stream is not made again from its words"); return VG_ERR; }
    return VG_OK;
}

static const sr_plugin SP = { "rnc", { 'V', 'G', 'R', 'N', 'C', '0', '0', '1' }, 1, gen, NULL, NULL, g_check };

static int rnc_recognise(const vg_reader *c)
{
    uint64_t dn, pn;
    return head(c, &dn, &pn);
}

static int rnc_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint64_t dn, pn;
    if (!head(c, &dn, &pn)) { sr_seterr(err, errlen, "rnc: not a ProPack method 1 file (its header and sizes)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, "rnc: out of memory"); return VG_ERR; }
    int rc = sr_list_add(l, (const unsigned char *)"data", 4, 0, dn, err, errlen);
    if (rc == VG_OK) rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    return rc;
}

static int rnc_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t dn, pn;
    if (!head(c, &dn, &pn)) { sr_seterr(err, errlen, "rnc: not a ProPack method 1 file (its header and sizes)"); return VG_ERR; }
    int rc = VG_ERR;
    unsigned char *src = malloc((size_t)pn), *dec = malloc(dn ? (size_t)dn : 1), *words = malloc((size_t)pn);
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (!src || !dec || !words) { sr_seterr(err, errlen, "rnc: out of memory"); goto done; }
    if (sr_rd(c, 18, src, (size_t)pn) != VG_OK) { sr_seterr(err, errlen, "rnc: the file does not read"); goto done; }
    size_t wn = 0, used = 0;
    if (rnc1_split(src, (size_t)pn, dec, (size_t)dn, words, &wn, &used)) { sr_seterr(err, errlen, "rnc: the stream does not decode to its %llu bytes", (unsigned long long)dn); goto done; }
    memcpy(words + wn, src + used, (size_t)pn - used);   /* (the stream's bytes past its last word) */
    wn += (size_t)pn - used;
    if (sr_raw(b, c, 0, 18, err, errlen) != VG_OK) goto done;
    int r = sr_check(b, sr_build_count(b), K_WORDS, 0, src, pn, dec, dn, words, wn, err, errlen);
    if (r < 0) goto done;
    if (r && sr_put(b, K_WORDS, 0, pn, dec, dn, words, wn, err, errlen) != VG_OK) goto done;
    if (!r && sr_keep(b, src, pn, dec, dn, err, errlen) != VG_OK) goto done;
    if (sr_raw(b, c, 18 + pn, c->size - 18 - pn, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, r ? "rnc: made again from %llu bytes of words" : "rnc: kept", (unsigned long long)wn);
done:
    sr_build_free(b);
    free(src); free(dec); free(words);
    return rc;
}

static uint64_t rnc_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *rnc_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int rnc_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void rnc_encoder_close(void *e) { sr_enc_close(e); }

/* ---- arc-codecs (12-21): Rob Northen's ProPack ---- */
const vg_plugin vg_plugin_rnc = {
    VG_PLUGIN_ABI, "RNC", 1,
    "Rob Northen ProPack method 1 (\"RNC\\1\": Dungeon Keeper .dat .raw): the stream made again from its bit words (the packer is closed); record RNC/1",
    rnc_recognise, rnc_list, rnc_decode, rnc_encoded_size, rnc_encoder_open, rnc_encode, rnc_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
