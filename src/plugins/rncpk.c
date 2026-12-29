/* rncpk.c - the RNC format plugin, versions 1 and 2 (vgplugin.h): files packed by Rob Northen's ProPack, method 1 ("RNC\1":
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
 * RECORD LAYOUT RNC/2 (segrec.h; trailer magic "VGRNC002"; no head). Segments: SR_RAW as in RNC/1; K_PACK (4): the
 * stream made again by ProPack's packer (propack.h) from the decoded bytes, arg the packer (1 the first, 2 the second),
 * its record: a byte (the 2 lead bits, plus 4 when the stream's last word was written whole), a varint count of chunk sizes then each size as a varint (the second packer;
 * the last chunk is what is left), a varint length of the corrections then the corrections, then the stream's bytes
 * past its last word; else K_WORDS (3) as in RNC/1; or SR_KEEP. Version 1 stays as it was.
 *
 * RECORD LAYOUT RNC/3 (arc-smallclosed2, 12-29; segrec.h; trailer magic "VGRNC003"; no head). NO FALLBACK (USER 12-28): a
 * stream is made again by one of ProPack's packers from the decoded bytes and parameters only, or the file is REFUSED.
 * Segments: SR_RAW as in RNC/1 (the 18-byte header, anything after the stream); K_PACK3 (5): the stream, arg the packer:
 * 1 the first packer with no corrections and 2 the second packer with its chunk sizes and no corrections (version 2's
 * exact paths, carried), 3 the second packer pinned (propack.h: no corrections, no chunk sizes; Dungeon Keeper's Steam
 * depot), 4 the first packer pinned (propack.h; KeeperFX's copy of the DATA, LEVELS and campaign files). A stream whose
 * chunks are all 8,192 bytes (the last no more) is tried by packers 4, 1, 3 then 2, any other by 3 then 2. Its record: the lead byte (the 2 lead bits, plus 4 when the last word was written whole); for packer 2 a varint
 * count of chunk sizes then each size as a varint (the last chunk is what is left); then the stream's bytes past its last
 * word. record_kept: 0 (every byte a parameter or layout). A stream that does not decode is refused (the file stays
 * whole, as it was shipped). Seeking: a stream is made whole from its start (no restart points; at most SR_MAX_SEG).
 *
 * Bounds: a decoded and a packed size of at most SR_MAX_SEG bytes.
 */
#include "propack.h"
#include "rnc.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

enum { K_WORDS = SR_CODED, K_PACK = SR_CODED + 1, K_PACK3 = SR_CODED + 2 };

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

/* version 2 */

static int g2_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind == K_PACK) {
        if ((s->arg != PROPACK_FIRST && s->arg != PROPACK_SECOND) || s->r_n < 2) { sr_seterr(err, errlen, "rnc: a segment's sizes do not fit its kind"); return VG_ERR; }
        return VG_OK;
    }
    return g_check(s, err, errlen);
}

static int rd_v(const unsigned char *p, size_t n, size_t *q, uint64_t *v)
{
    uint64_t x = 0;
    for (unsigned sh = 0; sh < 64; sh += 7) {
        if (*q >= n) return -1;
        unsigned char c = p[(*q)++];
        x |= (uint64_t)(c & 127) << sh;
        if (!(c & 128)) { *v = x; return 0; }
    }
    return -1;
}

static void wr_v(unsigned char *p, size_t *n, uint64_t v)
{
    while (v >= 128) { p[(*n)++] = (unsigned char)(v | 128); v >>= 7; }
    p[(*n)++] = (unsigned char)v;
}

static int gen2(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    if (s->kind != K_PACK) return gen(NULL, src, i, s, content, rec, out, err, errlen);
    size_t rn = (size_t)s->r_n, q = 1;
    uint64_t nch, cn;
    uint32_t *ch = NULL;
    int rc = VG_ERR;
    if (rd_v(rec, rn, &q, &nch) || nch > rn) goto bad;
    ch = malloc((size_t)(nch ? nch : 1) * sizeof *ch);
    if (!ch) { sr_seterr(err, errlen, "rnc: out of memory"); return VG_ERR; }
    for (uint64_t k = 0; k < nch; ++k) {
        uint64_t v;
        if (rd_v(rec, rn, &q, &v) || v > 0xffffffffu) goto bad;
        ch[k] = (uint32_t)v;
    }
    if (rd_v(rec, rn, &q, &cn) || cn > rn - q) goto bad;
    const unsigned char *corr = rec + q, *tail = rec + q + cn;
    size_t tn = rn - q - (size_t)cn;
    if (tn > s->n) goto bad;
    size_t m = propack_build(state, (int)s->arg, rec[0], ch, (size_t)nch, content, (size_t)s->c_n, corr, (size_t)cn, out, (size_t)s->n);
    if (m != s->n - tn) goto bad;
    memcpy(out + m, tail, tn);
    rc = VG_OK;
    goto done;
bad:
    sr_seterr(err, errlen, "rnc: the stream is not made again by ProPack's packer from its record");
done:
    free(ch);
    return rc;
}

static void *g2_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n) { sr_seterr(err, errlen, "rnc: the record's head does not read"); return NULL; }
    propack *w = propack_new();
    if (!w) sr_seterr(err, errlen, "rnc: out of memory");
    return w;
}

static void g2_free(void *state) { propack_free(state); }

static const sr_plugin SP2 = { "rnc", { 'V', 'G', 'R', 'N', 'C', '0', '0', '2' }, 2, gen2, g2_new, g2_free, g2_check };

/* the K_PACK record for packer `model` (malloc'd), or NULL when its shape does not fit */
static unsigned char *pack_record(propack *w, int model, const unsigned char *src, size_t pn, size_t used, const unsigned char *dec,
                                  size_t dn, size_t *rn)
{
    unsigned lead;
    uint32_t *ch;
    size_t nch, cn;
    unsigned char *corr;
    if (propack_corrections(w, model, src, pn, dec, dn, &lead, &ch, &nch, &corr, &cn)) return NULL;
    unsigned char *r = malloc(1 + 10 + nch * 5 + 10 + cn + (pn - used));
    if (r) {
        size_t n = 0;
        r[n++] = (unsigned char)lead;
        wr_v(r, &n, nch);
        for (size_t k = 0; k < nch; ++k) wr_v(r, &n, ch[k]);
        wr_v(r, &n, cn);
        memcpy(r + n, corr, cn); n += cn;
        memcpy(r + n, src + used, pn - used); n += pn - used;
        *rn = n;
    }
    free(ch); free(corr);
    return r;
}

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

static int rnc_decode_v(const vg_reader *c, int v2, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t dn, pn;
    if (!head(c, &dn, &pn)) { sr_seterr(err, errlen, "rnc: not a ProPack method 1 file (its header and sizes)"); return VG_ERR; }
    int rc = VG_ERR;
    unsigned char *src = malloc((size_t)pn), *dec = malloc(dn ? (size_t)dn : 1), *words = malloc((size_t)pn);
    unsigned char *pr[2] = { NULL, NULL };
    size_t prn[2] = { 0, 0 };
    int how = 0;   /* 1, 2: by packer 1, 2; 3: by words; 0: kept */
    propack *w = NULL;
    sr_build *b = sr_build_new(v2 ? &SP2 : &SP, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (!src || !dec || !words) { sr_seterr(err, errlen, "rnc: out of memory"); goto done; }
    if (sr_rd(c, 18, src, (size_t)pn) != VG_OK) { sr_seterr(err, errlen, "rnc: the file does not read"); goto done; }
    size_t wn = 0, used = 0;
    if (rnc1_split(src, (size_t)pn, dec, (size_t)dn, words, &wn, &used)) { sr_seterr(err, errlen, "rnc: the stream does not decode to its %llu bytes", (unsigned long long)dn); goto done; }
    memcpy(words + wn, src + used, (size_t)pn - used);   /* (the stream's bytes past its last word) */
    wn += (size_t)pn - used;
    if (sr_raw(b, c, 0, 18, err, errlen) != VG_OK) goto done;
    if (v2) {
        /* the first packer, else the second */
        w = propack_new();
        if (!w) { sr_seterr(err, errlen, "rnc: out of memory"); goto done; }
        for (int m = 0; m < 2 && !how; ++m) {
            pr[m] = pack_record(w, m + 1, src, (size_t)pn, used, dec, (size_t)dn, &prn[m]);
            if (!pr[m]) continue;
            int r = sr_check(b, sr_build_count(b), K_PACK, (uint32_t)(m + 1), src, pn, dec, dn, pr[m], prn[m], err, errlen);
            if (r < 0) goto done;
            if (r) {
                if (sr_put(b, K_PACK, (uint32_t)(m + 1), pn, dec, dn, pr[m], prn[m], err, errlen) != VG_OK) goto done;
                how = m + 1;
            }
        }
    }
    if (!how) {
        int r = sr_check(b, sr_build_count(b), K_WORDS, 0, src, pn, dec, dn, words, wn, err, errlen);
        if (r < 0) goto done;
        if (r && sr_put(b, K_WORDS, 0, pn, dec, dn, words, wn, err, errlen) != VG_OK) goto done;
        if (!r && sr_keep(b, src, pn, dec, dn, err, errlen) != VG_OK) goto done;
        how = r ? 3 : 0;
    }
    if (sr_raw(b, c, 18 + pn, c->size - 18 - pn, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) {
        if (how == 1 || how == 2) sr_seterr(err, errlen, "rnc: made again by ProPack's %s packer from %llu bytes of record", how == 1 ? "first" : "second", (unsigned long long)prn[how - 1]);
        else sr_seterr(err, errlen, how ? "rnc: made again from %llu bytes of words" : "rnc: kept", (unsigned long long)wn);
    }
done:
    sr_build_free(b);
    propack_free(w);
    free(pr[0]); free(pr[1]);
    free(src); free(dec); free(words);
    return rc;
}

static int rnc_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return rnc_decode_v(c, 0, content, record, err, errlen); }
static int rnc2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return rnc_decode_v(c, 1, content, record, err, errlen); }

static uint64_t rnc_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *rnc_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int rnc_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void rnc_encoder_close(void *e) { sr_enc_close(e); }

/* ---- arc-codecs (12-21): Rob Northen's ProPack ---- */
/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t rnc_record_kept(const vg_reader *record);
static uint64_t rnc2_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_rnc = {
    VG_PLUGIN_ABI, "RNC", 1,
    "Rob Northen ProPack method 1 (\"RNC\\1\": Dungeon Keeper .dat .raw): the stream made again from its bit words (the packer is closed); record RNC/1",
    rnc_recognise, rnc_list, rnc_decode, rnc_encoded_size, rnc_encoder_open, rnc_encode, rnc_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = rnc_record_kept
};

static uint64_t rnc2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP2, content, record, err, errlen); }
static void *rnc2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP2, content, record, err, errlen); }

/* ---- arc-codecs-b (12-22): ProPack's packers ---- */
const vg_plugin vg_plugin_rnc2 = {
    VG_PLUGIN_ABI, "RNC", 2,
    "Rob Northen ProPack method 1 (\"RNC\\1\": Dungeon Keeper .dat .raw): the stream made again as ProPack's packer makes it (two packers inferred), steered by a few corrections; else from its bit words; record RNC/2",
    rnc_recognise, rnc_list, rnc2_decode, rnc2_encoded_size, rnc2_encoder_open, rnc_encode, rnc_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = rnc2_record_kept
};

/* ---- version 3 (arc-smallclosed2): ProPack's packers with no corrections; no fallback ---- */

static int g3_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_PACK3 || s->arg < 1 || s->arg > 4 || s->r_n < 1 || s->r_n > s->n) { sr_seterr(err, errlen, "rnc: a segment of a kind version 3 does not write"); return VG_ERR; }
    return VG_OK;
}

static int gen3(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    size_t rn = (size_t)s->r_n, q = 1;
    uint64_t nch = 0;
    uint32_t *ch = NULL;
    int rc = VG_ERR;
    if (rn < 1 || rec[0] > 7) goto bad;
    if (s->arg == 2) {
        if (rd_v(rec, rn, &q, &nch) || nch > rn) goto bad;
        ch = malloc((size_t)(nch ? nch : 1) * sizeof *ch);
        if (!ch) { sr_seterr(err, errlen, "rnc: out of memory"); return VG_ERR; }
        for (uint64_t k = 0; k < nch; ++k) {
            uint64_t v;
            if (rd_v(rec, rn, &q, &v) || v > 0xffffffffu) goto bad;
            ch[k] = (uint32_t)v;
        }
    }
    {
        const size_t tn = rn - q;
        if (tn > s->n) goto bad;
        size_t m = s->arg == 3 ? propack_build3(state, rec[0], content, (size_t)s->c_n, out, (size_t)s->n)
                 : s->arg == 5 ? propack_build5(state, rec[0], content, (size_t)s->c_n, out, (size_t)s->n)   /* (version 4) */
                               : propack_build(state, (int)s->arg, rec[0], ch, (size_t)nch, content, (size_t)s->c_n, NULL, 0, out, (size_t)s->n);   /* (arg 4: PROPACK_FIRST4) */
        if (m != s->n - tn) goto bad;
        memcpy(out + m, rec + q, tn);
    }
    rc = VG_OK;
    goto done;
bad:
    sr_seterr(err, errlen, "rnc: the stream is not made again by ProPack's packer from its record");
done:
    free(ch);
    return rc;
}

static const sr_plugin SP3 = { "rnc", { 'V', 'G', 'R', 'N', 'C', '0', '0', '3' }, 3, gen3, g2_new, g2_free, g3_check };

/* the K_PACK3 record for packer `model` (malloc'd; *rn its size): the lead byte, the chunk sizes (packer 2), the stream's
 * bytes past its last word */
static unsigned char *pack3_record(int model, unsigned lead, const uint32_t *ch, size_t nch, const unsigned char *src, size_t pn, size_t used, size_t *rn)
{
    if (model != 2) nch = 0;
    unsigned char *r = malloc(1 + 10 + nch * 5 + (pn - used));
    if (r) {
        size_t n = 0;
        r[n++] = (unsigned char)lead;
        if (model == 2) { wr_v(r, &n, nch); for (size_t k = 0; k < nch; ++k) wr_v(r, &n, ch[k]); }
        memcpy(r + n, src + used, pn - used); n += pn - used;
        *rn = n;
    }
    return r;
}

static int rnc_decode_v34(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen, int v4);
static int rnc3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return rnc_decode_v34(c, content, record, err, errlen, 0); }
static const sr_plugin SP4;

/* versions 3 and 4 (v4: layout RNC/4 and packer 5 tried after the others) */
static int rnc_decode_v34(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen, int v4)
{
    uint64_t dn, pn;
    if (!head(c, &dn, &pn)) { sr_seterr(err, errlen, "rnc: not a ProPack method 1 file (its header and sizes)"); return VG_ERR; }
    int rc = VG_ERR, how = 0;
    unsigned char *src = malloc((size_t)pn), *dec = malloc(dn ? (size_t)dn : 1), *words = malloc((size_t)pn);
    propack *w = propack_new();
    sr_build *b = sr_build_new(v4 ? &SP4 : &SP3, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (!src || !dec || !words || !w) { sr_seterr(err, errlen, "rnc: out of memory"); goto done; }
    if (sr_rd(c, 18, src, (size_t)pn) != VG_OK) { sr_seterr(err, errlen, "rnc: the file does not read"); goto done; }
    size_t wn = 0, used = 0;
    if (rnc1_split(src, (size_t)pn, dec, (size_t)dn, words, &wn, &used)) { sr_seterr(err, errlen, "rnc: the stream does not decode to its %llu bytes", (unsigned long long)dn); goto done; }
    if (sr_raw(b, c, 0, 18, err, errlen) != VG_OK) goto done;
    /* the stream's shape: its lead bits and chunk sizes; chunks of 8,192 bytes are the first packer's (pinned, else
     * version 2's), any other the second's (pinned, else version 2's with the chunk sizes) */
    unsigned lead = 0;
    int whole = 0;
    rnc1_item *it = NULL;
    size_t ni = 0, used2 = 0;
    uint32_t *ch = NULL;
    size_t nch = 0;
    int first_shape = 1;
    {
        unsigned char *out = malloc(dn ? (size_t)dn : 1);
        if (!out || rnc1_items(src, (size_t)pn, out, (size_t)dn, &lead, &it, &ni, &used2, &whole)) { free(out); free(it); sr_seterr(err, errlen, "rnc: the stream's items do not read"); goto done; }
        free(out);
        if (whole) lead |= PROPACK_WHOLE;
        ch = malloc((ni ? ni : 1) * sizeof *ch);
        if (!ch) { free(it); sr_seterr(err, errlen, "rnc: out of memory"); goto done; }
        uint64_t r = 0, cs = 0;
        for (size_t i = 0; i < ni; ++i) {
            if (it[i].first && i) ch[nch++] = (uint32_t)(r - cs), cs = r;
            r += (uint64_t)it[i].run + it[i].len;
        }
        for (size_t k = 0; k < nch; ++k) if (ch[k] != 8192) first_shape = 0;
        if (dn - cs > 8192) first_shape = 0;
        free(it);
    }
    static const int both[5] = { 4, 1, 3, 2, 5 }, second[3] = { 3, 2, 5 };   /* (packer 5: version 4 only, last) */
    const int *order = first_shape ? both : second, norder = (first_shape ? 4 : 2) + (v4 ? 1 : 0);
    for (int k = 0; k < norder && !how; ++k) {
        size_t prn = 0;
        unsigned char *pr = pack3_record(order[k], lead, ch, nch, src, (size_t)pn, used, &prn);
        if (!pr) { free(ch); sr_seterr(err, errlen, "rnc: out of memory"); goto done; }
        int r = sr_check(b, sr_build_count(b), K_PACK3, (uint32_t)order[k], src, pn, dec, dn, pr, prn, err, errlen);
        if (r > 0 && sr_put(b, K_PACK3, (uint32_t)order[k], pn, dec, dn, pr, prn, err, errlen) != VG_OK) r = -1;
        free(pr);
        if (r < 0) { free(ch); goto done; }
        if (r) how = order[k];
    }
    free(ch);
    if (!how) { sr_seterr(err, errlen, "rnc: no ProPack packer here makes this stream with no corrections (a plugin gap)"); goto done; }
    if (sr_raw(b, c, 18 + pn, c->size - 18 - pn, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, "rnc: made again by ProPack's %s", how == 5 ? "second packer at its window's edge" : how == 4 ? "first packer (pinned)" : how == 3 ? "second packer (pinned)" : how == 1 ? "first packer" : "second packer with its chunk sizes");
done:
    sr_build_free(b);
    propack_free(w);
    free(src); free(dec); free(words);
    return rc;
}

static uint64_t rnc3_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP3, content, record, err, errlen); }
static void *rnc3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP3, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, "rnc: a version 3 record keeps no stream"); return NULL; }
    return e;
}
static uint64_t rnc3_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_rnc3 = {
    VG_PLUGIN_ABI, "RNC", 3,
    "Rob Northen ProPack method 1 (\"RNC\\1\": Dungeon Keeper .dat .raw): the stream made again by ProPack's packers from the decoded file alone (the second packer pinned); any other refused; record RNC/3",
    rnc_recognise, rnc_list, rnc3_decode, rnc3_encoded_size, rnc3_encoder_open, rnc_encode, rnc_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = rnc3_record_kept
};

/* ---- version 4 (arc-misc5, 12-29): version 3's packers, every one, and the second packer at its window's edge ----
 * RECORD LAYOUT RNC/4 (segrec.h; trailer magic "VGRNC004"; no head): RNC/3's, with K_PACK3's arg 5 besides 1 to 4: the
 * second packer as model 3 with the three rules of the position 32,768 back (propack.h, propack_build5), its record as
 * packer 3's (the lead byte, the stream's bytes past its last word). Packers are tried as version 3 tries them (4, 1, 3,
 * 2 for a stream of 8,192-byte chunks, else 3, 2), then 5; the first that makes the stream names the segment. Found on
 * the 13 files of Dungeon Keeper's Steam depot version 3 refuses (FRAC01.DAT, FRAC07.DAT, TMAPA000.DAT, TMAPA001.DAT,
 * levels MAP00003.WIB, MAP00008.OWN, MAP00009.OWN, MAP00009.WIB, MAP00016.DAT, MAP00019.WIB, MAP00020.DAT, MAP00053.OWN,
 * MAP00076.DAT): packer 5 makes all 13, and 490 of the depot's 491 (GMAPHI.RAW is packer 3's). No fallback, no
 * corrections: a stream no packer makes is refused. record_kept: 0 for RNC/4. */
static int g4_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_PACK3 || s->arg < 1 || s->arg > 5 || s->r_n < 1 || s->r_n > s->n) { sr_seterr(err, errlen, "rnc: a segment of a kind version 4 does not write"); return VG_ERR; }
    return VG_OK;
}
static const sr_plugin SP4 = { "rnc", { 'V', 'G', 'R', 'N', 'C', '0', '0', '4' }, 3, gen3, g2_new, g2_free, g4_check };
static int rnc4_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return rnc_decode_v34(c, content, record, err, errlen, 1); }
static uint64_t rnc4_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP4, content, record, err, errlen); }
static void *rnc4_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP4, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, "rnc: a version 4 record keeps no stream"); return NULL; }
    return e;
}
static uint64_t rnc4_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_rnc4 = {
    VG_PLUGIN_ABI, "RNC", 4,
    "Rob Northen ProPack method 1 (\"RNC\\1\": Dungeon Keeper .dat .raw): as version 3, and the second packer at its window's edge (the position 32,768 back); any other refused; record RNC/4",
    rnc_recognise, rnc_list, rnc4_decode, rnc4_encoded_size, rnc4_encoder_open, rnc_encode, rnc_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = rnc4_record_kept
};

/* ---- record_kept (vgplugin.h): K_WORDS keeps the packer's words (its decisions); a K_PACK record (layout 2) keeps its
 * corrections, its lead byte, chunk sizes and the bytes past the last word being parameters; SR_KEEP keeps its
 * bytes ---- */
static uint64_t rnc_kept_seg(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n)
{
    (void)head; (void)head_n;
    if (s->kind != K_PACK) return s->r_n;
    unsigned char *r = sr_seg_bytes(s, record);
    if (!r) return UINT64_MAX;
    size_t rn = (size_t)s->r_n, i = 1;
    uint64_t nc, v, nk = UINT64_MAX;
    if (rn >= 1 && !sr_get_v(r, rn, &i, &nc) && nc <= rn) {
        uint64_t k = 0;
        for (; k < nc; ++k) if (sr_get_v(r, rn, &i, &v)) break;
        if (k == nc && !sr_get_v(r, rn, &i, &v) && v <= rn - i) nk = v;
    }
    free(r);
    return nk;
}
static uint64_t rnc_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 0, NULL); }
static uint64_t rnc2_record_kept(const vg_reader *record) { return sr_record_kept(&SP2, record, 0, rnc_kept_seg); }

/* RNC/3: K_PACK3 (coded kind 2) is exact; a record with any other kept segment is not version 3's (its encoder refuses it) */
static uint64_t rnc3_record_kept(const vg_reader *record) { return sr_record_kept(&SP3, record, 1u << 2, NULL); }

/* RNC/4: as RNC/3 */
static uint64_t rnc4_record_kept(const vg_reader *record) { return sr_record_kept(&SP4, record, 1u << 2, NULL); }
