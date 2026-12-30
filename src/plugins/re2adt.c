/* re2adt.c - two format plugins (vgplugin.h) for Resident Evil 2 (PC)'s compressed files, both coded over re2lz.h
 * (Capcom's LZ + Huffman streams). Segments, record and listing: segrec.h. Neither reads side inputs.
 *
 * RE2ADT 1: an .adt file (Common/data, Common/file: backgrounds, fonts, maps): one re2lz stream, then any bytes after
 *   its end (none in the real files). CONTENT: the decoded file (a TIM image). MEMBERS: one, "data".
 *   RECORD LAYOUT RE2ADT/1 (trailer magic "VGRE2A01"; no head): K_RE2 (3): the stream, made again by re2lz_encode from
 *   the content and the segment's record bytes (re2lz.h's record: the 4 skipped bytes, each block's code-length bits,
 *   the parse's fixes against the lazy longest-match predictor), arg 0; SR_KEEP: a stream not made again (kept); SR_RAW:
 *   the bytes after the stream (none can be: recognised only when the stream decodes to one byte or more and ends at
 *   the file's last byte, within 64 MiB; any 6 bytes whose fifth and sixth are zero would otherwise be an empty one).
 *
 * RE2BIN 2: Common/bin's offset tables (espdat1.bin, espdat2.bin, itemdata.bin, roomcut.bin), RE2BIN 1's layout
 *   (smallarc.c: a table of 32-bit offsets at 0, the first one the table's size, 0 an empty slot, the others never going
 *   down, each slot's data running to the next larger offset or the end) with every entry decoded: members
 *   "<slot, 4 digits>.bin" (as RE2BIN 1 names them), each the entry's decoded bytes. RECORD LAYOUT RE2BIN/2 (trailer
 *   magic "VGRE2B02"; no head): SR_RAW (the table); per entry K_RE2 as above, or SR_KEEP (an entry that is no stream:
 *   kept as it is, its member then its stored bytes); SR_RAW bytes after a stream inside its entry.
 *
 * Recognised (both RE2BIN versions, arc-recognise 12-22): the table as above and its first entry one whole stream.
 *
 * Bounds: a stream decodes to at most 64 MiB (SR_MAX_SEG); a table of 16 to 16384 slots.
 */
#include "re2lz.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { K_RE2 = SR_CODED };
#define DEC_MAX SR_MAX_SEG
#define RATIO 1100u   /* a stream makes at most 258 bytes of two bits */

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_RE2 || s->arg != 0 || s->r_n < 4) { sr_seterr(err, errlen, "re2: a segment's kind or sizes do not fit"); return VG_ERR; }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    if (re2lz_encode(content, (size_t)s->c_n, rec, (size_t)s->r_n, out, (size_t)s->n) != s->n) {
        sr_seterr(err, errlen, "re2: a stream is not made again");
        return VG_ERR;
    }
    return VG_OK;
}

static void *g_new(const unsigned char *h, size_t hn, char *err, size_t errlen)
{
    (void)h;
    if (hn) { sr_seterr(err, errlen, "re2: the record's head does not read"); return NULL; }
    return (void *)1;   /* (no state) */
}

static void g_free(void *s) { (void)s; }

static const sr_plugin SPA = { "re2adt", { 'V', 'G', 'R', 'E', '2', 'A', '0', '1' }, 1, gen, g_new, g_free, g_check };
static const sr_plugin SPB = { "re2bin", { 'V', 'G', 'R', 'E', '2', 'B', '0', '2' }, 1, gen, g_new, g_free, g_check };

/* one stream: the container's bytes [at, at + n): K_RE2, or SR_KEEP / SR_STORED when it is none we make again.
 * *made / *kept counted. VG_OK or VG_ERR. */
static int put_stream(sr_build *b, const vg_reader *c, uint64_t at, uint64_t n, uint64_t *made, uint64_t *kept, char *err, size_t errlen)
{
    int rc = VG_ERR;
    unsigned char *src = malloc(n ? (size_t)n : 1), *dec = NULL, *rec = NULL;
    size_t dn = 0, nrec = 0, used = SIZE_MAX;
    if (!src) { sr_seterr(err, errlen, "re2: out of memory"); return VG_ERR; }
    if (sr_rd(c, at, src, (size_t)n) != VG_OK) { sr_seterr(err, errlen, "re2: the file does not read"); goto done; }
    /* its decoded size first (a bounded probe), then the bytes */
    size_t cap = n < (DEC_MAX - 4096) / RATIO ? (size_t)n * RATIO + 4096 : DEC_MAX;
    dec = malloc(cap);
    if (!dec) { sr_seterr(err, errlen, "re2: out of memory"); goto done; }
    used = re2lz_decode(src, (size_t)n, dec, cap, &dn);
    int r = 0;
    if (used != SIZE_MAX) {
        int f = re2lz_record(src, used, dec, dn, &rec, &nrec);
        if (f == -2) { sr_seterr(err, errlen, "re2: out of memory"); goto done; }
        if (f == 0 && nrec < used) {
            r = sr_check(b, sr_build_count(b), K_RE2, 0, src, used, dec, dn, rec, nrec, err, errlen);
            if (r < 0) goto done;
            if (r && sr_put(b, K_RE2, 0, used, dec, dn, rec, nrec, err, errlen) != VG_OK) goto done;
        }
        if (!r && sr_keep(b, src, used, dec, dn, err, errlen) != VG_OK) goto done;
        if (used < n && sr_raw_mem(b, src + used, n - used, err, errlen) != VG_OK) goto done;
        if (r) ++*made; else ++*kept;
    } else {
        if (sr_stored(b, c, at, n, err, errlen) != VG_OK) goto done;   /* (no stream: its bytes as they are) */
        ++*kept;
    }
    rc = VG_OK;
done:
    free(src); free(dec); free(rec);
    return rc;
}

/* the decoded size of the stream at [at, at + n) (UINT64_MAX: none, the entry's stored size is listed) */
static uint64_t stream_size(const vg_reader *c, uint64_t at, uint64_t n)
{
    unsigned char *src = malloc(n ? (size_t)n : 1);
    size_t cap = n < (DEC_MAX - 4096) / RATIO ? (size_t)n * RATIO + 4096 : DEC_MAX, dn = 0;
    unsigned char *dec = malloc(cap);
    uint64_t r = UINT64_MAX;
    if (src && dec && sr_rd(c, at, src, (size_t)n) == VG_OK && re2lz_decode(src, (size_t)n, dec, cap, &dn) != SIZE_MAX) r = dn;
    free(src); free(dec);
    return r;
}

/* ---- RE2ADT ------------------------------------------------------------------------------------------------------ */

/* the stream's decoded size when the whole file is one stream of one byte or more (UINT64_MAX: not an .adt) */
static uint64_t adt_size(const vg_reader *c)
{
    if (c->size < 8 || c->size > DEC_MAX) return UINT64_MAX;
    unsigned char *src = malloc((size_t)c->size);
    size_t n = (size_t)c->size, cap = n < (DEC_MAX - 4096) / RATIO ? n * RATIO + 4096 : DEC_MAX, dn = 0;
    unsigned char *dec = malloc(cap);
    uint64_t r = UINT64_MAX;
    if (src && dec && sr_rd(c, 0, src, n) == VG_OK && re2lz_decode(src, n, dec, cap, &dn) == n && dn) r = dn;
    free(src); free(dec);
    return r;
}

/* (arc-recmem, 12-23) adt_size's answer measured through a window (re2lz_measure): neither the file nor its decoded bytes
 * held whole */
static int adt_recognise(const vg_reader *c)
{
    if (c->size < 8 || c->size > DEC_MAX) return 0;
    const size_t n = (size_t)c->size, cap = n < (DEC_MAX - 4096) / RATIO ? n * RATIO + 4096 : DEC_MAX;
    size_t dn = 0;
    return re2lz_measure(c, 0, n, cap, &dn) == n && dn;
}

static int adt_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint64_t dn = adt_size(c);
    if (dn == UINT64_MAX) { sr_seterr(err, errlen, "re2adt: not a Resident Evil 2 .adt stream"); return VG_ERR; }
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, "re2adt: out of memory"); return VG_ERR; }
    int rc = sr_list_add(l, (const unsigned char *)"data", 4, 0, dn, err, errlen);
    if (rc == VG_OK) rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    return rc;
}

static int adt_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (!adt_recognise(c)) { sr_seterr(err, errlen, "re2adt: not a Resident Evil 2 .adt stream"); return VG_ERR; }
    uint64_t made = 0, kept = 0;
    sr_build *b = sr_build_new(&SPA, content, record, NULL, 0, err, errlen);
    if (!b) return VG_ERR;
    int rc = put_stream(b, c, 0, c->size, &made, &kept, err, errlen);
    if (rc == VG_OK) rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, made ? "re2adt: made again" : "re2adt: kept");
    sr_build_free(b);
    return rc;
}

static uint64_t adt_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SPA, content, record, err, errlen); }
static void *adt_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SPA, content, record, err, errlen); }
static int re2_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void re2_encoder_close(void *e) { sr_enc_close(e); }

/* ---- RE2BIN 2 ---------------------------------------------------------------------------------------------------- */

typedef struct slot { uint64_t at, n; unsigned idx; } slot;

/* the entries with data (RE2BIN 1's rule); their count, or -1 when the file is not such a table (*tn: the table's size) */
static long bin_walk(const vg_reader *c, slot **out, uint64_t *tn)
{
    unsigned char h[4];
    *out = NULL;
    if (c->size < 16 || sr_rd(c, 0, h, 4) != VG_OK) return -1;
    *tn = le32(h);
    if (*tn < 64 || *tn > 65536 || *tn % 4 || *tn >= c->size) return -1;
    unsigned char *t = malloc((size_t)*tn);
    slot *s = malloc((size_t)(*tn / 4) * sizeof *s);
    if (!t || !s || sr_rd(c, 0, t, (size_t)*tn) != VG_OK) { free(t); free(s); return -1; }
    size_t n = (size_t)(*tn / 4);
    long m = 0;
    uint64_t pos = *tn;
    for (size_t i = 0; i < n; ++i) {
        uint64_t at = le32(t + 4 * i);
        if (!at) continue;
        uint64_t end = c->size;
        for (size_t k = i + 1; k < n; ++k) { uint64_t o = le32(t + 4 * k); if (o) { end = o; break; } }
        if (at > c->size || end > c->size || end < at || at < pos) { m = -1; break; }
        if (end == at) continue;
        s[m++] = (slot){ at, end - at, (unsigned)i };
        pos = end;
    }
    free(t);
    if (m < 2 || s[0].at != *tn) { free(s); return -1; }
    *out = s;
    return m;
}

/* (arc-recognise, 12-22) and the first entry one whole stream (re2lz_whole): a table of rising offsets alone took 161
 * Breath of Fire IV data entries; every entry of the 4 real files is one. The listing is unchanged (the version stays). */
static int bin_recognise(const vg_reader *c)
{
    slot *s;
    uint64_t tn;
    long m = bin_walk(c, &s, &tn);
    /* (arc-recmem, 12-23: re2lz_whole's answer measured through a window, the entry never read whole) */
    size_t dn = 0;
    int ok = m >= 2 && s[0].n <= DEC_MAX && s[0].n >= 8
             && re2lz_measure(c, s[0].at, s[0].n, s[0].n < (DEC_MAX - 4096) / RATIO ? (size_t)s[0].n * RATIO + 4096 : DEC_MAX, &dn) == s[0].n
             && dn > 0;
    free(s);
    return ok;
}

static int bin_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    slot *s;
    uint64_t tn;
    long m = bin_walk(c, &s, &tn);
    if (m < 2) { sr_seterr(err, errlen, "re2bin: not a Resident Evil 2 offset table"); return VG_ERR; }
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    if (!l) { sr_seterr(err, errlen, "re2bin: out of memory"); goto done; }
    uint64_t at = 0;
    for (long i = 0; i < m; ++i) {
        uint64_t dn = s[i].n <= DEC_MAX ? stream_size(c, s[i].at, s[i].n) : UINT64_MAX;
        if (dn == UINT64_MAX) dn = s[i].n;   /* (kept: its stored bytes) */
        char nm[16];
        int k = snprintf(nm, sizeof nm, "%04u.bin", s[i].idx);
        if (sr_list_add(l, (const unsigned char *)nm, (size_t)k, at, dn, err, errlen) != VG_OK) goto done;
        at += dn;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    free(s);
    return rc;
}

static int bin_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    slot *s;
    uint64_t tn;
    long m = bin_walk(c, &s, &tn);
    if (m < 2) { sr_seterr(err, errlen, "re2bin: not a Resident Evil 2 offset table"); return VG_ERR; }
    uint64_t made = 0, kept = 0;
    int rc = VG_ERR;
    sr_build *b = sr_build_new(&SPB, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (sr_raw(b, c, 0, tn, err, errlen) != VG_OK) goto done;
    for (long i = 0; i < m; ++i) {
        if (s[i].n > DEC_MAX) { if (sr_stored(b, c, s[i].at, s[i].n, err, errlen) != VG_OK) goto done; ++kept; continue; }
        if (put_stream(b, c, s[i].at, s[i].n, &made, &kept, err, errlen) != VG_OK) goto done;
    }
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, "re2bin: %llu entries made again, %llu kept", (unsigned long long)made, (unsigned long long)kept);
done:
    sr_build_free(b);
    free(s);
    return rc;
}

static uint64_t bin_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SPB, content, record, err, errlen); }
static void *bin_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SPB, content, record, err, errlen); }

/* ---- arc-codecs2 (12-22): Resident Evil 2 PC ---- */
/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t adt_record_kept(const vg_reader *record);
static uint64_t bin_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_re2adt = {
    VG_PLUGIN_ABI, "RE2ADT", 1,
    "Resident Evil 2 (PC) .adt file: Capcom's LZ + Huffman stream decoded, made again from its code lengths and parse fixes; record RE2ADT/1",
    adt_recognise, adt_list, adt_decode, adt_encoded_size, adt_encoder_open, re2_encode, re2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = adt_record_kept
};

const vg_plugin vg_plugin_re2bin2 = {
    VG_PLUGIN_ABI, "RE2BIN", 2,
    "Resident Evil 2 (PC) offset-table file (Common/bin): every entry's LZ + Huffman stream decoded; record RE2BIN/2",
    bin_recognise, bin_list, bin_decode, bin_encoded_size, bin_encoder_open, re2_encode, re2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = bin_record_kept
};

/* ---- record_kept (vgplugin.h): a K_RE2 segment's re2lz record keeps the 4 skipped bytes (layout), then each block's
 * code-length bits and the parse's fixes against the predictor (kept); SR_KEEP keeps its bytes ---- */
static uint64_t re2_kept_seg(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n)
{
    (void)record; (void)head; (void)head_n;
    return s->r_n >= 4 ? s->r_n - 4 : UINT64_MAX;
}
static uint64_t adt_record_kept(const vg_reader *record) { return sr_record_kept(&SPA, record, 0, re2_kept_seg); }
static uint64_t bin_record_kept(const vg_reader *record) { return sr_record_kept(&SPB, record, 0, re2_kept_seg); }

/* ---- arc-capcom (12-30): RE2ADT 2 and RE2BIN 3, no fixes and no code-length bits (USER 12-28: no fallbacks) -----------
 * A stream is made from its decoded bytes alone by re2lz_make (re2lz.h: the predictor's parse, LHA's block closing,
 * Capcom's code-length builder), or the file is refused: Capcom's tool sometimes looks at fewer candidates than the
 * predictor (arc-capcom's report), and no stream, parse or code bits are kept.
 * RECORD LAYOUT RE2ADT/2 (trailer "VGRE2A02") and RE2BIN/2's successor RE2BIN/3 (trailer "VGRE2B03"), segrec, no head:
 *   K_RE2 (3), arg 0, record bytes exactly 5: the 4 bytes the decoder skips (the decoded size, inverted, in the real
 *   files) and the last byte's unused bits;
 *   SR_RAW: RE2BIN's table, and bytes after a stream inside its entry or file;
 *   SR_STORED: a RE2BIN entry that is no stream at all (its bytes are the member, as version 2).
 * No SR_KEEP is written or read. record_kept: 0 for a record that reads. Older versions' exact paths: none (RE2ADT 1 and
 * RE2BIN 2 kept every stream's code-length bits and fixes). */
static int g_check3(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_RE2 || s->arg != 0 || s->r_n != 5) { sr_seterr(err, errlen, "re2: a segment's kind or sizes do not fit"); return VG_ERR; }
    return VG_OK;
}

static int gen3(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    if (re2lz_make(content, (size_t)s->c_n, rec, rec[4], out, (size_t)s->n) != s->n) {
        sr_seterr(err, errlen, "re2: a stream is not made again");
        return VG_ERR;
    }
    return VG_OK;
}

static const sr_plugin SPA2 = { "re2adt", { 'V', 'G', 'R', 'E', '2', 'A', '0', '2' }, 1, gen3, g_new, g_free, g_check3 };
static const sr_plugin SPB3 = { "re2bin", { 'V', 'G', 'R', 'E', '2', 'B', '0', '3' }, 1, gen3, g_new, g_free, g_check3 };

/* one stream for the exact versions: K_RE2 with its 5 parameter bytes, or refused; SR_STORED when it is no stream */
static int put_stream3(sr_build *b, const vg_reader *c, uint64_t at, uint64_t n, uint64_t *made, char *err, size_t errlen)
{
    int rc = VG_ERR;
    unsigned char *src = malloc(n ? (size_t)n : 1), *dec = NULL;
    size_t dn = 0, used;
    if (!src) { sr_seterr(err, errlen, "re2: out of memory"); return VG_ERR; }
    if (sr_rd(c, at, src, (size_t)n) != VG_OK) { sr_seterr(err, errlen, "re2: the file does not read"); goto done; }
    size_t cap = n < (DEC_MAX - 4096) / RATIO ? (size_t)n * RATIO + 4096 : DEC_MAX;
    dec = malloc(cap);
    if (!dec) { sr_seterr(err, errlen, "re2: out of memory"); goto done; }
    used = re2lz_decode(src, (size_t)n, dec, cap, &dn);
    if (used == SIZE_MAX || !dn) {
        if (sr_stored(b, c, at, n, err, errlen) != VG_OK) goto done;   /* (no stream: its bytes as they are) */
        rc = VG_OK;
        goto done;
    }
    unsigned pad;
    if (re2lz_pad(src, used, &pad)) { sr_seterr(err, errlen, "re2: the stream does not decode"); goto done; }
    unsigned char par[5];
    memcpy(par, src, 4);
    par[4] = (unsigned char)pad;
    int r = sr_check(b, sr_build_count(b), K_RE2, 0, src, used, dec, dn, par, 5, err, errlen);
    if (r < 0) goto done;
    if (!r) { sr_seterr(err, errlen, "re2: the stream at %llu is not what any encoder here makes (Capcom's tool is not known exactly)", (unsigned long long)at); goto done; }
    if (sr_put(b, K_RE2, 0, used, dec, dn, par, 5, err, errlen) != VG_OK) goto done;
    if (used < n && sr_raw_mem(b, src + used, n - used, err, errlen) != VG_OK) goto done;
    ++*made;
    rc = VG_OK;
done:
    free(src); free(dec);
    return rc;
}

static int adt_decode2(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (!adt_recognise(c)) { sr_seterr(err, errlen, "re2adt: not a Resident Evil 2 .adt stream"); return VG_ERR; }
    uint64_t made = 0;
    sr_build *b = sr_build_new(&SPA2, content, record, NULL, 0, err, errlen);
    if (!b) return VG_ERR;
    int rc = put_stream3(b, c, 0, c->size, &made, err, errlen);
    if (rc == VG_OK && !made) { sr_seterr(err, errlen, "re2adt: not a stream"); rc = VG_ERR; }
    if (rc == VG_OK) rc = sr_finish(b, c->size, err, errlen);
    sr_build_free(b);
    return rc;
}

static int bin_decode3(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    slot *s;
    uint64_t tn;
    long m = bin_walk(c, &s, &tn);
    if (m < 2) { sr_seterr(err, errlen, "re2bin: not a Resident Evil 2 offset table"); return VG_ERR; }
    uint64_t made = 0;
    int rc = VG_ERR;
    sr_build *b = sr_build_new(&SPB3, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (sr_raw(b, c, 0, tn, err, errlen) != VG_OK) goto done;
    for (long i = 0; i < m; ++i) {
        if (s[i].n > DEC_MAX) { if (sr_stored(b, c, s[i].at, s[i].n, err, errlen) != VG_OK) goto done; continue; }
        if (put_stream3(b, c, s[i].at, s[i].n, &made, err, errlen) != VG_OK) goto done;
    }
    rc = sr_finish(b, c->size, err, errlen);
done:
    sr_build_free(b);
    free(s);
    return rc;
}

static void *open3(const sr_plugin *P, const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(P, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, "re2: the record keeps a stream (this version keeps none)"); return NULL; }
    return e;
}
static uint64_t adt_encoded_size2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SPA2, content, record, err, errlen); }
static void *adt_encoder_open2(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return open3(&SPA2, content, record, err, errlen); }
static uint64_t bin_encoded_size3(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SPB3, content, record, err, errlen); }
static void *bin_encoder_open3(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return open3(&SPB3, content, record, err, errlen); }
static uint64_t adt_record_kept2(const vg_reader *record) { return sr_record_kept(&SPA2, record, 1, NULL) == 0 ? 0 : UINT64_MAX; }
static uint64_t bin_record_kept3(const vg_reader *record) { return sr_record_kept(&SPB3, record, 1, NULL) == 0 ? 0 : UINT64_MAX; }

const vg_plugin vg_plugin_re2adt2 = {
    VG_PLUGIN_ABI, "RE2ADT", 2,
    "Resident Evil 2 (PC) .adt file: Capcom's LZ + Huffman stream made again from the decoded bytes alone, or refused; record RE2ADT/2",
    adt_recognise, adt_list, adt_decode2, adt_encoded_size2, adt_encoder_open2, re2_encode, re2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = adt_record_kept2
};

const vg_plugin vg_plugin_re2bin3 = {
    VG_PLUGIN_ABI, "RE2BIN", 3,
    "Resident Evil 2 (PC) Common/bin offset table with every entry decoded and made again from its decoded bytes alone, or refused; record RE2BIN/3",
    bin_recognise, bin_list, bin_decode3, bin_encoded_size3, bin_encoder_open3, re2_encode, re2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = bin_record_kept3
};
