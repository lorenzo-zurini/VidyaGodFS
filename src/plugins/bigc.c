/* bigc.c - the Codemasters archive plugins, version 1 (vgplugin.h): the .BIG files of Colin McRae Rally 2005. They
 * read no side inputs.
 *
 *   BIGC   "BIGC", the decoded size and the compressed size (32-bit little-endian), then one LZSS stream as Haruhiko
 *          Okumura's LZSS.C (1989, public domain) makes it (segs.h, OLZSS), which decodes to an archive the CMBIG
 *          plugin lists. CONTENT: the decoded archive; one member, "data.big", the whole content, VG_IN_CONTENT.
 *          RECORD (segs.h, magic "VGBIGC1\0"): the head RAW, the stream OLZSS (RAW when LZSS.C does not make it again:
 *          its decoded bytes still in the content, cut or filled with zeros to the stated size), what follows it RAW.
 *          Recognised: "BIGC", a compressed size within the file and a decoded size of at most 256 MiB.
 *   CMBIG  the decoded archive, listed only: "BIGF", the number of files, where the files' data begins and an
 *          alignment (32-bit little-endian each), 20 bytes, then 24 bytes per file: its name (16 bytes, NUL-padded),
 *          its size and its offset from where the data begins (32-bit). MEMBERS: every file by its name (arcnames.h,
 *          VGARC_FLAT), two of one name "~2", "~3", …, VG_IN_CONTAINER. Recognised: "BIGF", a table within the data's
 *          start and every file within the archive (EA's "BIGF" states the archive's size where this states the number
 *          of files, and its big-endian table never fits so).
 */
#include "arcnames.h"
#include "segs.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const unsigned char MAGIC[8] = { 'V', 'G', 'B', 'I', 'G', 'C', '1', 0 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* ---- BIGC --------------------------------------------------------------------------------------------------------- */

static int bigc_head(const vg_reader *c, uint64_t *dec, uint64_t *comp)
{
    unsigned char h[12];
    if (c->size < 12 || c->read(c->ctx, 0, h, 12) != VG_OK || memcmp(h, "BIGC", 4) != 0) return 0;
    *dec = rd32(h + 4);
    *comp = rd32(h + 8);
    return *comp <= c->size - 12 && *dec <= VGSC_STREAM_MAX;
}

static int bigc_recognise(const vg_reader *c)
{
    uint64_t d, n;
    return bigc_head(c, &d, &n);
}

static int bigc_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint64_t dec, comp;
    if (!bigc_head(c, &dec, &comp)) { seterr(err, errlen, "bigc: not a Codemasters BIGC (\"BIGC\", a stream within it)"); return VG_ERR; }
    vg_extent x = { 0, dec };
    vg_member m = { "data.big", dec, VG_FILE, VG_IN_CONTENT, NULL, dec ? 1 : 0, dec ? &x : NULL };
    int r = fn(user, &m);
    if (r != VG_OK && r != VG_STOP) { seterr(err, errlen, "bigc: listing stopped by its caller"); return VG_ERR; }
    return VG_OK;
}

static int bigc_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t dec, comp;
    if (!bigc_head(c, &dec, &comp)) { seterr(err, errlen, "bigc: not a Codemasters BIGC (\"BIGC\", a stream within it)"); return VG_ERR; }
    vgsc_build *b = vgsc_begin(c, content, record, "bigc");
    if (!b) { seterr(err, errlen, "bigc: out of memory"); return VG_ERR; }
    int rc = VG_ERR;
    if (vgsc_raw(b, 0, 12, err, errlen) == VG_OK && vgsc_olzss(b, 12, comp, dec, err, errlen) == VG_OK &&
        vgsc_raw(b, 12 + comp, c->size - 12 - comp, err, errlen) == VG_OK)
        rc = vgsc_end(b, MAGIC, NULL, err, errlen);
    vgsc_free(b);
    return rc;
}

static uint64_t bigc_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_size(content, record, MAGIC, "bigc", err, errlen);
}

static void *bigc_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_open(content, record, MAGIC, "bigc", err, errlen);
}

/* ---- CMBIG -------------------------------------------------------------------------------------------------------- */

/* the table: 1 read (t: n * 24 bytes, malloc'd), 0 not one */
static int cm_read(const vg_reader *c, unsigned char **t, uint32_t *n, uint64_t *base)
{
    unsigned char h[36];
    *t = NULL;
    if (c->size < 36 || c->read(c->ctx, 0, h, 36) != VG_OK || memcmp(h, "BIGF", 4) != 0) return 0;
    uint64_t cnt = rd32(h + 4);
    *base = rd32(h + 8);
    if (cnt > VG_MAX_MEMBERS || 36 + 24 * cnt > *base || *base > c->size) return 0;
    *t = malloc(cnt ? (size_t)(24 * cnt) : 1);
    if (!*t) return 0;
    if (cnt && c->read(c->ctx, 36, *t, (size_t)(24 * cnt)) != VG_OK) { free(*t); *t = NULL; return 0; }
    for (uint64_t i = 0; i < cnt; ++i) {
        uint64_t sz = rd32(*t + 24 * i + 16), off = rd32(*t + 24 * i + 20);
        if (sz && (off > c->size - *base || sz > c->size - *base - off)) { free(*t); *t = NULL; return 0; }
    }
    *n = (uint32_t)cnt;
    return 1;
}

static int cmbig_recognise(const vg_reader *c)
{
    unsigned char *t;
    uint32_t n;
    uint64_t base;
    int r = cm_read(c, &t, &n, &base);
    free(t);
    return r;
}

static int cmbig_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char *t;
    uint32_t n;
    uint64_t base;
    if (!cm_read(c, &t, &n, &base)) { seterr(err, errlen, "cmbig: not a Codemasters BIGF (its table, every file within it)"); return VG_ERR; }
    vgarc_entry *e = calloc(n ? n : 1, sizeof *e);
    int rc = VG_ERR;
    if (!e) { seterr(err, errlen, "cmbig: out of memory"); goto done; }
    for (uint32_t i = 0; i < n; ++i) {
        const unsigned char *x = t + 24ull * i;
        size_t L = 0;
        while (L < 16 && x[L]) ++L;
        e[i].name = x;
        e[i].name_n = L;
        e[i].n = rd32(x + 16);
        e[i].at = e[i].n ? base + rd32(x + 20) : 0;
    }
    rc = vgarc_emit(e, n, VGARC_FLAT, VG_IN_CONTAINER, "cmbig", fn, user, err, errlen);
done:
    free(e);
    free(t);
    return rc;
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t bigc_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_bigc = {
    VG_PLUGIN_ABI,
    "BIGC",
    1,
    "Codemasters BIGC (Colin McRae Rally 2005's .BIG): an LZSS.C stream made again, its content a CMBIG archive",
    bigc_recognise,
    bigc_list,
    bigc_decode,
    bigc_encoded_size,
    bigc_encoder_open,
    vgsc_read,
    vgsc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = bigc_record_kept
};

const vg_plugin vg_plugin_cmbig = {
    VG_PLUGIN_ABI,
    "CMBIG",
    1,
    "Codemasters BIGF archive (inside Colin McRae Rally 2005's BIGC), listed",
    cmbig_recognise,
    cmbig_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- record_kept (vgplugin.h): segs.h's count (vgsc_record_kept) ---- */
static uint64_t bigc_record_kept(const vg_reader *record) { return vgsc_record_kept(record, MAGIC); }
