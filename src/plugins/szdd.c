/* szdd.c - two format plugins, version 1 each (vgplugin.h), for Microsoft COMPRESS.EXE's files. Neither reads side inputs.
 *
 * SZDD: a file COMPRESS.EXE (MS-DOS 5 and 6, Windows 3.x and the SDKs of the 1990s) compressed: the "_"-ending names of
 *   old installers and discs (SETUP.EX_, CTL3D.DL_, ...), EXPAND.EXE's and LZEXPAND.DLL's input. A compression wrapper
 *   around one file.
 *   THE FORMAT. "SZDD" 88 F0 27 33 (8 bytes), the method 'A', the name's last character the "_" replaced (or 0), the
 *   decoded size (32-bit little-endian), then one LZSS stream (mslz.h: MSLZ_SZDD) of exactly that many bytes. Bytes
 *   after the stream's end are kept as they are.
 *   CONTENT: the decoded file. MEMBERS: one, "data".
 *   RECORD LAYOUT SZDD/1 (segrec.h: blobs, table, head, trailer magic "VGSZDD01"; no head). Segments: SR_RAW (the
 *   14-byte header); K_LZ (3): the stream as mslz_encode makes it from the content and the segment's record bytes, its
 *   fixes (mslz.h; none at all, as COMPRESS.EXE's own streams need: no record bytes), arg 0; SR_RAW (bytes after the
 *   stream, if any). A stream whose fixes are no smaller than it (another encoder's) is SR_KEEP: kept as it is, its
 *   decoded bytes still the content.
 *   Bounds: a decoded size and a stream of at most SR_MAX_SEG bytes each.
 *
 * ISBOOT: InstallShield's setup.boot (RollerCoaster Tycoon's and RollerCoaster Tycoon 2's installers): the files its
 *   setup.exe unpacks before anything else, each an SZDD file behind four NUL-terminated strings: its stored name
 *   ("setup.dl_"), its real name ("Setup.dll"), its version ("7.1.100.1248") and the SZDD file's size in decimal
 *   ("153271"). The entries back to back to exactly the file's end. LISTED ONLY (no record): members are the SZDD files
 *   by their stored names (each one a range of the container; the SZDD plugin then decodes it). Recognised: every entry's
 *   strings are printable, its size is decimal digits, "SZDD" 88 F0 27 33 begins its data and the last one ends at the
 *   file's end.
 */
#include "arcnames.h"
#include "mslz.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

static const unsigned char SZ_MAGIC[8] = { 'S', 'Z', 'D', 'D', 0x88, 0xF0, 0x27, 0x33 };
#define SZ_HEAD 14u

/* ---- SZDD ---------------------------------------------------------------------------------------------------------- */

enum { K_LZ = SR_CODED };

static int sz_head(const vg_reader *c, uint64_t *dn)
{
    unsigned char h[SZ_HEAD];
    if (c->size < SZ_HEAD || sr_rd(c, 0, h, SZ_HEAD) != VG_OK || memcmp(h, SZ_MAGIC, 8) || h[8] != 'A') return 0;
    *dn = (uint64_t)h[10] | (uint64_t)h[11] << 8 | (uint64_t)h[12] << 16 | (uint64_t)h[13] << 24;
    return *dn <= SR_MAX_SEG && c->size - SZ_HEAD <= SR_MAX_SEG;
}

static int sz_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_LZ || s->arg != 0) { sr_seterr(err, errlen, "szdd: a segment's kind or arg is not SZDD/1's"); return VG_ERR; }
    return VG_OK;
}

static int sz_gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                  unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    if (mslz_encode(state, MSLZ_SZDD, content, (size_t)s->c_n, s->r_n ? rec : NULL, (size_t)s->r_n, out, (size_t)s->n) != s->n) {
        sr_seterr(err, errlen, "szdd: the stream is not made again");
        return VG_ERR;
    }
    return VG_OK;
}

static void *sz_new(const unsigned char *h, size_t hn, char *err, size_t errlen)
{
    (void)h;
    if (hn) { sr_seterr(err, errlen, "szdd: the record's head does not read"); return NULL; }
    mslz *w = mslz_new();
    if (!w) sr_seterr(err, errlen, "szdd: out of memory");
    return w;
}

static void sz_free(void *s) { mslz_free(s); }

static const sr_plugin SZ = { "szdd", { 'V', 'G', 'S', 'Z', 'D', 'D', '0', '1' }, 1, sz_gen, sz_new, sz_free, sz_check };

static int szdd_recognise(const vg_reader *c)
{
    uint64_t dn;
    return sz_head(c, &dn);
}

static int szdd_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint64_t dn;
    if (!sz_head(c, &dn)) { sr_seterr(err, errlen, "szdd: not an SZDD file (its magic, method and sizes)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, "szdd: out of memory"); return VG_ERR; }
    int rc = sr_list_add(l, (const unsigned char *)"data", 4, 0, dn, err, errlen);
    if (rc == VG_OK) rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    return rc;
}

static int szdd_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t dn;
    if (!sz_head(c, &dn)) { sr_seterr(err, errlen, "szdd: not an SZDD file (its magic, method and sizes)"); return VG_ERR; }
    int rc = VG_ERR;
    const size_t n = (size_t)(c->size - SZ_HEAD);
    unsigned char *src = malloc(n ? n : 1), *dec = malloc(dn ? (size_t)dn : 1), *fix = NULL;
    size_t nfix = 0, used = 0;
    sr_build *b = sr_build_new(&SZ, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (!src || !dec) { sr_seterr(err, errlen, "szdd: out of memory"); goto done; }
    if (sr_rd(c, SZ_HEAD, src, n) != VG_OK) { sr_seterr(err, errlen, "szdd: the file does not read"); goto done; }
    if ((used = mslz_decode(MSLZ_SZDD, src, n, dec, (size_t)dn)) == SIZE_MAX) {
        sr_seterr(err, errlen, "szdd: the stream does not decode to its %llu bytes", (unsigned long long)dn);
        goto done;
    }
    int f = mslz_fixes(sr_build_state(b), MSLZ_SZDD, src, n, dec, (size_t)dn, &fix, &nfix, &used);
    if (f == -2) { sr_seterr(err, errlen, "szdd: out of memory"); goto done; }
    if (sr_raw(b, c, 0, SZ_HEAD, err, errlen) != VG_OK) goto done;
    int r = 0;
    if (used) {
        int none = f == 0 && nfix == 2 && fix[0] == 0 && fix[1] == 0;
        if (f == 0 && nfix < used) {   /* (fixes as big as the stream: the stream itself is kept instead) */
            r = sr_check(b, sr_build_count(b), K_LZ, 0, src, used, dec, dn, none ? NULL : fix, none ? 0 : nfix, err, errlen);
            if (r < 0) goto done;
        }
        if (r && sr_put(b, K_LZ, 0, used, dec, dn, none ? NULL : fix, none ? 0 : nfix, err, errlen) != VG_OK) goto done;
        if (!r && sr_keep(b, src, used, dec, dn, err, errlen) != VG_OK) goto done;
    }
    if (used < n && sr_raw_mem(b, src + used, n - used, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, !used ? "szdd: empty" : !r ? "szdd: kept" : nfix > 2 ? "szdd: made again with fixes" : "szdd: made again");
done:
    sr_build_free(b);
    free(src); free(dec); free(fix);
    return rc;
}

static uint64_t szdd_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SZ, content, record, err, errlen); }
static void *szdd_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SZ, content, record, err, errlen); }
static int szdd_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void szdd_encoder_close(void *e) { sr_enc_close(e); }

/* ---- arc-codecs2 (12-22): Microsoft COMPRESS.EXE's SZDD ---- */
/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t szdd_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_szdd = {
    VG_PLUGIN_ABI, "SZDD", 1,
    "Microsoft COMPRESS.EXE file (SZDD, the \"_\"-ending names): its LZSS made again as COMPRESS.EXE makes it; record SZDD/1",
    szdd_recognise, szdd_list, szdd_decode, szdd_encoded_size, szdd_encoder_open, szdd_encode, szdd_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = szdd_record_kept
};

/* ---- ISBOOT -------------------------------------------------------------------------------------------------------- */

#define BOOT_STR 260u                 /* a string's bytes, at most */

/* the entries (at most cap of them; NULL: count only); the number, or -1 when the file is not a setup.boot */
static long boot_walk(const vg_reader *c, vgarc_entry *e, unsigned char *names, size_t cap)
{
    uint64_t at = 0;
    long n = 0;
    unsigned char buf[4 * BOOT_STR + 16];
    while (at < c->size) {
        size_t want = c->size - at < sizeof buf ? (size_t)(c->size - at) : sizeof buf;
        if (sr_rd(c, at, buf, want) != VG_OK) return -1;
        size_t p = 0, str_at[4], str_n[4];
        for (int k = 0; k < 4; ++k) {
            size_t q = p;
            while (q < want && q - p < BOOT_STR && buf[q]) {
                if (buf[q] < 0x20 || buf[q] == 0x7F) return -1;
                ++q;
            }
            if (q >= want || buf[q] || q == p) return -1;
            str_at[k] = p;
            str_n[k] = q - p;
            p = q + 1;
        }
        uint64_t sz = 0;
        if (str_n[3] > 10) return -1;
        for (size_t i = 0; i < str_n[3]; ++i) {
            unsigned char d = buf[str_at[3] + i];
            if (d < '0' || d > '9') return -1;
            sz = sz * 10 + (d - '0');
        }
        unsigned char m[8];
        if (sz < SZ_HEAD || at + p > c->size || sz > c->size - at - p || sr_rd(c, at + p, m, 8) != VG_OK || memcmp(m, SZ_MAGIC, 8)) return -1;
        if (n >= (long)VG_MAX_MEMBERS) return -1;
        if (e && (size_t)n < cap) {
            memcpy(names + (size_t)n * BOOT_STR, buf + str_at[0], str_n[0]);
            e[n].name = names + (size_t)n * BOOT_STR;
            e[n].name_n = str_n[0];
            e[n].at = at + p;
            e[n].n = sz;
            e[n].kind = VG_FILE;
            e[n].link = NULL;
        }
        ++n;
        at += p + sz;
    }
    return n > 0 && at == c->size ? n : -1;
}

static int isboot_recognise(const vg_reader *c) { return c->size >= 8 + SZ_HEAD && boot_walk(c, NULL, NULL, 0) > 0; }

static int isboot_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    long n = boot_walk(c, NULL, NULL, 0);
    if (n <= 0) { sr_seterr(err, errlen, "isboot: not an InstallShield setup.boot (name, real name, version, size, then an SZDD file, to the end)"); return VG_ERR; }
    vgarc_entry *e = calloc((size_t)n, sizeof *e);
    unsigned char *names = malloc((size_t)n * BOOT_STR);
    int rc = VG_ERR;
    if (!e || !names) sr_seterr(err, errlen, "isboot: out of memory");
    else if (boot_walk(c, e, names, (size_t)n) != n) sr_seterr(err, errlen, "isboot: the file changed while it was read");
    else rc = vgarc_emit(e, (size_t)n, 0, VG_IN_CONTAINER, "isboot", fn, user, err, errlen);
    free(e); free(names);
    return rc;
}

/* ---- arc-codecs2 (12-22): InstallShield's setup.boot ---- */
const vg_plugin vg_plugin_isboot = {
    VG_PLUGIN_ABI, "ISBOOT", 1,
    "InstallShield setup.boot: name, real name, version and size, then an SZDD file, per entry (listed)",
    isboot_recognise, isboot_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- record_kept (vgplugin.h): K_LZ keeps mslz's fixes (corrections); SR_KEEP keeps its bytes ---- */
static uint64_t szdd_record_kept(const vg_reader *record) { return sr_record_kept(&SZ, record, 0, NULL); }
