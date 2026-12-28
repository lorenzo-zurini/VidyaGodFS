/* fodat.c - the FODAT2 format plugin, version 1 (vgplugin.h): Fallout 2's data files (master.dat, critter.dat,
 * patch000.dat, f2_res.dat, sfall.dat and the mods' .dat files, which Fallout 1in2 and the Restoration Project ship
 * too). Over the shared engine (vgseg.h): a file is stored, or one zlib stream, made again by the zlib family (or kept
 * as its tokens). It reads no side inputs.
 *
 * THE FORMAT (little-endian), as Fallout 2 reads it: the files' data first; then the DIRECTORY: the number of files
 * (32-bit), and per file its name's length (32-bit), its name ('\' between folders), a byte (1: zlib-compressed, 0:
 * stored), its size, its size in the data file and its offset (32-bit each); then the directory's length with that
 * count (32-bit) and the data file's whole length (32-bit). The directory ends exactly where those 8 bytes begin.
 * MEMBERS: every file under its path, its decoded bytes. Everything else (the directory, the two lengths, anything
 * between files) is kept in the record.
 * RECORD LAYOUT FODAT2/1 = vgseg.h's record with magic "VGFODAT2".
 * Recognised: the last 32-bit word is the file's length, and the directory it points to reads to its end exactly.
 */
#include "vgsegplug.h"

static const char MAGIC[8] = { 'V', 'G', 'F', 'O', 'D', 'A', 'T', '2' };
#define WHO "fodat2"
#define DAT_DIR_MAX (256u << 20)

static int dir_at(const vg_reader *c, uint64_t *at, uint32_t *len)
{
    unsigned char t[8];
    if (c->size < 12 || c->size > UINT32_MAX || rd(c, c->size - 8, t, 8) != VG_OK) return 0;
    *len = le32(t);
    if (le32(t + 4) != c->size || *len < 4 || *len > c->size - 8 || *len > DAT_DIR_MAX) return 0;
    *at = c->size - 8 - *len;
    return 1;
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    uint64_t at;
    uint32_t dl;
    if (!dir_at(c, &at, &dl)) { seterr(err, errlen, WHO ": not a Fallout 2 data file (its last word is not its length)"); return VG_ERR; }
    unsigned char *d = malloc(dl);
    int rc = VG_ERR;
    if (!d || rd(c, at, d, dl) != VG_OK) { seterr(err, errlen, WHO ": the directory does not read"); goto done; }
    const uint32_t n = le32(d);
    if (n > VG_MAX_MEMBERS || (uint64_t)n * 17 > dl - 4) { seterr(err, errlen, WHO ": %u files do not fit the directory", n); goto done; }
    size_t i = 4;
    for (uint32_t k = 0; k < n; ++k) {
        if (dl - i < 4) goto cut;
        const uint32_t l = le32(d + i);
        if (l > dl - i - 4 || dl - i - 4 - l < 13) goto cut;
        const unsigned char *nm = d + i + 4, *e = nm + l;
        const unsigned type = e[0];
        const uint32_t real = le32(e + 1), packed = le32(e + 5), off = le32(e + 9);
        if (type > 1) { seterr(err, errlen, WHO ": file %u's type %u (0 stored, 1 zlib)", k, type); goto done; }
        if ((uint64_t)off + packed > at) { seterr(err, errlen, WHO ": file %u lies outside the data", k); goto done; }
        if (!type && real != packed) { seterr(err, errlen, WHO ": stored file %u's sizes differ", k); goto done; }
        if (real > VGS_PIECE_MAX) { seterr(err, errlen, WHO ": file %u of %u bytes", k, real); goto done; }
        vgs_add_file(P, nm, l);
        vgs_add_piece(P, off, packed, real, type ? VGS_ZLIB : VGS_STORED);
        i += 17 + (size_t)l;
    }
    if (i != dl) { seterr(err, errlen, WHO ": %zu bytes after the directory's last file", dl - i); goto done; }
    if (P->oom) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    rc = VG_OK;
    goto done;
cut:
    seterr(err, errlen, WHO ": the directory ends inside a file's entry");
done:
    free(d);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int fo_recognise(const vg_reader *c)
{
    vgs_parse P;
    if (parse(c, &P, NULL, 0) != VG_OK) return 0;
    vgs_parse_free(&P);
    return 1;
}

VGS_PLUGIN_CALLS(fo, parse, MAGIC, WHO, 0)

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t fodat1_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_fodat2 = {
    VG_PLUGIN_ABI, "FODAT2", 1,
    "Fallout 2 data file (.dat: master.dat, critter.dat, patch000.dat, mods): files stored or zlib, made again by the zlib family",
    fo_recognise, fo_list, fo_decode, fo_encoded_size, fo_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = fo_record_kept
};

/* ---- FODAT1: Fallout 1's data files ---------------------------------------------------------------------------------
 *
 * The FODAT1 format plugin, version 1: Fallout's MASTER.DAT and CRITTER.DAT. Over segs.h: a file is stored, or LZSS
 * blocks, each made again by Okumura's LZSS.C (segs.h's OLZSS: 4096-byte ring of spaces, 18-byte matches), the ring
 * starting afresh at every block, as Fallout's tool made them (19,321 of the 19,322 blocks of the smaller CRITTER.DAT;
 * a block it does not make again is RAW, its decoded bytes still the file's).
 *
 * THE FORMAT (big-endian), as Fallout reads it: the number of folders, three 32-bit fields, the folders' names (a
 * length byte and the name); then per folder the number of files and three 32-bit fields, and per file its name (a
 * length byte and the name), its attributes (0x40: LZSS, else stored), its offset, its size and its stored size (32-bit
 * each). An LZSS file is blocks, each a 16-bit header: with the top bit set, that many stored bytes (the bit cleared)
 * follow; else that many bytes of an LZSS stream (flag bytes, bits from the lowest; a literal, or two bytes of a 12-bit
 * ring position and a 4-bit length less 3).
 * MEMBERS: every file under "<folder>/<name>" ('\' in folder names separating folders), its decoded bytes. RECORD
 * LAYOUT FODAT1/1 = segs.h's record with magic "VGFODAT1": the header, the directory, each block's header and the
 * bytes between files RAW; stored files and blocks COPY; LZSS blocks OLZSS. A file whose blocks do not add up to its size
 * keeps the rest of its bytes RAW and zeros for what is missing.
 * Recognised: a header whose third word is 0, a directory that reads whole with names of printable ASCII and at least
 * one file, files inside the file and not overlapping.
 */
#include "segs.h"

static const unsigned char MAGIC1[8] = { 'V', 'G', 'F', 'O', 'D', 'A', 'T', '1' };
#define WHO1 "fodat1"
#define DAT1_DIR_MAX (64u << 20)
#define DAT1_BLOCK_MAX (1u << 20)

static uint32_t be32v(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

typedef struct f1 { uint64_t at, n, size, content_at; int lzss; size_t name_at, name_n; } f1;
typedef struct a1 { f1 *f; size_t nf; char *names; uint64_t content; } a1;

static int cmp_f1(const void *x, const void *y)
{
    const f1 *a = *(f1 *const *)x, *b = *(f1 *const *)y;
    if (a->at != b->at) return a->at < b->at ? -1 : 1;
    return a < b ? -1 : a > b;
}

static int printable(const unsigned char *s, size_t n)
{
    for (size_t i = 0; i < n; ++i) if (s[i] < 0x20 || s[i] >= 0x7F) return 0;
    return 1;
}

static void a1free(a1 *a) { free(a->f); free(a->names); memset(a, 0, sizeof *a); }

/* the directory read from its first dn64 bytes; *cut: it runs past them */
static int a1read_n(const vg_reader *c, a1 *a, uint64_t dn64, int *cut, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    *cut = 0;
    unsigned char h[16];
    if (c->size < 16 || c->size > UINT32_MAX || rd(c, 0, h, 16) != VG_OK) { seterr(err, errlen, WHO1 ": not a Fallout data file"); return VG_ERR; }
    const uint32_t nd = be32v(h);
    if (!nd || nd > 65536 || 16ull + 17ull * nd > c->size || be32v(h + 8) != 0) { seterr(err, errlen, WHO1 ": not a Fallout data file (its header)"); return VG_ERR; }
    unsigned char *d = malloc((size_t)dn64);
    char **dname = calloc(nd, sizeof *dname);
    size_t cap = 0, nf = 0, nn = 0, ncap = 0;
    f1 *F = NULL;
    char *names = NULL;
    f1 **ord = NULL;
    int rc = VG_ERR;
    if (!d || !dname) { seterr(err, errlen, WHO1 ": out of memory"); goto done; }
    if (rd(c, 0, d, (size_t)dn64) != VG_OK) { seterr(err, errlen, WHO1 ": the directory does not read"); goto done; }
    size_t p = 16;
    for (uint32_t i = 0; i < nd; ++i) {
        if (p >= dn64 || dn64 - p < 1u + d[p]) goto cut;
        dname[i] = malloc(d[p] + 1u);
        if (!dname[i]) { seterr(err, errlen, WHO1 ": out of memory"); goto done; }
        if (!d[p] || !printable(d + p + 1, d[p])) { seterr(err, errlen, WHO1 ": a folder name that is not text"); goto done; }
        memcpy(dname[i], d + p + 1, d[p]);
        dname[i][d[p]] = 0;
        p += 1u + d[p];
    }
    uint64_t dir_end = 0;
    for (uint32_t i = 0; i < nd; ++i) {
        if (dn64 - p < 16) goto cut;
        const uint32_t fc = be32v(d + p);
        p += 16;
        if (fc > VG_MAX_MEMBERS || nf + fc > VG_MAX_MEMBERS) { seterr(err, errlen, WHO1 ": too many files"); goto done; }
        for (uint32_t k = 0; k < fc; ++k) {
            if (p >= dn64 || dn64 - p < 17u + d[p]) goto cut;
            const unsigned l = d[p];
            const unsigned char *e = d + p + 1 + l;
            if (!l || !printable(d + p + 1, l)) { seterr(err, errlen, WHO1 ": a file name that is not text"); goto done; }
            if (nf == cap) {
                cap = cap ? cap * 2 : 1024;
                f1 *q = realloc(F, cap * sizeof *q);
                if (!q) { seterr(err, errlen, WHO1 ": out of memory"); goto done; }
                F = q;
            }
            const size_t dl = strlen(dname[i]), need = dl + 1 + l;
            if (nn + need > ncap) {
                size_t c2 = ncap ? ncap * 2 : 65536;
                while (c2 < nn + need) c2 *= 2;
                char *q = realloc(names, c2);
                if (!q) { seterr(err, errlen, WHO1 ": out of memory"); goto done; }
                names = q;
                ncap = c2;
            }
            memcpy(names + nn, dname[i], dl);
            names[nn + dl] = '\\';
            memcpy(names + nn + dl + 1, d + p + 1, l);
            f1 *f = &F[nf++];
            memset(f, 0, sizeof *f);
            f->name_at = nn;
            f->name_n = need;
            nn += need;
            f->lzss = be32v(e) == 0x40;
            f->at = be32v(e + 4);
            f->size = be32v(e + 8);
            f->n = f->lzss ? be32v(e + 12) : f->size;
            if (f->at > c->size || f->n > c->size - f->at) { seterr(err, errlen, WHO1 ": a file lies outside the data file"); goto done; }
            if (f->lzss && f->size > 18ull * f->n + 18) { seterr(err, errlen, WHO1 ": an LZSS file said to grow past 18 times its bytes"); goto done; }
            p += 17u + l;
        }
    }
    if (!nf) { seterr(err, errlen, WHO1 ": no files"); goto done; }
    dir_end = p;
    ord = malloc((nf ? nf : 1) * sizeof *ord);
    if (!ord) { seterr(err, errlen, WHO1 ": out of memory"); goto done; }
    for (size_t k = 0; k < nf; ++k) ord[k] = &F[k];
    qsort(ord, nf, sizeof *ord, cmp_f1);
    uint64_t end = dir_end;
    for (size_t k = 0; k < nf; ++k) {
        if (!ord[k]->n) continue;
        if (ord[k]->at < end) { seterr(err, errlen, WHO1 ": two files overlap, or a file lies in the directory"); goto done; }
        end = ord[k]->at + ord[k]->n;
    }
    for (size_t k = 0; k < nf; ++k) { ord[k]->content_at = a->content; a->content += ord[k]->n ? ord[k]->size : 0; }
    a->f = F;
    a->nf = nf;
    a->names = names;
    F = NULL;
    names = NULL;
    rc = VG_OK;
    goto done;
cut:
    *cut = 1;
    seterr(err, errlen, WHO1 ": the directory ends early");
done:
    if (dname) for (uint32_t i = 0; i < nd; ++i) free(dname[i]);
    free(dname);
    free(d);
    free(F);
    free(names);
    free(ord);
    return rc;
}

/* the directory, read in pieces that double (1 MiB first) up to DAT1_DIR_MAX: its length is known only by walking it */
static int a1read(const vg_reader *c, a1 *a, char *err, size_t errlen)
{
    const uint64_t most = c->size < DAT1_DIR_MAX ? c->size : DAT1_DIR_MAX;
    for (uint64_t dn = most < (1u << 20) ? most : (1u << 20);; dn = dn * 2 < most ? dn * 2 : most) {
        int cut;
        const int rc = a1read_n(c, a, dn, &cut, err, errlen);
        if (rc == VG_OK || !cut || dn == most) return rc;
    }
}

static int f1_recognise(const vg_reader *c)
{
    a1 a;
    if (a1read(c, &a, NULL, 0) != VG_OK) return 0;
    a1free(&a);
    return 1;
}

static int f1_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    a1 a;
    if (a1read(c, &a, err, errlen) != VG_OK) return VG_ERR;
    vgarc_entry *v = calloc(a.nf ? a.nf : 1, sizeof *v);
    int rc = VG_ERR;
    if (!v) { seterr(err, errlen, WHO1 ": out of memory"); goto done; }
    for (size_t k = 0; k < a.nf; ++k) {
        v[k].name = (const unsigned char *)a.names + a.f[k].name_at;
        v[k].name_n = a.f[k].name_n;
        if (a.f[k].n && a.f[k].size) { v[k].at = a.f[k].content_at; v[k].n = a.f[k].size; }
    }
    rc = vgarc_emit(v, a.nf, 0, VG_IN_CONTENT, WHO1, fn, user, err, errlen);
done:
    free(v);
    a1free(&a);
    return rc;
}

/* an LZSS file's blocks as segments; the file's decoded bytes exactly f->size */
static int f1_blocks(vgsc_build *b, const vg_reader *c, const f1 *f, unsigned char *src, unsigned char *dec, char *err, size_t errlen)
{
    uint64_t q = f->at, left = f->size;
    const uint64_t end = f->at + f->n;
    while (end - q >= 2 && left) {
        unsigned char hb[2];
        if (rd(c, q, hb, 2) != VG_OK) break;
        const unsigned N = (unsigned)hb[0] << 8 | hb[1];
        const unsigned len = N & 0x7FFF;
        if (!len || len > end - q - 2) break;
        if (N & 0x8000) {
            if (len > left) break;
            if (vgsc_raw(b, q, 2, err, errlen) != VG_OK || vgsc_copy(b, q + 2, len, err, errlen) != VG_OK) return VG_ERR;
            left -= len;
        } else {
            if (rd(c, q + 2, src, len) != VG_OK) break;
            size_t used = 0;
            const uint64_t cap = left < DAT1_BLOCK_MAX ? left : DAT1_BLOCK_MAX;
            const uint64_t made = vgsc_olzss_decode(src, len, dec, cap, &used);
            if (!made || used != len) break;
            if (vgsc_raw(b, q, 2, err, errlen) != VG_OK || vgsc_olzss(b, q + 2, len, made, err, errlen) != VG_OK) return VG_ERR;
            left -= made;
        }
        q += 2 + len;
    }
    return vgsc_rest(b, q, end - q, left, err, errlen);
}

static int f1_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    a1 a;
    if (a1read(c, &a, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    f1 **ord = malloc((a.nf ? a.nf : 1) * sizeof *ord);
    unsigned char *src = malloc(0x8000), *dec = malloc(DAT1_BLOCK_MAX);
    vgsc_build *b = vgsc_begin(c, content, record, WHO1);
    if (!ord || !src || !dec || !b) { seterr(err, errlen, WHO1 ": out of memory"); goto done; }
    for (size_t k = 0; k < a.nf; ++k) ord[k] = &a.f[k];
    qsort(ord, a.nf, sizeof *ord, cmp_f1);
    uint64_t pos = 0;
    for (size_t k = 0; k < a.nf; ++k) {
        const f1 *f = ord[k];
        if (!f->n) continue;
        if (vgsc_raw(b, pos, f->at - pos, err, errlen) != VG_OK) goto done;
        const int r = f->lzss ? f1_blocks(b, c, f, src, dec, err, errlen)
                    : f->size ? vgsc_copy(b, f->at, f->n, err, errlen) : vgsc_raw(b, f->at, f->n, err, errlen);
        if (r != VG_OK) goto done;
        pos = f->at + f->n;
    }
    if (vgsc_raw(b, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    if (vgsc_content_at(b) != a.content) { seterr(err, errlen, WHO1 ": the content is not the size its files state"); goto done; }
    rc = vgsc_end(b, MAGIC1, NULL, err, errlen);
done:
    vgsc_free(b);
    free(ord);
    free(src);
    free(dec);
    a1free(&a);
    return rc;
}

static uint64_t f1_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_size(content, record, MAGIC1, WHO1, err, errlen);
}
static void *f1_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgsc_open(content, record, MAGIC1, WHO1, err, errlen);
}

const vg_plugin vg_plugin_fodat1 = {
    VG_PLUGIN_ABI, "FODAT1", 1,
    "Fallout 1 data file (MASTER.DAT, CRITTER.DAT): files stored or LZSS blocks, made again by Okumura's LZSS",
    f1_recognise, f1_list, f1_decode, f1_encoded_size, f1_encoder_open, vgsc_read, vgsc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = fodat1_record_kept
};

/* ---- record_kept (vgplugin.h): FODAT1's record is segs.h's (vgsc_record_kept); FODAT2's is vgseg.h's (fo_record_kept,
 * from VGS_PLUGIN_CALLS) ---- */
static uint64_t fodat1_record_kept(const vg_reader *record) { return vgsc_record_kept(record, MAGIC1); }
