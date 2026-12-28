/* starkit.c - the STARKIT format plugin, version 1 (vgplugin.h): Tcl starpacks, a program with a Metakit database of
 * files appended (Tcl's vfs::mk4, as tclkit and BitRock InstallBuilder's installers and uninstallers ship it: the xvid
 * codec's autoupdate-windows.exe and uninstall.exe). A coded format over vgseg.h: the content is the program and every
 * file as it really is; the record keeps the database's structure. It reads no side inputs.
 *
 * THE FORMAT (Metakit 2.4's file format, as its reader c4_Persist / c4_HandlerSeq lays it out, checked on the real
 * files). The database ends at the file's end, or 48 bytes before it when BitRock's tag follows ("bitrock-lzma-4.0" and
 * a 32-character id). Its last 16 bytes are two big-endian pairs: 0x80000000 and the tail's offset (the database's
 * length less 16), then 0x80 << 24 | the TOC's length and the TOC's offset, every offset from the database's start,
 * which begins "JL" 1A 00 (little-endian columns) and the database's length (u32 big-endian). The TOC: a varint 0, the
 * description's length and the description, which must be the vfs's
 *     dirs[name:S,parent:I,files[name:S,size:I,date:I,contents:B]]
 * then the root's row count (1) and its column: the location (size, offset) of the dirs subview's data. A varint is
 * 7 bits a byte, most significant first, its last byte's high bit set (a leading 0 byte: negative). A subview's data,
 * per row: a varint 0, the row count, then per property its columns: an int column's location; a string or bytes
 * column's data location, the sizes column's location when the data is not empty, and the memo column's location (per
 * memo: the row's distance from the last one, its own location); a subview column's location. An int column holds its
 * rows at 0, 1, 2, 4, 8, 16 or 32 bits (Metakit's width from the column's size and row count; 8, 16 and 32 signed). A
 * string is stored with its NUL. A row's bytes are inline (back to back in the data column, by the sizes) or a memo.
 *
 * Directory d's path: its name under its parent's path (row 0, "<root>", is the root: its parent -1); file f of
 * directory d: d's path, then its name. A file's contents are its bytes (stored, when the contents are as long as its
 * size) or a zlib stream of them (vfs::mk4 compresses when that is smaller).
 *
 * CONTENT and RECORD: vgseg.h's (layout STARKIT/1, magic "VGSTARK1"): pieces "stub.exe" (bytes 0 to the PE's
 * sections' end, stored) and every file's contents (stored, or VGS_ZLIB: the zlib family or its tokens); everything
 * else (the bytes between the stub and the database, the database's structure, BitRock's tag) is the gaps'.
 *
 * Recognised: a PE file with such a database, every location inside it, at most VG_MAX_MEMBERS files, parents that
 * lead to the root without a cycle.
 */
#include "vgsegplug.h"
#include "pehdr.h"

static const char MAGIC[8] = { 'V', 'G', 'S', 'T', 'A', 'R', 'K', '1' };
#define WHO "starkit"
#define DESC "dirs[name:S,parent:I,files[name:S,size:I,date:I,contents:B]]"
#define MK_MAX (1ull << 32)       /* a Metakit file's offsets are 32-bit */
#define MAX_DEPTH 256u

/* ---- the database's bytes, read through a window ------------------------------------------------------------------ */

typedef struct mkdb {
    const vg_reader *c;
    uint64_t base, len;          /* the database: [base, base + len) of the container */
} mkdb;

static int mrd(const mkdb *m, uint64_t off, void *buf, size_t n)
{
    if (off > m->len || n > m->len - off) return VG_ERR;
    return rd(m->c, m->base + off, buf, n);
}

/* a varint at *off (Metakit's PullValue) */
static int pv(const mkdb *m, uint64_t *off, int64_t *v)
{
    unsigned char b;
    uint64_t x = 0;
    int neg = 0;
    for (int k = 0;; ++k) {
        if (k == 10 || mrd(m, *off, &b, 1) != VG_OK) return VG_ERR;
        *off += 1;
        if (k == 0 && b == 0) neg = 1;
        x = (x << 7) + b;
        if (b & 0x80) break;
    }
    x -= 0x80;
    if (x >= MK_MAX) return VG_ERR;
    *v = neg ? ~(int64_t)x : (int64_t)x;
    return VG_OK;
}

typedef struct mloc { uint64_t n, at; } mloc;   /* a column: its size and offset in the database */

static int ploc(const mkdb *m, uint64_t *off, mloc *l)
{
    int64_t n, at = 0;
    if (pv(m, off, &n) != VG_OK || n < 0) return VG_ERR;
    if (n > 0 && (pv(m, off, &at) != VG_OK || at < 0)) return VG_ERR;
    if ((uint64_t)at > m->len || (uint64_t)n > m->len - (uint64_t)at) return VG_ERR;
    l->n = (uint64_t)n; l->at = (uint64_t)at;
    return VG_OK;
}

static int width(uint64_t rows, uint64_t n)
{
    static const unsigned char real[7][6] = { { 8, 16, 1, 32, 2, 4 }, { 4, 8, 1, 16, 2, 0 }, { 2, 4, 8, 1, 0, 16 }, { 2, 4, 0, 8, 1, 0 },
                                              { 1, 2, 4, 0, 8, 0 }, { 1, 2, 4, 0, 0, 8 }, { 1, 2, 0, 4, 0, 0 } };
    if (rows == 0 || n == 0) return 0;
    uint64_t w = (n * 8) / rows;
    if (rows <= 7 && n <= 6) w = real[rows - 1][n - 1];
    if (w != 1 && w != 2 && w != 4 && w != 8 && w != 16 && w != 32) return -1;
    if ((rows * w + 7) / 8 > n) return -1;
    return (int)w;
}

/* row r of an int column (rows rows) */
static int iget(const mkdb *m, const mloc *l, uint64_t rows, uint64_t r, int64_t *v)
{
    int w = width(rows, l->n);
    if (w < 0) return VG_ERR;
    if (w == 0) { *v = 0; return VG_OK; }
    unsigned char b[4];
    if (w < 8) {
        uint64_t bit = r * (uint64_t)w;
        if (mrd(m, l->at + bit / 8, b, 1) != VG_OK) return VG_ERR;
        *v = (b[0] >> (bit % 8)) & ((1u << w) - 1);
        return VG_OK;
    }
    size_t k = (size_t)w / 8;
    if (mrd(m, l->at + r * k, b, k) != VG_OK) return VG_ERR;
    if (k == 1) *v = (int8_t)b[0];
    else if (k == 2) *v = (int16_t)(uint16_t)(b[0] | b[1] << 8);
    else *v = (int32_t)le32(b);
    return VG_OK;
}

/* a string or bytes column: where each row's bytes are */
typedef struct mbytes { uint64_t *at, *n; } mbytes;

static void mb_free(mbytes *b) { free(b->at); free(b->n); b->at = b->n = NULL; }

static int pbytes(const mkdb *m, uint64_t *off, uint64_t rows, mbytes *B)
{
    mloc data, sizes = { 0, 0 }, memo;
    B->at = calloc(rows ? rows : 1, sizeof *B->at); B->n = calloc(rows ? rows : 1, sizeof *B->n);
    if (!B->at || !B->n) return VG_ERR;
    if (ploc(m, off, &data) != VG_OK) return VG_ERR;
    if (data.n > 0 && ploc(m, off, &sizes) != VG_OK) return VG_ERR;
    if (ploc(m, off, &memo) != VG_OK) return VG_ERR;
    uint64_t at = data.at;
    for (uint64_t r = 0; r < rows; ++r) {
        int64_t s = 0;
        if (data.n > 0 && iget(m, &sizes, rows, r, &s) != VG_OK) return VG_ERR;
        if (s < 0 || (uint64_t)s > data.at + data.n - at) return VG_ERR;
        B->at[r] = at; B->n[r] = (uint64_t)s; at += (uint64_t)s;
    }
    if (at != data.at + data.n) return VG_ERR;
    uint64_t p = memo.at, e = memo.at + memo.n;
    int64_t row = 0;
    while (p < e) {
        int64_t d;
        mloc l;
        if (pv(m, &p, &d) != VG_OK || d < 0) return VG_ERR;
        row += d;
        if (row >= (int64_t)rows || ploc(m, &p, &l) != VG_OK || p > e) return VG_ERR;
        if (B->n[row] != 0) return VG_ERR;
        B->at[row] = l.at; B->n[row] = l.n;
        row++;
    }
    return VG_OK;
}

/* ---- the parse ------------------------------------------------------------------------------------------------------ */

/* the database of a container: VG_OK and *m when there is one */
static int find_db(const vg_reader *c, mkdb *m, uint64_t *stub_end)
{
    peh_info *pi = malloc(sizeof *pi);
    if (!pi) return VG_ERR;
    int ok = peh_read(c, pi) == VG_OK;
    *stub_end = pi->end;
    free(pi);
    if (!ok) return VG_ERR;
    for (int k = 0; k < 2; ++k) {
        uint64_t end = c->size;
        if (k == 1) {
            unsigned char t[16];
            if (c->size < 48 || rd(c, c->size - 48, t, 16) != VG_OK || memcmp(t, "bitrock-lzma-", 13) != 0) continue;
            end = c->size - 48;
        }
        unsigned char t[16], h[8];
        if (end < *stub_end + 24 || rd(c, end - 16, t, 16) != VG_OK) continue;
        uint32_t a = be32(t), tail = be32(t + 4), b = be32(t + 8), toc = be32(t + 12);
        if (a != 0x80000000u || (b >> 24) != 0x80 || (uint64_t)tail + 16 > end) continue;
        uint64_t base = end - 16 - tail;
        if (base < *stub_end || rd(c, base, h, 8) != VG_OK || memcmp(h, "JL\x1a\0", 4) != 0 || be32(h + 4) != end - base) continue;
        if ((uint64_t)toc + (b & 0xFFFFFFu) > tail) continue;
        m->c = c; m->base = base; m->len = end - base;
        return VG_OK;
    }
    return VG_ERR;
}

typedef struct dirent_ { uint64_t name_at, name_n; int64_t parent; } dirent_;

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    mkdb m;
    uint64_t stub_end;
    if (find_db(c, &m, &stub_end) != VG_OK) { seterr(err, errlen, "starkit: not a program with a Metakit database appended"); return VG_ERR; }
    unsigned char t[16];
    rd(c, m.base + m.len - 16, t, 16);
    uint64_t off = be32(t + 12);
    int64_t v, n, rows;
    char desc[sizeof DESC];
    if (pv(&m, &off, &v) != VG_OK || v != 0 || pv(&m, &off, &n) != VG_OK || n != (int64_t)strlen(DESC) ||
        mrd(&m, off, desc, (size_t)n) != VG_OK || memcmp(desc, DESC, (size_t)n) != 0) {
        seterr(err, errlen, "starkit: the database is not Tcl's vfs (" DESC ")");
        return VG_ERR;
    }
    off += (uint64_t)n;
    mloc dl;
    if (pv(&m, &off, &rows) != VG_OK || rows != 1 || ploc(&m, &off, &dl) != VG_OK) { seterr(err, errlen, "starkit: the root does not read"); return VG_ERR; }
    /* the dirs subview */
    uint64_t p = dl.at;
    int64_t nd;
    mbytes dname = { 0 }, fname = { 0 }, fcont = { 0 };
    dirent_ *D = NULL;
    char *path = NULL;
    int rc = VG_ERR;
    mloc parent, fl;
    if (pv(&m, &p, &v) != VG_OK || v != 0 || pv(&m, &p, &nd) != VG_OK || nd < 1 || nd > (int64_t)VG_MAX_MEMBERS) { seterr(err, errlen, "starkit: the dirs view does not read"); goto out; }
    if (pbytes(&m, &p, (uint64_t)nd, &dname) != VG_OK || ploc(&m, &p, &parent) != VG_OK || ploc(&m, &p, &fl) != VG_OK || p > dl.at + dl.n) {
        seterr(err, errlen, "starkit: the dirs view's columns do not read");
        goto out;
    }
    D = calloc((size_t)nd, sizeof *D);
    path = malloc(VG_MAX_PATH + 1);
    if (!D || !path) { seterr(err, errlen, "starkit: out of memory"); goto out; }
    for (int64_t d = 0; d < nd; ++d) {
        D[d].name_at = dname.at[d]; D[d].name_n = dname.n[d];
        if (iget(&m, &parent, (uint64_t)nd, (uint64_t)d, &D[d].parent) != VG_OK || D[d].parent >= nd || (d > 0 && D[d].parent < 0) || (d == 0 && D[d].parent >= 0)) {
            seterr(err, errlen, "starkit: directory %lld's parent is not a directory", (long long)d);
            goto out;
        }
    }
    /* the program, then every directory's files */
    vgs_add_file(P, "stub.exe", 8);
    vgs_add_piece(P, 0, stub_end, stub_end, VGS_STORED);
    uint64_t q = fl.at;
    for (int64_t d = 0; d < nd; ++d) {
        /* its path: its names up to the root (not the root's own) */
        uint64_t chain[MAX_DEPTH];
        size_t depth = 0;
        for (int64_t x = d; x > 0; x = D[x].parent) {
            if (depth == MAX_DEPTH) { seterr(err, errlen, "starkit: directory %lld is deeper than %u, or in a cycle", (long long)d, MAX_DEPTH); goto out; }
            chain[depth++] = (uint64_t)x;
        }
        size_t pn = 0;
        for (size_t k = depth; k-- > 0;) {
            const dirent_ *e = &D[chain[k]];
            if (e->name_n < 2 || pn + e->name_n > VG_MAX_PATH) { seterr(err, errlen, "starkit: a directory's name is empty or the path too long"); goto out; }
            if (mrd(&m, e->name_at, path + pn, (size_t)e->name_n) != VG_OK || path[pn + e->name_n - 1] != 0) { seterr(err, errlen, "starkit: a directory's name is not a string"); goto out; }
            pn += e->name_n - 1;
            path[pn++] = '/';
        }
        int64_t nf;
        if (pv(&m, &q, &v) != VG_OK || v != 0 || pv(&m, &q, &nf) != VG_OK || nf < 0 || nf > (int64_t)VG_MAX_MEMBERS) { seterr(err, errlen, "starkit: directory %lld's files do not read", (long long)d); goto out; }
        if (nf == 0) continue;
        mloc fsize, fdate;
        mb_free(&fname); mb_free(&fcont);
        if (pbytes(&m, &q, (uint64_t)nf, &fname) != VG_OK || ploc(&m, &q, &fsize) != VG_OK || ploc(&m, &q, &fdate) != VG_OK ||
            pbytes(&m, &q, (uint64_t)nf, &fcont) != VG_OK || q > fl.at + fl.n) {
            seterr(err, errlen, "starkit: directory %lld's files' columns do not read", (long long)d);
            goto out;
        }
        for (int64_t f = 0; f < nf; ++f) {
            int64_t size;
            if (fname.n[f] < 2 || pn + fname.n[f] > VG_MAX_PATH || mrd(&m, fname.at[f], path + pn, (size_t)fname.n[f]) != VG_OK ||
                path[pn + fname.n[f] - 1] != 0 || iget(&m, &fsize, (uint64_t)nf, (uint64_t)f, &size) != VG_OK || size < 0) {
                seterr(err, errlen, "starkit: a file of directory %lld does not read", (long long)d);
                goto out;
            }
            vgs_add_file(P, path, pn + fname.n[f] - 1);
            uint64_t at = m.base + fcont.at[f], cn = fcont.n[f];
            if ((uint64_t)size == cn) vgs_add_piece(P, at, cn, cn, VGS_STORED);
            else if (cn < 2 || (uint64_t)size > VGS_PIECE_MAX) { seterr(err, errlen, "starkit: a file of %lld bytes in %llu", (long long)size, (unsigned long long)cn); goto out; }
            else vgs_add_piece(P, at, cn, (uint64_t)size, VGS_ZLIB);
            if (P->nf > VG_MAX_MEMBERS) { seterr(err, errlen, "starkit: more than %u files", VG_MAX_MEMBERS); goto out; }
        }
    }
    if (q != fl.at + fl.n) { seterr(err, errlen, "starkit: the files view's data is not as long as its column"); goto out; }
    if (P->oom) { seterr(err, errlen, "starkit: out of memory"); goto out; }
    rc = VG_OK;
out:
    mb_free(&dname); mb_free(&fname); mb_free(&fcont);
    free(D); free(path);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int starkit_recognise(const vg_reader *c)
{
    mkdb m;
    uint64_t e;
    return find_db(c, &m, &e) == VG_OK;
}

VGS_PLUGIN_CALLS(starkit, parse, MAGIC, WHO, 0)

const vg_plugin vg_plugin_starkit = {
    VG_PLUGIN_ABI, "STARKIT", 1,
    "Tcl starpacks: a program with a Metakit database of files (Tcl's vfs::mk4: tclkit, BitRock InstallBuilder's "
    "installers and uninstallers): the program and every file, zlib-compressed ones made again",
    starkit_recognise, starkit_list, starkit_decode, starkit_encoded_size, starkit_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = starkit_record_kept
};
