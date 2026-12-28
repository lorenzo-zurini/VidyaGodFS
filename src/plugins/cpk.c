/* cpk.c - the CPK format plugin, version 1 (vgplugin.h): CRI Middleware's packed files (".cpk": CRI File System, Sonic
 * Unleashed's sound banks and many other games'). Over the shared engine (vgseg.h): every file is a stored range, the
 * rest (the headers, the tables, the padding) the record's gaps. It reads no side inputs.
 *
 * THE FORMAT. "CPK ", 4 bytes (0xFF: the tables are plain), the header table's size (4), 4 bytes; at 16 the header
 * table, an @UTF table; then (at the offsets the header table states) "TOC ", "ITOC", "ETOC", "GTOC" blocks, each a
 * 16-byte head like the file's and an @UTF table; the files' data from ContentOffset on.
 * An @UTF TABLE (big-endian): "@UTF", its size (4, from byte 8); from byte 8: a version (2), the rows' offset (2), the
 * strings' offset (4), the data's offset (4), the table name's offset in the strings (4), the column count (2), a row's
 * length (2), the row count (4); per column a flags byte (high nibble: 1 none, 3 a constant that follows, 5 a value per
 * row; low nibble the type: 0/1 a byte, 2/3 two, 4/5 four, 6/7 eight, 8 a float, 10 a string's offset, 11 data's offset
 * and size) and its name's offset (4); the rows; the strings (NUL-terminated); the data.
 * The header table's ContentOffset, TocOffset and Files; the TOC table's rows: DirName, FileName, FileSize, ExtractSize,
 * FileOffset (from the lower of ContentOffset and TocOffset).
 *
 * MEMBERS: each TOC row by "DirName/FileName" (UTF-8 or Windows-1252, '/' separating folders; duplicates get "~2", …).
 * Refused: a table that is not plain @UTF (an encrypted one), a CPK without a TOC (ID-only ITOC packs), and files
 * CRILAYLA-compressed (FileSize other than ExtractSize: no CPK in the library has one; their encoder is CRI's own and
 * closed). Recognised: "CPK ", a plain @UTF header table that fits.
 */
#include "vgsegplug.h"

static const char MAGIC[8] = { 'V', 'G', 'C', 'P', 'K', '0', '1', 0 };
#define WHO "cpk"
#define UTF_MAX (64u << 20)       /* an @UTF table's bytes, at most */
#define CPK_MAX_FILES (1u << 20)

static uint32_t b16(const unsigned char *p) { return (uint32_t)p[0] << 8 | p[1]; }
static uint64_t b64(const unsigned char *p) { return (uint64_t)be32(p) << 32 | be32(p + 4); }

typedef struct utfcol { uint32_t flags; const char *name; uint32_t at; } utfcol;   /* at: in the row, or the constant's */
typedef struct utf {
    unsigned char *t;             /* the table from its byte 8 */
    uint32_t n, rows_at, strings_at, data_at, ncol, rowlen, nrows;
    utfcol *col;
} utf;

static void utf_free(utf *u) { free(u->t); free(u->col); memset(u, 0, sizeof *u); }

static int type_size(uint32_t ty)
{
    switch (ty) {
    case 0: case 1: return 1;
    case 2: case 3: return 2;
    case 4: case 5: case 8: case 10: return 4;
    case 6: case 7: case 11: return 8;
    default: return -1;
    }
}

static const char *utf_str(const utf *u, uint32_t off)
{
    if (off >= u->n - u->strings_at) return NULL;
    const char *s = (const char *)u->t + u->strings_at + off;
    return memchr(s, 0, u->n - u->strings_at - off) ? s : NULL;
}

/* the @UTF table at `at` of the container */
static int utf_read(const vg_reader *c, uint64_t at, utf *u)
{
    memset(u, 0, sizeof *u);
    unsigned char h[8];
    if (rd(c, at, h, 8) != VG_OK || memcmp(h, "@UTF", 4) != 0) return VG_ERR;
    u->n = be32(h + 4);
    if (u->n < 24 || u->n > UTF_MAX || !(u->t = malloc(u->n + 1)) || rd(c, at + 8, u->t, u->n) != VG_OK) { utf_free(u); return VG_ERR; }
    u->t[u->n] = 0;
    u->rows_at = b16(u->t + 2);
    u->strings_at = be32(u->t + 4);
    u->data_at = be32(u->t + 8);
    u->ncol = b16(u->t + 16);
    u->rowlen = b16(u->t + 18);
    u->nrows = be32(u->t + 20);
    if (u->strings_at > u->n || u->rows_at > u->strings_at || (uint64_t)u->rowlen * u->nrows > u->strings_at - u->rows_at ||
        u->ncol > 1024 || !(u->col = calloc(u->ncol ? u->ncol : 1, sizeof *u->col))) { utf_free(u); return VG_ERR; }
    uint32_t p = 24, roff = 0;
    for (uint32_t i = 0; i < u->ncol; ++i) {
        if (p + 5 > u->rows_at) { utf_free(u); return VG_ERR; }
        uint32_t fl = u->t[p], st = fl & 0xF0;
        int sz = type_size(fl & 0x0F);
        const char *nm = utf_str(u, be32(u->t + p + 1));
        p += 5;
        if (!nm || sz < 0 || (st != 0x10 && st != 0x30 && st != 0x50)) { utf_free(u); return VG_ERR; }
        u->col[i].flags = fl;
        u->col[i].name = nm;
        if (st == 0x30) { if (p + (uint32_t)sz > u->rows_at) { utf_free(u); return VG_ERR; } u->col[i].at = p; p += (uint32_t)sz; }
        else if (st == 0x50) { u->col[i].at = roff; roff += (uint32_t)sz; }
    }
    if (roff > u->rowlen) { utf_free(u); return VG_ERR; }
    return VG_OK;
}

/* row r's column `name` as an integer (*v) or a string (*s); 1: found, 0: no such column (or a null one), -1: bad */
static int utf_get(const utf *u, uint32_t r, const char *name, uint64_t *v, const char **s)
{
    for (uint32_t i = 0; i < u->ncol; ++i) {
        if (strcmp(u->col[i].name, name) != 0) continue;
        uint32_t fl = u->col[i].flags, ty = fl & 0x0F;
        if ((fl & 0xF0) == 0x10) return 0;
        const unsigned char *p = (fl & 0xF0) == 0x30 ? u->t + u->col[i].at : u->t + u->rows_at + (uint64_t)r * u->rowlen + u->col[i].at;
        switch (ty) {
        case 0: case 1: if (v) *v = p[0]; return v ? 1 : -1;
        case 2: case 3: if (v) *v = b16(p); return v ? 1 : -1;
        case 4: case 5: if (v) *v = be32(p); return v ? 1 : -1;
        case 6: case 7: if (v) *v = b64(p); return v ? 1 : -1;
        case 10: if (!s || !(*s = utf_str(u, be32(p)))) return -1; return 1;
        default: return -1;
        }
    }
    return 0;
}

static int head(const vg_reader *c, utf *h)
{
    unsigned char m[16];
    if (c->size < 0x40 || rd(c, 0, m, 16) != VG_OK || memcmp(m, "CPK ", 4) != 0) return 0;
    return utf_read(c, 16, h) == VG_OK;
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    utf h, t;
    memset(&t, 0, sizeof t);
    if (!head(c, &h)) { seterr(err, errlen, "cpk: not a CPK this plugin reads (a plain @UTF header table)"); return VG_ERR; }
    int rc = VG_ERR;
    char *path = malloc(2 * VG_MAX_PATH + 2);
    uint64_t content = 0, toc = 0, files = 0;
    unsigned char m[4];
    if (!path) { seterr(err, errlen, "cpk: out of memory"); goto done; }
    if (utf_get(&h, 0, "ContentOffset", &content, NULL) != 1 || utf_get(&h, 0, "TocOffset", &toc, NULL) != 1 || !toc ||
        utf_get(&h, 0, "Files", &files, NULL) < 0) {
        seterr(err, errlen, "cpk: no TOC (an ID-only pack) or no ContentOffset"); goto done;
    }
    if (toc > c->size || rd(c, toc, m, 4) != VG_OK || memcmp(m, "TOC ", 4) != 0 || utf_read(c, toc + 16, &t) != VG_OK) {
        seterr(err, errlen, "cpk: the TOC does not read (or is not plain @UTF)"); goto done;
    }
    if (t.nrows > CPK_MAX_FILES) { seterr(err, errlen, "cpk: too many files"); goto done; }
    uint64_t base = content < toc ? content : toc;
    for (uint32_t r = 0; r < t.nrows; ++r) {
        const char *dir = "", *name = NULL;
        uint64_t fsz, xsz, off;
        if (utf_get(&t, r, "DirName", NULL, &dir) < 0 || utf_get(&t, r, "FileName", NULL, &name) != 1 ||
            utf_get(&t, r, "FileSize", &fsz, NULL) != 1 || utf_get(&t, r, "FileOffset", &off, NULL) != 1) {
            seterr(err, errlen, "cpk: TOC row %u does not read", r); goto done;
        }
        if (utf_get(&t, r, "ExtractSize", &xsz, NULL) != 1) xsz = fsz;
        if (xsz != fsz) { seterr(err, errlen, "cpk: %s is CRILAYLA-compressed (%llu bytes of %llu)", name, (unsigned long long)fsz, (unsigned long long)xsz); goto done; }
        if (off > c->size - base || fsz > c->size - base - off) { seterr(err, errlen, "cpk: %s runs past the end", name); goto done; }
        size_t dl = strlen(dir), nl = strlen(name);
        if (dl > VG_MAX_PATH || nl > VG_MAX_PATH) { seterr(err, errlen, "cpk: a name too long"); goto done; }
        memcpy(path, dir, dl);
        size_t pl = dl;
        if (dl) path[pl++] = '/';
        memcpy(path + pl, name, nl);
        pl += nl;
        vgs_add_file(P, path, pl);
        if (fsz) vgs_add_piece(P, base + off, fsz, fsz, VGS_STORED);
    }
    if (P->oom) { seterr(err, errlen, "cpk: out of memory"); goto done; }
    rc = VG_OK;
done:
    free(path);
    utf_free(&h);
    utf_free(&t);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int cpk_recognise(const vg_reader *c)
{
    utf h;
    if (!head(c, &h)) return 0;
    utf_free(&h);
    return 1;
}

VGS_PLUGIN_CALLS(cpk, parse, MAGIC, WHO, 0)

const vg_plugin vg_plugin_cpk = {
    VG_PLUGIN_ABI, "CPK", 1,
    "CRI Middleware packed file (.cpk, plain @UTF tables; Sonic Unleashed): its files stored",
    cpk_recognise, cpk_list, cpk_decode, cpk_encoded_size, cpk_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = cpk_record_kept
};
