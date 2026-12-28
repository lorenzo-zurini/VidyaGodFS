/* romfs.c - the ROMFS format plugin, version 1 (vgplugin.h): the Nintendo Switch's read-only file system image (the
 * "romfs.bin" of a game's data: what an NCA's RomFS section holds once decrypted, and what hactool, nxdumptool and the PC
 * ports of Switch games write out). Over the shared engine (vgseg.h): every file is a stored range (a file kept
 * compressed inside, such as Tears of the Kingdom's .zs, is decoded by its own plugin). It reads no side inputs. An
 * image still inside its NCA is AES-encrypted with the console's keys: that is an NCA, never this format (this plugin
 * never decrypts).
 *
 * THE FORMAT (little-endian). A header of ten 64-bit words: its size (0x50), then offset and size of the directory hash
 * table, the directory metadata table, the file hash table and the file metadata table, then the file data's offset.
 * A DIRECTORY entry (in the directory metadata, by its offset there, the root at 0): its parent, next sibling, first
 * child directory and first file (offsets, 0xFFFFFFFF: none), the next entry in its hash bucket, its name's length and
 * the name (UTF-8, padded to 4 bytes). A FILE entry: its parent, next sibling, its data's offset (from the file data's
 * offset) and size (64-bit), the next entry in its hash bucket, its name's length and the name. The hash tables are
 * bucket heads (32-bit offsets). Every table, the padding between files and the bytes between the sections are kept as
 * they are (the engine's gaps, compressed).
 *
 * MEMBERS: every file, by its path from the root ("Pack/ZsDic.pack.zs"); a directory met twice (a loop) is refused, so
 * is a file met twice or whose data runs past the image. Duplicates get "~2", … Recognised: a header size of 0x50, tables and data
 * that fit, and a root directory entry with no parent name.
 */
#include "vgsegplug.h"

static const char MAGIC[8] = { 'V', 'G', 'R', 'O', 'M', 'F', 'S', '1' };
#define WHO "romfs"
#define TABLE_MAX (1024u << 20)
#define NONE 0xFFFFFFFFu

typedef struct rhead { uint64_t dh, dhn, dm, dmn, fh, fhn, fm, fmn, data; } rhead;

static int head(const unsigned char *h, uint64_t size, rhead *r)
{
    if (size < 0x50 || le64(h) != 0x50) return 0;
    r->dh = le64(h + 8); r->dhn = le64(h + 16); r->dm = le64(h + 24); r->dmn = le64(h + 32);
    r->fh = le64(h + 40); r->fhn = le64(h + 48); r->fm = le64(h + 56); r->fmn = le64(h + 64); r->data = le64(h + 72);
    const uint64_t at[4] = { r->dh, r->dm, r->fh, r->fm }, n[4] = { r->dhn, r->dmn, r->fhn, r->fmn };
    for (int i = 0; i < 4; ++i) if (at[i] < 0x50 || at[i] > size || n[i] > size - at[i]) return 0;
    return r->dmn >= 0x18 && r->dmn + r->fmn <= TABLE_MAX && r->data >= 0x50 && r->data <= size && !(r->dhn & 3) && !(r->fhn & 3);
}

typedef struct walk {
    const vg_reader *c;
    rhead r;
    unsigned char *dm, *fm, *seen, *fseen;
    vgs_parse *P;
    char *path;
    uint64_t files;
    char *err;
    size_t errlen;
} walk;

/* an entry's name at table t[o + head, …): its length, or -1 */
static long entry_name(const unsigned char *t, uint64_t tn, uint64_t o, uint64_t headn, const char **s)
{
    if (o > tn || headn > tn - o) return -1;
    uint64_t nl = le32(t + o + headn - 4);
    if (nl > tn - o - headn || nl > VG_MAX_PATH) return -1;
    *s = (const char *)t + o + headn;
    return (long)nl;
}

static int add_part(walk *w, size_t plen, const char *nm, long nl, size_t *np)
{
    if (nl <= 0 || memchr(nm, 0, (size_t)nl)) { seterr(w->err, w->errlen, "romfs: an entry with an empty or broken name"); return VG_ERR; }
    if (plen + 1 + (size_t)nl > VG_MAX_PATH) { seterr(w->err, w->errlen, "romfs: a path longer than %u bytes", VG_MAX_PATH); return VG_ERR; }
    size_t at = plen;
    if (plen) w->path[at++] = '/';
    memcpy(w->path + at, nm, (size_t)nl);
    *np = at + (size_t)nl;
    return VG_OK;
}

static int visit(walk *w, uint64_t dir, size_t plen, int depth)
{
    if (dir > w->r.dmn - 0x18 || (dir & 3) || w->seen[dir / 4] || depth > 256) {
        seterr(w->err, w->errlen, "romfs: directory %llu is met twice or is outside its table", (unsigned long long)dir);
        return VG_ERR;
    }
    w->seen[dir / 4] = 1;
    const unsigned char *d = w->dm + dir;
    /* its files */
    uint64_t f = le32(d + 12);
    while (f != NONE) {
        const char *nm;
        long nl = entry_name(w->fm, w->r.fmn, f, 0x20, &nm);
        if (nl < 0 || (f & 3) || w->fseen[f / 4]) { seterr(w->err, w->errlen, "romfs: file entry %llu is met twice or is outside its table", (unsigned long long)f); return VG_ERR; }
        if (++w->files > VG_MAX_MEMBERS) { seterr(w->err, w->errlen, "romfs: more than %u files", VG_MAX_MEMBERS); return VG_ERR; }
        w->fseen[f / 4] = 1;
        const unsigned char *e = w->fm + f;
        uint64_t off = le64(e + 8), size = le64(e + 16);
        if (off > w->c->size - w->r.data || size > w->c->size - w->r.data - off) { seterr(w->err, w->errlen, "romfs: a file's data runs past the image"); return VG_ERR; }
        size_t np;
        if (add_part(w, plen, nm, nl, &np) != VG_OK) return VG_ERR;
        vgs_add_file(w->P, w->path, np);
        if (size) vgs_add_piece(w->P, w->r.data + off, size, size, VGS_STORED);
        f = le32(e + 4);
    }
    /* its directories */
    uint64_t c = le32(d + 8);
    while (c != NONE) {
        const char *nm;
        long nl = entry_name(w->dm, w->r.dmn, c, 0x18, &nm);
        if (nl < 0) { seterr(w->err, w->errlen, "romfs: directory entry %llu is outside its table", (unsigned long long)c); return VG_ERR; }
        size_t np;
        if (add_part(w, plen, nm, nl, &np) != VG_OK || visit(w, c, np, depth + 1) != VG_OK) return VG_ERR;
        c = le32(w->dm + c + 4);
        if (c != NONE && (c > w->r.dmn - 0x18 || w->seen[c / 4])) { seterr(w->err, w->errlen, "romfs: a directory loop"); return VG_ERR; }
    }
    return VG_OK;
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[0x50];
    walk w;
    memset(&w, 0, sizeof w);
    if (c->size < 0x50 || rd(c, 0, h, 0x50) != VG_OK || !head(h, c->size, &w.r)) { seterr(err, errlen, "romfs: not a RomFS image"); return VG_ERR; }
    w.c = c; w.P = P; w.err = err; w.errlen = errlen;
    w.dm = malloc((size_t)w.r.dmn);
    w.fm = malloc(w.r.fmn ? (size_t)w.r.fmn : 1);
    w.seen = calloc((size_t)w.r.dmn / 4 + 1, 1);
    w.fseen = calloc((size_t)w.r.fmn / 4 + 1, 1);
    w.path = malloc(VG_MAX_PATH + 1);
    int rc = VG_ERR;
    if (!w.dm || !w.fm || !w.seen || !w.fseen || !w.path) { seterr(err, errlen, "romfs: out of memory"); goto done; }
    if (rd(c, w.r.dm, w.dm, (size_t)w.r.dmn) != VG_OK || rd(c, w.r.fm, w.fm, (size_t)w.r.fmn) != VG_OK) { seterr(err, errlen, "romfs: its tables do not read"); goto done; }
    if (le32(w.dm) != 0 || le32(w.dm + 0x14) != 0) { seterr(err, errlen, "romfs: its root directory is not one"); goto done; }
    if (visit(&w, 0, 0, 0) != VG_OK) goto done;
    if (P->oom) { seterr(err, errlen, "romfs: out of memory"); goto done; }
    rc = VG_OK;
done:
    free(w.dm);
    free(w.fm);
    free(w.seen);
    free(w.fseen);
    free(w.path);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int romfs_recognise(const vg_reader *c)
{
    unsigned char h[0x50], root[0x18];
    rhead r;
    return c->size >= 0x50 && rd(c, 0, h, 0x50) == VG_OK && head(h, c->size, &r) && rd(c, r.dm, root, 0x18) == VG_OK &&
           le32(root) == 0 && le32(root + 0x14) == 0;
}

VGS_PLUGIN_CALLS(romfs, parse, MAGIC, WHO, 0)

const vg_plugin vg_plugin_romfs = {
    VG_PLUGIN_ABI, "ROMFS", 1,
    "Nintendo Switch RomFS image (romfs.bin, decrypted): its files by path, each a stored range; tables and padding kept",
    romfs_recognise, romfs_list, romfs_decode, romfs_encoded_size, romfs_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = romfs_record_kept
};
