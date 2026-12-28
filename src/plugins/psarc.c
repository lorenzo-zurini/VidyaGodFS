/* psarc.c - the PSARC format plugin, version 1 (vgplugin.h): Sony's PlayStation archives (".psarc": PS3, PS4, Vita; the
 * zlib kind). Over the shared engine (vgseg.h): each file is a run of blocks, each a zlib stream (the zlib family, or
 * its tokens) or stored. It reads no side inputs.
 *
 * THE FORMAT (big-endian). "PSAR", the version (2 + 2 bytes), the compression ("zlib"; "lzma" is not read: not met in
 * the library), the table of contents' length (from the file's start), its entry size (30), the file count, the block
 * size, the archive flags (4: the table is encrypted: not read). Per file: an MD5 (16 bytes), its first block's index,
 * its decoded size and its data's offset (5 bytes each). Then the block sizes (2 bytes each with blocks up to 64 KiB,
 * 3 up to 16 MiB, else 4; 0 means a whole block); the data. A file's blocks follow each other from its offset: block k
 * decodes to the block size, its last to what is left; a block whose size is its decoded size is stored, any other is
 * a zlib stream. File 0 is the MANIFEST: the other files' names, one per line ('\n'), in order.
 *
 * MEMBERS: the manifest as "#manifest", every other file by its line of the manifest as a path ('/' separates folders;
 * the leading '/' goes); a file without a line is "#" and its index. Duplicates get "~2", … list inflates the manifest
 * (it is the directory; at most PSARC_MANIFEST_MAX bytes) and nothing else. Recognised: "PSAR", "zlib" and a table
 * that fits.
 */
#include "vgsegplug.h"

#include <zlib.h>

static const char MAGIC[8] = { 'V', 'G', 'P', 'S', 'A', 'R', '1', 0 };
#define WHO "psarc"
#define PSARC_MANIFEST_MAX (64u << 20)
#define TOC_MAX (256u << 20)

static uint64_t be40(const unsigned char *p) { return (uint64_t)p[0] << 32 | (uint64_t)be32(p + 1); }

typedef struct phead { uint64_t toc, esz, count, block; unsigned bk; } phead;

static int head(const unsigned char *h, uint64_t size, phead *p)
{
    if (size < 32 || memcmp(h, "PSAR", 4) != 0 || memcmp(h + 8, "zlib", 4) != 0) return 0;
    p->toc = be32(h + 12);
    p->esz = be32(h + 16);
    p->count = be32(h + 20);
    p->block = be32(h + 24);
    uint32_t flags = be32(h + 28);
    if (flags & 4) return 0;
    if (p->esz < 30 || p->block == 0 || p->toc > size || p->toc > TOC_MAX || p->count > VG_MAX_MEMBERS || p->count == 0 ||
        32 + p->count * p->esz > p->toc)
        return 0;
    p->bk = p->block <= 0x10000 ? 2 : p->block <= 0x1000000 ? 3 : 4;
    return 1;
}

/* inflates the blocks of file 0 into *out (its decoded size, at most PSARC_MANIFEST_MAX); VG_OK or VG_ERR */
static int manifest(const vg_reader *c, const vgs_parse *P, size_t first, size_t count, unsigned char **out, size_t *outn)
{
    uint64_t total = 0;
    for (size_t k = first; k < first + count; ++k) total += P->p[k].dn;
    if (total > PSARC_MANIFEST_MAX) return VG_ERR;
    unsigned char *m = malloc((size_t)total + 1), *z = NULL;
    if (!m) return VG_ERR;
    size_t at = 0;
    for (size_t k = first; k < first + count; ++k) {
        const vgs_piece *q = &P->p[k];
        unsigned char *z2 = realloc(z, (size_t)q->n + 1);
        if (!z2 || rd(c, q->at, z2, (size_t)q->n) != VG_OK) { free(z2 ? z2 : z); free(m); return VG_ERR; }
        z = z2;
        if (q->kind == VGS_STORED) memcpy(m + at, z, (size_t)q->n);
        else {
            uLongf got = (uLongf)q->dn;
            if (uncompress(m + at, &got, z, (uLong)q->n) != Z_OK || got != q->dn) { free(z); free(m); return VG_ERR; }
        }
        at += (size_t)q->dn;
    }
    free(z);
    *out = m;
    *outn = at;
    return VG_OK;
}

/* the pieces (and, with names, the files' names from the manifest) */
static int parse_named(const vg_reader *c, vgs_parse *P, int names, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[32];
    phead ph;
    if (c->size < 32 || rd(c, 0, h, 32) != VG_OK || !head(h, c->size, &ph)) { seterr(err, errlen, "psarc: not a zlib PSARC with a plain table"); return VG_ERR; }
    unsigned char *t = malloc((size_t)ph.toc), *man = NULL;
    size_t man_n = 0;
    vgs_parse B;
    memset(&B, 0, sizeof B);
    int rc = VG_ERR;
    if (!t || rd(c, 0, t, (size_t)ph.toc) != VG_OK) { seterr(err, errlen, "psarc: the table does not read"); goto done; }
    uint64_t bt = 32 + ph.count * ph.esz, nblocks = (ph.toc - bt) / ph.bk;
    /* the blocks of every file, into B (one file each, unnamed) */
    for (uint64_t i = 0; i < ph.count; ++i) {
        const unsigned char *e = t + 32 + i * ph.esz;
        uint64_t bi = be32(e + 16), dn = be40(e + 20), off = be40(e + 25);
        uint64_t nb = (dn + ph.block - 1) / ph.block;
        if (bi > nblocks || nb > nblocks - bi) { seterr(err, errlen, "psarc: file %llu's blocks are outside the table", (unsigned long long)i); goto done; }
        vgs_add_file(&B, "", 0);
        uint64_t at = off;
        for (uint64_t k = 0; k < nb; ++k) {
            const unsigned char *s = t + bt + (bi + k) * ph.bk;
            uint64_t zs = ph.bk == 2 ? (uint64_t)s[0] << 8 | s[1] : ph.bk == 3 ? (uint64_t)s[0] << 16 | (uint64_t)s[1] << 8 | s[2] : be32(s);
            uint64_t bdn = k + 1 < nb ? ph.block : dn - k * ph.block;
            if (zs == 0) zs = ph.block;
            if (at > c->size || zs > c->size - at) { seterr(err, errlen, "psarc: file %llu's block %llu runs past the end", (unsigned long long)i, (unsigned long long)k); goto done; }
            vgs_add_piece(&B, at, zs, bdn, zs == bdn ? VGS_STORED : VGS_ZLIB);
            at += zs;
        }
    }
    if (B.oom) { seterr(err, errlen, "psarc: out of memory"); goto done; }
    if (names && manifest(c, &B, B.f[0].first, B.f[0].count, &man, &man_n) != VG_OK) { seterr(err, errlen, "psarc: the manifest does not inflate"); goto done; }
    /* the files again, named */
    size_t line = 0;
    char buf[32];
    for (uint64_t i = 0; i < ph.count; ++i) {
        const vgs_file *f = &B.f[i];
        if (i == 0) vgs_add_file(P, "#manifest", 9);
        else {
            const unsigned char *nm = NULL;
            size_t nl = 0;
            if (names && line < man_n) {
                const unsigned char *z = memchr(man + line, '\n', man_n - line);
                size_t e = z ? (size_t)(z - man) : man_n;
                nm = man + line;
                nl = e - line;
                if (nl && nm[nl - 1] == '\r') --nl;
                line = e + 1;
            }
            if (!nl) { nl = (size_t)snprintf(buf, sizeof buf, "#%llu", (unsigned long long)i); nm = (const unsigned char *)buf; }
            vgs_add_file(P, nm, nl);
        }
        for (size_t k = f->first; k < f->first + f->count; ++k) vgs_add_piece(P, B.p[k].at, B.p[k].n, B.p[k].dn, B.p[k].kind);
    }
    if (P->oom) { seterr(err, errlen, "psarc: out of memory"); goto done; }
    rc = VG_OK;
done:
    free(t);
    free(man);
    vgs_parse_free(&B);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int parse_list(const vg_reader *c, vgs_parse *P, char *err, size_t errlen) { return parse_named(c, P, 1, err, errlen); }
static int parse_plain(const vg_reader *c, vgs_parse *P, char *err, size_t errlen) { return parse_named(c, P, 0, err, errlen); }

static int psarc_recognise(const vg_reader *c)
{
    unsigned char h[32];
    phead ph;
    return c->size >= 32 && rd(c, 0, h, 32) == VG_OK && head(h, c->size, &ph);
}

static int psarc_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse_list(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_list_parsed(&P, c->size, 0, WHO, fn, user, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

static int psarc_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse_plain(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_decode_parsed(c, &P, MAGIC, WHO, content, record, NULL, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

VGS_ENCODERS(psarc, MAGIC, WHO)

const vg_plugin vg_plugin_psarc = {
    VG_PLUGIN_ABI, "PSARC", 1,
    "Sony PlayStation archive (PSARC, zlib blocks: the zlib family or their tokens; stored blocks as they are)",
    psarc_recognise, psarc_list, psarc_decode, psarc_encoded_size, psarc_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = psarc_record_kept
};
