/* test_squashfs.c - the SQUASHFS plugin, version 1: images made here as mksquashfs lays them out (gzip at level 9 for
 * blocks that shrink, stored blocks for those that do not, files' tails packed in a fragment block or a last short
 * block, an all-zero block as a hole, a duplicate naming another file's blocks, links, an empty file, folders, names
 * the paths escape; the inode, directory, fragment and id tables as metadata blocks with their indexes; padding to
 * 4 KiB): members are the files (a hole's zeros and a tail in its fragment included), listed by path, round trips bit
 * for bit, every zlib stream a family unit; the holes' zeros after a block two files share; the same image after an
 * ELF runtime (an AppImage: the runtime kept as it is, the same members); level-0 streams kept by deflate.h's other
 * kinds; a big-endian image, version 3.1 and every compressor but gzip refused, the compressor named; a folder listing
 * past its table, a damaged block and other hostile images refused; damaged images and records never crash and never
 * give other bytes silently.
 *
 * Extra arguments are real images or AppImages to round-trip (read only), their numbers printed; "image=folder"
 * also checks every member against the files of that folder (unsquashfs's extraction): same paths (escaped names by
 * their bytes), same bytes, same link targets.
 */
#include "pconsole.h"

#include <dirent.h>
#include <zlib.h>

/* ---- a listing with every extent ---------------------------------------------------------------------------------- */

typedef struct fm { char *path; uint32_t kind; uint64_t size; char *link; vg_extent *x; size_t nx; } fm;
typedef struct flist { fm *m; size_t n, cap; int order_ok; } flist;
static int fcollect(void *user, const vg_member *m)
{
    flist *l = user;
    if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 64; l->m = realloc(l->m, l->cap * sizeof *l->m); }
    if (l->n && strcmp(l->m[l->n - 1].path, m->path) >= 0) l->order_ok = 0;
    fm x = { strdup(m->path), m->kind, m->size, m->link ? strdup(m->link) : NULL, NULL, m->nextents };
    if (m->nextents) { x.x = malloc(m->nextents * sizeof *x.x); memcpy(x.x, m->extents, m->nextents * sizeof *x.x); }
    l->m[l->n++] = x;
    return VG_OK;
}
static void ffree(flist *l)
{
    for (size_t i = 0; i < l->n; ++i) { free(l->m[i].path); free(l->m[i].link); free(l->m[i].x); }
    free(l->m);
    memset(l, 0, sizeof *l);
}
static int flist_r(const vg_reader *r, flist *l, char *err)
{
    memset(l, 0, sizeof *l);
    l->order_ok = 1;
    return P->list(r, fcollect, l, err, 256);
}
static const fm *ffind(const flist *l, const char *path)
{
    for (size_t i = 0; i < l->n; ++i) if (strcmp(l->m[i].path, path) == 0) return &l->m[i];
    return NULL;
}
/* a member's bytes from the content (malloc'd; NULL when an extent lies outside it) */
static unsigned char *fbytes(const fm *m, const unsigned char *content, size_t cn)
{
    unsigned char *b = malloc(m->size ? m->size : 1);
    uint64_t at = 0;
    for (size_t k = 0; k < m->nx; ++k) {
        if (m->x[k].at + m->x[k].n > cn || at + m->x[k].n > m->size) { free(b); return NULL; }
        memcpy(b + at, content + m->x[k].at, m->x[k].n);
        at += m->x[k].n;
    }
    if (at != m->size) { free(b); return NULL; }
    return b;
}
static int fis(const flist *l, const ptest_buf *c, const char *path, const void *want, size_t n)
{
    const fm *m = ffind(l, path);
    if (!m || m->kind != VG_FILE || m->size != n) { fprintf(stderr, "  member %s: missing or %llu bytes\n", path, m ? (unsigned long long)m->size : 0ull); return 0; }
    unsigned char *b = fbytes(m, c->p, c->n);
    int ok = b && memcmp(b, want, n) == 0;
    if (!ok) fprintf(stderr, "  member %s: not its bytes\n", path);
    free(b);
    return ok;
}

/* ---- an image as mksquashfs makes one ----------------------------------------------------------------------------- */

static void w8(ptest_buf *b, uint64_t v, int n) { for (int i = 0; i < n; ++i) { unsigned char c = (unsigned char)(v >> (8 * i)); ptest_buf_write(b, &c, 1); } }
static void p8(unsigned char *p, uint64_t v, int n) { for (int i = 0; i < n; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

#define BS 4096u
/* how: bit 0, its tail a last, short block (no fragment); from bit 8, 1 + the index of an earlier file whose blocks it
 * names again (mksquashfs' duplicates: an inode of its own over the same data) */
typedef struct sf { const char *name; const unsigned char *d; size_t n; const char *link; int in_sub, how; } sf;
static int g_root_size_plus;   /* hostile: added to the root folder's stated size */

/* compressed with zlib at level 9 into out when that is smaller: its size, bit 24 set when stored */
static uint32_t zblock(const unsigned char *d, size_t n, unsigned char *out, int level)
{
    uLongf zn = compressBound(n);
    unsigned char *z = malloc(zn);
    compress2(z, &zn, d, n, level);
    uint32_t r;
    if (zn < n || level == 0) { memcpy(out, z, zn); r = (uint32_t)zn; }   /* (level 0: stored deflate blocks, larger than the block, kept) */
    else { memcpy(out, d, n); r = (uint32_t)n | (1u << 24); }
    free(z);
    return r;
}
static void meta(ptest_buf *img, const unsigned char *d, size_t n, int level)
{
    unsigned char z[2 * 8192 + 64];
    uint32_t r = zblock(d, n, z, level);
    size_t k = r & 0xFFFFFF;
    w8(img, (r >> 24) ? (k | 0x8000) : k, 2);
    ptest_buf_write(img, z, k);
}

/* the files f[0, nf) in the root, those with in_sub in "sub/"; with sparse zero blocks (a hole) as mksquashfs makes them */
static ptest_buf make_sqfs(const sf *f, int nf, int level, unsigned comp)
{
    ptest_buf img = { 0 }, ino = { 0 }, dir = { 0 }, frag = { 0 };
    unsigned char sb[96];
    memset(sb, 0, sizeof sb);
    ptest_buf_write(&img, sb, 96);
    uint32_t *start = calloc((size_t)nf, 4), *fidx = calloc((size_t)nf, 4), *foff = calloc((size_t)nf, 4), *ioff = calloc((size_t)nf, 4);
    uint32_t **bl = calloc((size_t)nf, sizeof *bl);
    size_t *nb = calloc((size_t)nf, sizeof *nb);
    unsigned char *z = malloc(2 * BS + 64), zero[BS];
    memset(zero, 0, BS);
    uint64_t frag_at = 0;
    uint32_t frag_sz = 0;
    for (int i = 0; i < nf; ++i) {
        if (f[i].link) continue;
        start[i] = (uint32_t)img.n;
        size_t full = f[i].n / BS, tail = f[i].n % BS;
        if ((f[i].how & 1) && tail) { full++; tail = 0; }
        nb[i] = full;
        bl[i] = calloc(full + 1, 4);
        if (f[i].how >> 8) {   /* a duplicate: the earlier file's blocks (and fragment) again */
            int d = (f[i].how >> 8) - 1;
            start[i] = start[d]; memcpy(bl[i], bl[d], (full + 1) * 4); fidx[i] = fidx[d]; foff[i] = foff[d];
            continue;
        }
        for (size_t k = 0; k < full; ++k) {
            size_t bn = k * BS + BS <= f[i].n ? BS : f[i].n - k * BS;
            if (memcmp(f[i].d + k * BS, zero, bn) == 0) { bl[i][k] = 0; continue; }   /* a hole */
            bl[i][k] = zblock(f[i].d + k * BS, bn, z, level);
            ptest_buf_write(&img, z, bl[i][k] & 0xFFFFFF);
        }
        fidx[i] = 0xFFFFFFFFu;
        if (tail) { fidx[i] = 0; foff[i] = (uint32_t)frag.n; ptest_buf_write(&frag, f[i].d + full * BS, tail); }
    }
    if (frag.n) { frag_at = img.n; frag_sz = zblock(frag.p, frag.n, z, level); ptest_buf_write(&img, z, frag_sz & 0xFFFFFF); }
    /* inodes: files and links first, then sub's folder, then the root (inode numbers: files 1.., sub, root) */
    uint32_t inum = 1;
    for (int i = 0; i < nf; ++i) {
        ioff[i] = (uint32_t)ino.n;
        if (f[i].link) {
            w8(&ino, 3, 2); w8(&ino, 0777, 2); w8(&ino, 0, 2); w8(&ino, 0, 2); w8(&ino, 0, 4); w8(&ino, inum++, 4);
            w8(&ino, 1, 4); w8(&ino, strlen(f[i].link), 4); ptest_buf_write(&ino, f[i].link, strlen(f[i].link));
        } else {
            w8(&ino, 2, 2); w8(&ino, 0644, 2); w8(&ino, 0, 2); w8(&ino, 0, 2); w8(&ino, 0, 4); w8(&ino, inum++, 4);
            w8(&ino, start[i], 4); w8(&ino, fidx[i], 4); w8(&ino, foff[i], 4); w8(&ino, f[i].n, 4);
            for (size_t k = 0; k < nb[i]; ++k) w8(&ino, bl[i][k], 4);
        }
    }
    uint32_t sub_inum = inum++, root_inum = inum++;
    /* a folder's listing: its entries by name (the callers give them sorted), one header */
    uint32_t sub_ioff = 0, sub_dsz = 0, sub_doff = 0;
    for (int pass = 0; pass < 2; ++pass) {
        uint32_t doff = (uint32_t)dir.n;
        int cnt = 0;
        for (int i = 0; i < nf; ++i) if (f[i].in_sub == !pass) cnt++;
        if (pass == 1) cnt++;   /* sub */
        if (cnt) { w8(&dir, (uint64_t)(cnt - 1), 4); w8(&dir, 0, 4); w8(&dir, 1, 4); }   /* (an empty folder: no header) */
        int sub_done = pass == 0;   /* (the root's "sub" entry goes where its name sorts: callers give each folder's files sorted) */
        for (int i = 0; i <= nf; ++i) {
            if (!sub_done && (i == nf || strcmp("sub", f[i].name) < 0)) {
                w8(&dir, sub_ioff, 2); w8(&dir, (uint64_t)(int16_t)(sub_inum - 1), 2); w8(&dir, 1, 2); w8(&dir, 2, 2); ptest_buf_write(&dir, "sub", 3);
                sub_done = 1;
            }
            if (i == nf || f[i].in_sub != !pass) continue;
            w8(&dir, ioff[i], 2); w8(&dir, (uint64_t)(int16_t)(i + 1 - 1), 2); w8(&dir, f[i].link ? 3 : 2, 2);
            w8(&dir, strlen(f[i].name) - 1, 2); ptest_buf_write(&dir, f[i].name, strlen(f[i].name));
        }
        uint32_t dsz = (uint32_t)dir.n - doff + 3;
        uint32_t me = pass ? root_inum : sub_inum;
        if (pass == 0) { sub_ioff = (uint32_t)ino.n; sub_dsz = dsz; sub_doff = doff; }
        w8(&ino, 1, 2); w8(&ino, 0755, 2); w8(&ino, 0, 2); w8(&ino, 0, 2); w8(&ino, 0, 4); w8(&ino, me, 4);
        w8(&ino, 0, 4); w8(&ino, 2, 4); w8(&ino, dsz + (pass ? g_root_size_plus : 0), 2); w8(&ino, doff, 2); w8(&ino, pass ? root_inum + 1 : root_inum, 4);
    }
    (void)sub_dsz; (void)sub_doff;
    uint32_t root_ioff = (uint32_t)ino.n - 32;
    uint64_t ino_t = img.n;
    meta(&img, ino.p, ino.n, level);
    uint64_t dir_t = img.n;
    meta(&img, dir.p, dir.n, level);
    /* the fragment table, then the id table: a metadata block each, then its index */
    uint64_t fragm = img.n, frag_t = img.n;
    if (frag.n) {
        unsigned char fe[16];
        p8(fe, frag_at, 8); p8(fe + 8, frag_sz, 4); p8(fe + 12, 0, 4);
        meta(&img, fe, 16, level);
        frag_t = img.n;
        w8(&img, fragm, 8);
    }
    uint64_t idm = img.n;
    unsigned char ide[4] = { 0xE8, 0x03, 0, 0 };
    meta(&img, ide, 4, level);
    uint64_t id_t = img.n;
    w8(&img, idm, 8);
    uint64_t used = img.n;
    while (img.n % 4096) w8(&img, 0, 1);
    unsigned char *s = img.p;
    memcpy(s, "hsqs", 4);
    p8(s + 4, inum - 1, 4); p8(s + 8, 315532800, 4); p8(s + 12, BS, 4); p8(s + 16, frag.n ? 1 : 0, 4);
    p8(s + 20, comp, 2); p8(s + 22, 12, 2); p8(s + 24, 0x40, 2); p8(s + 26, 1, 2); p8(s + 28, 4, 2); p8(s + 30, 0, 2);
    p8(s + 32, root_ioff, 8); p8(s + 40, used, 8); p8(s + 48, id_t, 8); p8(s + 56, ~0ull, 8); p8(s + 64, ino_t, 8);
    p8(s + 72, dir_t, 8); p8(s + 80, frag_t, 8); p8(s + 88, ~0ull, 8);
    for (int i = 0; i < nf; ++i) free(bl[i]);
    free(bl); free(nb); free(start); free(fidx); free(foff); free(ioff); free(z); free(ino.p); free(dir.p); free(frag.p);
    return img;
}

/* the image after a small ELF64 "runtime" (a header, a section of code, the section header table) */
static ptest_buf appimage(const ptest_buf *img)
{
    ptest_buf b = { 0 };
    unsigned char h[64];
    memset(h, 0, sizeof h);
    memcpy(h, "\x7f" "ELF\x02\x01\x01", 7);
    h[8] = 'A'; h[9] = 'I'; h[10] = 2;
    p8(h + 16, 2, 2); p8(h + 18, 62, 2); p8(h + 20, 1, 4);
    unsigned code = 1000;
    p8(h + 0x28, 64 + code, 8);          /* e_shoff */
    p8(h + 0x34, 64, 2); p8(h + 0x3A, 64, 2); p8(h + 0x3C, 2, 2);
    ptest_buf_write(&b, h, 64);
    uint64_t q = 0x2545F4914F6CDD1Dull;
    for (unsigned i = 0; i < code; ++i) { q ^= q << 13; q ^= q >> 7; q ^= q << 17; unsigned char c = (unsigned char)q; ptest_buf_write(&b, &c, 1); }
    unsigned char sh[128];
    memset(sh, 0, sizeof sh);
    p8(sh + 64 + 4, 1, 4); p8(sh + 64 + 0x18, 64, 8); p8(sh + 64 + 0x20, code, 8);
    ptest_buf_write(&b, sh, 128);
    ptest_buf_write(&b, img->p, img->n);
    return b;
}

static unsigned char *sample(size_t n, int seed, int random)
{
    unsigned char *d = malloc(n ? n : 1);
    static const char words[] = "bloodborne yharnam hunter dream cainhurst byrgenwerth lantern ";
    uint64_t s = 0x7171ull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = random ? (unsigned char)s : (unsigned char)words[(i * 3 + seed) % (sizeof words - 1)]; }
    return d;
}

/* ---- real images, with their extraction ---------------------------------------------------------------------------- */

static int same_as_dir(const flist *l, const unsigned char *content, size_t cn, const char *root)
{
    int bad = 0;
    size_t files = 0, links = 0, dirs = 0;
    char p[8192];
    for (size_t i = 0; i < l->n && bad < 10; ++i) {
        const fm *m = &l->m[i];
        snprintf(p, sizeof p, "%s/%s", root, m->path);
        struct stat st;
        if (lstat(p, &st) != 0) {   /* a name with a byte the paths escape (%XX): its name on disk */
            size_t k = strlen(root) + 1;
            for (const char *q = m->path; *q && k + 1 < sizeof p; ++q) {
                unsigned v;
                if (q[0] == '%' && q[1] && q[2] && sscanf(q + 1, "%2X", &v) == 1) { p[k++] = (char)v; q += 2; }
                else p[k++] = *q;
            }
            p[k] = 0;
        }
        if (lstat(p, &st) != 0) { fprintf(stderr, "  %s: not in the extraction\n", m->path); bad++; continue; }
        if (m->kind == VG_DIR) { dirs++; if (!S_ISDIR(st.st_mode)) { fprintf(stderr, "  %s: not a folder there\n", m->path); bad++; } continue; }
        if (m->kind == VG_LINK) {
            links++;
            char t[8192];
            ssize_t k = readlink(p, t, sizeof t - 1);
            if (k < 0 || (t[k] = 0, strcmp(t, m->link) != 0)) { fprintf(stderr, "  %s: another link target\n", m->path); bad++; }
            continue;
        }
        files++;
        if (!S_ISREG(st.st_mode) || (uint64_t)st.st_size != m->size) { fprintf(stderr, "  %s: another size there\n", m->path); bad++; continue; }
        /* (streamed: a sparse member may be gigabytes, its holes extents of the same zeros) */
        FILE *in = fopen(p, "rb");
        unsigned char buf[1 << 16];
        int same = in != NULL;
        for (size_t k = 0; k < m->nx && same; ++k) {
            if (m->x[k].at + m->x[k].n > cn) { same = 0; break; }
            for (uint64_t o = 0; o < m->x[k].n && same;) {
                size_t q = m->x[k].n - o < sizeof buf ? (size_t)(m->x[k].n - o) : sizeof buf;
                same = fread(buf, 1, q, in) == q && memcmp(buf, content + m->x[k].at + o, q) == 0;
                o += q;
            }
        }
        if (in) fclose(in);
        if (!same) { fprintf(stderr, "  %s: other bytes\n", m->path); bad++; }
    }
    printf("EXTRACTION %s | %s | %zu files, %zu links, %zu folders compared\n", bad ? "DIFFERS" : "SAME", root, files, links, dirs);
    return bad == 0;
}

static void real_with_dir(const char *path, const char *root)
{
    real_file(path, NULL);
    mapped f;
    if (map_file(path, &f)) { CHECK(0); return; }
    ptest_mem fm_;
    vg_reader r = ptest_reader(&fm_, f.p, f.n);
    flist l;
    char err[256] = "";
    ptest_buf c, rec;
    int ok = flist_r(&r, &l, err) == VG_OK && do_decode_r(&r, NULL, &c, &rec, err) == VG_OK;
    if (!ok) fprintf(stderr, "  %s: %s\n", path, err);
    CHECK(ok && l.order_ok);
    if (ok) CHECK(same_as_dir(&l, c.p, c.n, root));
    ffree(&l);
    free(c.p); free(rec.p);
    unmap_file(&f);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("SQUASHFS", 1);
    PMAGIC = "VGSQFS1";
    (void)member_is; (void)ptest_slurp;   /* (pconsole.h's: members here have several extents, fis reads them all) */
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    /* files: two blocks and a tail; random (stored) blocks; a hole between two blocks and a tail; an empty file; a
     * link; a file of exactly one block; in sub/ a small file (all of it a tail) and a link out */
    size_t hn = 3 * BS + 100;
    unsigned char *a = sample(2 * BS + 777, 1, 0), *b = sample(2 * BS + 5, 2, 1), *h = sample(hn, 3, 0), *one = sample(BS, 4, 0), *small = sample(300, 5, 0);
    memset(h + BS, 0, BS);
    const sf files[] = {
        { "a.txt", a, 2 * BS + 777, NULL, 0, 0 }, { "b.bin", b, 2 * BS + 5, NULL, 0, 0 }, { "empty", NULL, 0, NULL, 0, 0 },
        { "holes.dat", h, hn, NULL, 0, 0 }, { "link", NULL, 0, "a.txt", 0, 0 }, { "one.blk", one, BS, NULL, 0, 0 },
        { "short.end", a + 5, BS + 1234, NULL, 0, 1 }, { "sub-file", small, 200, NULL, 0, 0 },
        { "back\\slash", small + 10, 100, NULL, 1, 0 }, { "bad\xffname", small + 20, 90, NULL, 1, 0 },
        { "small.txt", small, 300, NULL, 1, 0 }, { "up", NULL, 0, "../a.txt", 1, 0 },
    };
    const int NF = (int)(sizeof files / sizeof files[0]);
    ptest_buf x = make_sqfs(files, NF, 9, 1);
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, x.p, x.n);
    char err[256] = "";
    CHECK(P->recognise(&rr));
    flist l;
    int lok = flist_r(&rr, &l, err) == VG_OK;
    if (!lok) fprintf(stderr, "  list: %s\n", err);
    CHECK(lok && l.order_ok && l.n == 13);   /* ("sub-file" sorts before "sub/…": the listing is by path, not by folder) */
    ptest_buf c, r;
    CHECK(round_trip("sqfs9", x.p, x.n, NULL, &c, &r, 200));
    CHECK(fis(&l, &c, "a.txt", a, 2 * BS + 777));
    CHECK(fis(&l, &c, "b.bin", b, 2 * BS + 5));
    CHECK(fis(&l, &c, "holes.dat", h, hn));
    CHECK(fis(&l, &c, "one.blk", one, BS));
    CHECK(fis(&l, &c, "sub/small.txt", small, 300));
    CHECK(fis(&l, &c, "sub-file", small, 200));
    CHECK(fis(&l, &c, "short.end", a + 5, BS + 1234));   /* (no fragment: its last block decodes to 1234 bytes) */
    CHECK(fis(&l, &c, "sub/back%5Cslash", small + 10, 100) && fis(&l, &c, "sub/bad%FFname", small + 20, 90));
    const fm *e = ffind(&l, "empty"), *lk = ffind(&l, "link"), *up = ffind(&l, "sub/up"), *sd = ffind(&l, "sub");
    CHECK(e && e->kind == VG_FILE && e->size == 0 && e->nx == 0);
    CHECK(lk && lk->kind == VG_LINK && strcmp(lk->link, "a.txt") == 0);
    CHECK(up && up->kind == VG_LINK && strcmp(up->link, "../a.txt") == 0);
    CHECK(sd && sd->kind == VG_DIR);
    const fm *hm = ffind(&l, "holes.dat");
    CHECK(hm && hm->nx == 4);                                /* a block, the hole, a block, the tail in the fragment */
    vgs_stats st = rec_stats(&r);
    /* zlib: a.txt's 2 blocks, holes.dat's 2, one.blk, short.end's 2, the fragment, the inode and directory tables (the
     * fragment and id tables' blocks do not shrink: stored); b.bin's 2 blocks stored; one piece padded: the fragment,
     * the zeros of the hole after it */
    CHECK(st.zfamily == 10 && st.ztokens == 0 && st.raw == 0 && st.padded == 1);
    CHECK(st.stored == 4);
    CHECK(r.n < 1200);
    damaged_records(x.p, x.n, &c, &r, NULL);
    fuzz(x.p, x.n, NULL, 120);
    ffree(&l);
    free(c.p); free(r.p);
    /* holes, no fragment, and a duplicate named last: the last compressed block, whose decoded bytes the zeros follow,
     * is two files' (stated so in both, or the plan refuses them as decoding the same bytes differently) */
    const sf dfiles[] = {
        { "aaa", a, 2 * BS + 100, NULL, 0, 1 }, { "holes", h, hn, NULL, 0, 1 }, { "zzz", a, 2 * BS + 100, NULL, 0, 1 | 1 << 8 },
    };
    ptest_buf dx = make_sqfs(dfiles, 3, 9, 1);
    rr = ptest_reader(&m, dx.p, dx.n);
    lok = flist_r(&rr, &l, err) == VG_OK;
    if (!lok) fprintf(stderr, "  dup-last: list: %s\n", err);
    CHECK(lok && l.order_ok && l.n == 4);
    CHECK(round_trip("dup-last", dx.p, dx.n, NULL, &c, &r, 50));
    CHECK(fis(&l, &c, "aaa", a, 2 * BS + 100) && fis(&l, &c, "holes", h, hn) && fis(&l, &c, "zzz", a, 2 * BS + 100));
    ffree(&l);
    free(c.p); free(r.p); free(dx.p);
    /* the same image as an AppImage: the runtime kept in the record, the same members */
    ptest_buf ai = appimage(&x);
    rr = ptest_reader(&m, ai.p, ai.n);
    CHECK(P->recognise(&rr));
    CHECK(flist_r(&rr, &l, err) == VG_OK && l.n == 13);
    CHECK(round_trip("appimage", ai.p, ai.n, NULL, &c, &r, 100));
    CHECK(fis(&l, &c, "holes.dat", h, hn) && fis(&l, &c, "sub/small.txt", small, 300));
    CHECK(r.n > 1000 && r.n < 3000);                         /* (the 1.2 KB runtime is in it) */
    fuzz(ai.p, ai.n, NULL, 40);
    ffree(&l);
    free(c.p); free(r.p);
    /* an ELF with nothing after it, and one with other bytes after it: not recognised */
    ptest_buf elf = { 0 };
    ptest_buf_write(&elf, ai.p, ai.n - x.n);
    rr = ptest_reader(&m, elf.p, elf.n);
    CHECK(!P->recognise(&rr));
    ptest_buf_write(&elf, b, 2 * BS);
    rr = ptest_reader(&m, elf.p, elf.n);
    CHECK(!P->recognise(&rr));
    free(elf.p);
    free(ai.p);
    /* stored deflate blocks in zlib streams larger than their blocks (level 0): kept by deflate.h's other kinds, exact */
    ptest_buf y = make_sqfs(files, NF, 0, 1);
    CHECK(round_trip("sqfs0", y.p, y.n, NULL, &c, &r, 50));
    st = rec_stats(&r);
    /* (14 zlib pieces, none stored: the two tiny tables' streams are what zlib's level 0 makes, the rest 7-Zip's
     * stored-block form or the model's, deflate.h: none raw) */
    CHECK(st.raw == 0 && st.stored == 0 && st.zfamily <= 2 && st.zfamily + st.zmodel + st.z7 + st.ztokens == 14);
    free(c.p); free(r.p); free(y.p);
    /* every other compressor recognised and refused, by name; big-endian refused */
    static const char *names[] = { NULL, NULL, "lzma", "lzo", "xz", "lz4", "zstd" };
    for (unsigned k = 2; k <= 6; ++k) {
        ptest_buf q = { 0 };
        ptest_buf_write(&q, x.p, x.n);
        p8(q.p + 20, k, 2);
        rr = ptest_reader(&m, q.p, q.n);
        CHECK(P->recognise(&rr));
        CHECK(flist_r(&rr, &l, err) == VG_ERR && strstr(err, names[k]) != NULL);
        ffree(&l);
        CHECK(do_decode(q.p, q.n, NULL, &c, &r, err) == VG_ERR && strstr(err, names[k]) != NULL);
        free(c.p); free(r.p); free(q.p);
    }
    y.p = NULL; y.n = 0; y.cap = 0;
    ptest_buf_write(&y, x.p, x.n);
    memcpy(y.p, "sqsh", 4);
    rr = ptest_reader(&m, y.p, y.n);
    CHECK(P->recognise(&rr));
    CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "big-endian") != NULL);
    free(c.p); free(r.p);
    /* hostile: a block list past the end; the root reference outside the inode table; a version 3.1 */
    memcpy(y.p, x.p, x.n);
    p8(y.p + 32, 0x12345, 8);
    CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    memcpy(y.p, x.p, x.n);
    p8(y.p + 28, 3, 2); p8(y.p + 30, 1, 2);
    CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "3.1") != NULL);
    free(c.p); free(r.p);
    memcpy(y.p, x.p, x.n);
    p8(y.p + 40, y.n + 1, 8);
    CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    /* the root folder's listing stated past the directory table's end: refused */
    g_root_size_plus = 3000;
    ptest_buf hz = make_sqfs(files, NF, 9, 1);
    g_root_size_plus = 0;
    rr = ptest_reader(&m, hz.p, hz.n);
    CHECK(flist_r(&rr, &l, err) == VG_ERR && strstr(err, "outside the directory table") != NULL);
    ffree(&l);
    free(hz.p);
    /* a damaged data block: refused (its file's bytes would be zeros), never silently */
    memcpy(y.p, x.p, x.n);
    for (size_t i = 96 + 20; i < 96 + 40; ++i) y.p[i] ^= 0x5A;
    CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "did not decode") != NULL);
    free(c.p); free(r.p);
    free(y.p); free(x.p);
    free(a); free(b); free(h); free(one); free(small);
    for (int i = 1; i < argc; ++i) {
        char *eq = strchr(argv[i], '=');
        if (eq) { *eq = 0; real_with_dir(argv[i], eq + 1); *eq = '='; }
        else real_file(argv[i], NULL);
    }
    return PTEST_DONE();
}
