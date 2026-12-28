/* tar.c - the TAR format plugin, version 1 (vgplugin.h): tape archives, ustar (POSIX.1-1988), GNU and pax (POSIX.1-2001),
 * and the old v7 ones. It is a listed-only format: every file's bytes are one range of the archive, so list gives
 * VG_IN_CONTAINER extents and there is no decode and no encoder (the headers, the zero padding to 512 bytes and the
 * end-of-archive blocks are the bytes no member holds). It reads no side inputs.
 *
 * THE FORMAT. 512-byte blocks. Each entry is a header block, then its data, padded with zeros to a block. A header:
 * name[100], mode[8], uid[8], gid[8], size[12], mtime[12], chksum[8], typeflag, linkname[100], then for ustar the magic
 * "ustar\0" and version "00" (GNU tar writes "ustar  \0" there), uname[32], gname[32], devmajor[8], devminor[8] and a
 * prefix[155] (ustar only: the name is prefix "/" name). Numbers are octal text (GNU: base-256 binary when the first byte
 * has its high bit set). The checksum is the sum of the header's bytes with its own field taken as spaces (old tars summed
 * signed bytes: either sum is accepted). Two zero blocks end the archive (anything after them is no member's).
 *
 * Entries that name the next one: GNU 'L' (its data is the next entry's name) and 'K' (its link's target); pax 'x'
 * (records "LEN key=value\n": path, linkpath and size are read; size gives the next entry's data length, for files of
 * 8 GiB and more) and 'g' (global: read past). Kinds: '0', NUL and '7' and any unknown kind are files; '5' and GNU's 'D'
 * (a dump of a folder: its data is no member's) folders; '2' links; '1' a hard link: a file whose extent is the one of
 * the file it names (earlier in the archive; when that one is not there, it is not listed); '3', '4', '6' (devices,
 * fifos), 'V' (a volume's label) and 'M' (the rest of a file begun on another volume) are no members. SPARSE files (GNU
 * 'S', and pax's GNU.sparse.* keys) are not listed: their data is the file without its holes, no range of the archive is
 * the file (their bytes stay the archive's own). Every entry's data, whatever its kind, is skipped by its size.
 *
 * MEMBERS: the files, folders and links, named as arcnames.h does (UTF-8, else Windows-1252; '/' and '\' separate
 * folders; empty and "." parts dropped, ".." becomes %2E%2E; leading '/' dropped; duplicates get "~2", …). A link is
 * listed when its target is clean: not empty, relative, UTF-8 with no control byte or '\', at most VG_MAX_PATH bytes;
 * else it is not listed. A file whose data runs past the archive's end is cut at the end, and the listing stops there.
 *
 * Listing stops at the end-of-archive block, at the archive's end, or at a header whose checksum does not hold (bytes
 * that are not a tar's after it); only a first header that does not read refuses the archive.
 *
 * Recognised: at least 512 bytes, a first header whose checksum holds, and the "ustar" magic at offset 257, or (an old v7
 * archive) a name, a size and a kind that read as v7 ones (the checksum then exactly the unsigned sum).
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BLOCK 512u
#define LONG_MAX_N (1u << 20)      /* a GNU long name or a pax header's data at most */
#define POOL_MAX (512u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* an octal field: leading spaces, digits, then spaces or NULs to its end (an empty field is 0). -1: not one. */
static int octal(const unsigned char *f, size_t n, uint64_t *v)
{
    size_t i = 0;
    *v = 0;
    while (i < n && f[i] == ' ') ++i;
    while (i < n && f[i] >= '0' && f[i] <= '7') {
        if (*v >> 60) return -1;
        *v = *v * 8 + (uint64_t)(f[i] - '0');
        ++i;
    }
    for (; i < n; ++i) if (f[i] != ' ' && f[i] != 0) return -1;
    return 0;
}

/* a numeric field: octal, or GNU's base-256 (high bit of its first byte set; a negative one is refused) */
static int number(const unsigned char *f, size_t n, uint64_t *v)
{
    if (!(f[0] & 0x80)) return octal(f, n, v);
    if (f[0] & 0x40) return -1;
    uint64_t x = f[0] & 0x3f;
    for (size_t i = 1; i < n; ++i) {
        if (x >> 55) return -1;
        x = x << 8 | f[i];
    }
    *v = x;
    return 0;
}

/* 1: the header's checksum holds (strict: the unsigned sum only) */
static int checksum_ok(const unsigned char *h, int strict)
{
    uint64_t want;
    if (octal(h + 148, 8, &want) != 0) return 0;
    uint64_t u = 0;
    int64_t s = 0;
    for (unsigned i = 0; i < BLOCK; ++i) {
        unsigned c = i >= 148 && i < 156 ? ' ' : h[i];
        u += c;
        s += (signed char)c;
    }
    return want == u || (!strict && (int64_t)want == s);
}

static int all_zero(const unsigned char *p, size_t n) { for (size_t i = 0; i < n; ++i) if (p[i]) return 0; return 1; }

static int is_ustar(const unsigned char *h) { return memcmp(h + 257, "ustar", 5) == 0; }

static int tar_recognise(const vg_reader *c)
{
    unsigned char h[BLOCK];
    if (c->size < BLOCK || c->read(c->ctx, 0, h, BLOCK) != VG_OK || all_zero(h, BLOCK)) return 0;
    if (is_ustar(h)) return checksum_ok(h, 0);
    /* v7: a name, octal fields, a kind of the old ones, and the unsigned sum exactly */
    uint64_t v;
    if (h[0] == 0 || h[156] > '7' || (h[156] && h[156] < '0')) return 0;
    if (octal(h + 100, 8, &v) || octal(h + 108, 8, &v) || octal(h + 116, 8, &v) || octal(h + 124, 12, &v) || octal(h + 136, 12, &v)) return 0;
    for (unsigned i = 0; i < 100 && h[i]; ++i) if (h[i] < 0x20 && h[i] != '\t') return 0;
    return checksum_ok(h, 1);
}

/* ---- names ---------------------------------------------------------------------------------------------------------- */

typedef struct pchunk { struct pchunk *next; size_t n, cap; unsigned char data[]; } pchunk;
typedef struct npool { pchunk *c; size_t total; } npool;

static unsigned char *pool_put(npool *P, const void *p, size_t n, int nul)
{
    size_t need = n + (nul ? 1 : 0);
    if (!P->c || P->c->cap - P->c->n < need) {
        size_t cap = need > (1u << 20) ? need : (1u << 20);
        if (P->total + cap > POOL_MAX) return NULL;
        pchunk *c = malloc(sizeof *c + cap);
        if (!c) return NULL;
        c->next = P->c;
        c->n = 0;
        c->cap = cap;
        P->c = c;
        P->total += cap;
    }
    unsigned char *q = P->c->data + P->c->n;
    memcpy(q, p, n);
    if (nul) q[n] = 0;
    P->c->n += need;
    return q;
}

static void pool_free(npool *P) { while (P->c) { pchunk *n = P->c->next; free(P->c); P->c = n; } }

static size_t fieldlen(const unsigned char *f, size_t n) { size_t k = 0; while (k < n && f[k]) ++k; return k; }

/* a name as hard links name their target: leading "/" and "./" dropped */
static void norm(const unsigned char **p, size_t *n)
{
    for (;;) {
        if (*n && (*p)[0] == '/') { ++*p; --*n; continue; }
        if (*n >= 2 && (*p)[0] == '.' && (*p)[1] == '/') { *p += 2; *n -= 2; continue; }
        break;
    }
}

/* a link target fit for the ABI: not empty, relative, UTF-8 with no control byte or '\' */
static int clean_target(const unsigned char *p, size_t n)
{
    if (n == 0 || n > VG_MAX_PATH || p[0] == '/') return 0;
    for (size_t i = 0; i < n;) {
        unsigned c = p[i];
        if (c < 0x20 || c == 0x7f || c == '\\') return 0;
        if (c < 0x80) { ++i; continue; }
        size_t L = c >= 0xC2 && c < 0xE0 ? 2 : c >= 0xE0 && c < 0xF0 ? 3 : c >= 0xF0 && c < 0xF5 ? 4 : 0;
        if (!L || L > n - i) return 0;
        for (size_t k = 1; k < L; ++k) if ((p[i + k] & 0xC0) != 0x80) return 0;
        if ((c == 0xE0 && p[i + 1] < 0xA0) || (c == 0xED && p[i + 1] >= 0xA0) || (c == 0xF0 && p[i + 1] < 0x90) || (c == 0xF4 && p[i + 1] >= 0x90)) return 0;
        i += L;
    }
    return 1;
}

/* files by their normalised name, for hard links (open addressing over the entries) */
typedef struct fslot { const unsigned char *p; size_t n; size_t entry; } fslot;
typedef struct ftab { fslot *t; size_t cap, count; } ftab;

static uint64_t fnv(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) h = (h ^ p[i]) * 0x100000001b3ull; return h; }

static fslot *ft_find(ftab *f, const unsigned char *p, size_t n)
{
    size_t i = (size_t)fnv(p, n) & (f->cap - 1);
    while (f->t[i].p && !(f->t[i].n == n && memcmp(f->t[i].p, p, n) == 0)) i = (i + 1) & (f->cap - 1);
    return &f->t[i];
}

static int ft_set(ftab *f, const unsigned char *p, size_t n, size_t entry)
{
    if ((f->count + 1) * 2 > f->cap) {
        ftab g = { calloc(f->cap ? f->cap * 2 : 1024, sizeof *f->t), f->cap ? f->cap * 2 : 1024, f->count };
        if (!g.t) return -1;
        for (size_t i = 0; i < f->cap; ++i) if (f->t[i].p) *ft_find(&g, f->t[i].p, f->t[i].n) = f->t[i];
        free(f->t);
        *f = g;
    }
    fslot *s = ft_find(f, p, n);
    if (!s->p) { s->p = p; s->n = n; f->count++; }
    s->entry = entry;   /* a later file of the same name is the one a later link means */
    return 0;
}

/* ---- the listing ---------------------------------------------------------------------------------------------------- */

/* pax records: path, linkpath, size; GNU.sparse.* marks the next entry sparse. -1: they do not read. */
static int pax(const unsigned char *d, size_t n, npool *P, const unsigned char **path, size_t *path_n,
               const unsigned char **link, size_t *link_n, uint64_t *size, int *has_size, int *sparse)
{
    size_t i = 0;
    while (i < n) {
        if (d[i] == 0) break;   /* NUL padding (some writers) */
        uint64_t len = 0;
        size_t j = i;
        while (j < n && d[j] >= '0' && d[j] <= '9') { if (len > n) return -1; len = len * 10 + (uint64_t)(d[j] - '0'); ++j; }
        if (j == i || j >= n || d[j] != ' ' || len < (uint64_t)(j - i) + 3 || len > n - i || d[i + len - 1] != '\n') return -1;
        const unsigned char *kv = d + j + 1, *end = d + i + len - 1;
        const unsigned char *eq = memchr(kv, '=', (size_t)(end - kv));
        if (!eq) return -1;
        size_t kn = (size_t)(eq - kv), vn = (size_t)(end - eq - 1);
        const unsigned char *v = eq + 1;
        if (kn == 4 && memcmp(kv, "path", 4) == 0) { *path = pool_put(P, v, vn, 0); *path_n = vn; if (!*path) return -1; }
        else if (kn == 8 && memcmp(kv, "linkpath", 8) == 0) { *link = pool_put(P, v, vn, 0); *link_n = vn; if (!*link) return -1; }
        else if (kn == 4 && memcmp(kv, "size", 4) == 0) {
            uint64_t s = 0;
            if (vn == 0 || vn > 19) return -1;
            for (size_t k = 0; k < vn; ++k) { if (v[k] < '0' || v[k] > '9') return -1; s = s * 10 + (uint64_t)(v[k] - '0'); }
            *size = s;
            *has_size = 1;
        } else if (kn >= 11 && memcmp(kv, "GNU.sparse.", 11) == 0) *sparse = 1;
        i += (size_t)len;
    }
    return 0;
}

static int tar_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (!tar_recognise(c)) { seterr(err, errlen, "tar: not a tar archive"); return VG_ERR; }
    int rc = VG_ERR;
    npool P = { 0 };
    ftab files = { 0 };
    vgarc_entry *e = NULL;
    size_t ne = 0, cap = 0;
    unsigned char h[BLOCK], *buf = malloc(LONG_MAX_N);
    const unsigned char *lname = NULL, *llink = NULL, *ppath = NULL, *plink = NULL;
    size_t lname_n = 0, llink_n = 0, ppath_n = 0, plink_n = 0;
    uint64_t psize = 0;
    int has_psize = 0, psparse = 0;
    if (!buf) { seterr(err, errlen, "tar: out of memory"); goto done; }
    for (uint64_t pos = 0; pos <= c->size && c->size - pos >= BLOCK;) {
        if (rd(c, pos, h, BLOCK) != VG_OK) { seterr(err, errlen, "tar: it does not read"); goto done; }
        if (all_zero(h, BLOCK)) break;
        if (!checksum_ok(h, 0)) {
            if (pos == 0) { seterr(err, errlen, "tar: its first header's checksum does not hold"); goto done; }
            break;
        }
        uint64_t size;
        if (number(h + 124, 12, &size) != 0) {
            if (pos == 0) { seterr(err, errlen, "tar: its first header's size does not read"); goto done; }
            break;
        }
        unsigned type = h[156];
        int meta = type == 'L' || type == 'K' || type == 'x' || type == 'g';
        if (!meta && has_psize) size = psize;
        uint64_t data_at = pos + BLOCK, avail = c->size - data_at, dn = size < avail ? size : avail;
        uint64_t next = size <= c->size ? data_at + ((size + BLOCK - 1) / BLOCK) * BLOCK : UINT64_MAX;
        if (meta) {
            if (size > LONG_MAX_N || size > avail) break;   /* a name or pax header past reason, or past the end: stop */
            if (rd(c, data_at, buf, (size_t)size) != VG_OK) { seterr(err, errlen, "tar: it does not read"); goto done; }
            if (type == 'L' || type == 'K') {
                size_t k = fieldlen(buf, (size_t)size);
                const unsigned char *q = pool_put(&P, buf, k, 0);
                if (!q) { seterr(err, errlen, "tar: the names take too much memory"); goto done; }
                if (type == 'L') { lname = q; lname_n = k; } else { llink = q; llink_n = k; }
            } else if (type == 'x') {
                if (pax(buf, (size_t)size, &P, &ppath, &ppath_n, &plink, &plink_n, &psize, &has_psize, &psparse) != 0) break;
            }
            pos = next;
            if (next == UINT64_MAX) break;
            continue;
        }
        /* the entry's name and link target */
        const unsigned char *name = h, *link = h + 157;
        size_t name_n = fieldlen(h, 100), link_n = fieldlen(h + 157, 100);
        unsigned char joined[256];
        if (memcmp(h + 257, "ustar\0", 6) == 0 && h[345]) {
            size_t pn = fieldlen(h + 345, 155);
            memcpy(joined, h + 345, pn);
            joined[pn] = '/';
            memcpy(joined + pn + 1, h, name_n);
            name = joined;
            name_n += pn + 1;
        }
        if (lname) { name = lname; name_n = lname_n; }
        if (ppath) { name = ppath; name_n = ppath_n; }
        if (llink) { link = llink; link_n = llink_n; }
        if (plink) { link = plink; link_n = plink_n; }
        int sparse = psparse || type == 'S';
        lname = llink = ppath = plink = NULL;
        has_psize = psparse = 0;
        vgarc_entry x;
        memset(&x, 0, sizeof x);
        int listed = 0;
        if (sparse || type == '3' || type == '4' || type == '6' || type == 'V' || type == 'M') listed = 0;
        else if (type == '5' || type == 'D') { x.kind = VG_DIR; listed = 1; }
        else if (type == '2') {
            if (clean_target(link, link_n)) {
                x.kind = VG_LINK;
                x.link = (const char *)pool_put(&P, link, link_n, 1);
                if (!x.link) { seterr(err, errlen, "tar: the names take too much memory"); goto done; }
                listed = 1;
            }
        } else if (type == '1') {
            const unsigned char *t = link;
            size_t tn = link_n;
            norm(&t, &tn);
            fslot *s = files.t && tn ? ft_find(&files, t, tn) : NULL;
            if (s && s->p) { x.kind = VG_FILE; x.at = e[s->entry].at; x.n = e[s->entry].n; listed = 1; }
        } else { x.kind = VG_FILE; x.at = data_at; x.n = dn; listed = 1; }
        if (listed) {
            if (name_n > VG_MAX_PATH) { seterr(err, errlen, "tar: a name longer than %u bytes", VG_MAX_PATH); goto done; }
            x.name = pool_put(&P, name, name_n, 0);
            x.name_n = name_n;
            if (!x.name) { seterr(err, errlen, "tar: the names take too much memory"); goto done; }
            if (ne == VG_MAX_MEMBERS) { seterr(err, errlen, "tar: more than %u members", VG_MAX_MEMBERS); goto done; }
            if (ne == cap) {
                size_t nc = cap ? cap * 2 : 256;
                vgarc_entry *q = realloc(e, nc * sizeof *q);
                if (!q) { seterr(err, errlen, "tar: out of memory"); goto done; }
                e = q;
                cap = nc;
            }
            e[ne] = x;
            if (x.kind == VG_FILE && type != '1') {
                const unsigned char *t = x.name;
                size_t tn = x.name_n;
                norm(&t, &tn);
                if (tn && ft_set(&files, t, tn, ne) != 0) { seterr(err, errlen, "tar: out of memory"); goto done; }
            }
            ++ne;
        }
        if (dn < size || next == UINT64_MAX) break;   /* cut short by the archive's end */
        pos = next;
    }
    rc = vgarc_emit(e, ne, 0, VG_IN_CONTAINER, "tar", fn, user, err, errlen);
done:
    free(buf);
    free(e);
    free(files.t);
    pool_free(&P);
    return rc;
}

const vg_plugin vg_plugin_tar = {
    VG_PLUGIN_ABI, "TAR", 1,
    "tape archive (ustar, GNU, pax, v7): files, folders and links, every file a range of the archive",
    tar_recognise,
    tar_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
