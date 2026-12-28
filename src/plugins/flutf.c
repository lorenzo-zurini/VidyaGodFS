/* flutf.c - the FLUTF format plugin, version 1 (vgplugin.h): Freelancer's UTF files (Digital Anvil's "Universal Tree
 * Format": the voice and sound banks under DATA/AUDIO, and the .mat, .txm, .cmp and .3db files whose texture libraries hold
 * whole TGA and DDS images). Listed only: every data node is one range of the file. It reads no side inputs.
 *
 * THE FORMAT (little-endian), as Freelancer reads it: a 56-byte header: "UTF ", a version (0x101), the node tree's
 * offset and length, a 32-bit field, a node's length (44), the names' offset, their allocated and their used length,
 * the data's offset, and 16 bytes more. A NODE: the next sibling's offset (from the tree; 0: none), its name's
 * offset (from the names, NUL-ended), its flags (0x10 a folder, else data), a 32-bit field, its first child's offset
 * (a folder; 0: none) or its data's offset (from the data), the data's allocated length, its length and its length
 * again, and three FILETIME-like words. The root is the node at offset 0 of the tree ("\").
 * MEMBERS: every data node under its folders' names ("Texture library/foo.tga/MIP0"), its range its data's; a folder
 * with no data nodes is an empty folder member. A name with '/' or '\' keeps them as %2F and %5C; two of one path get
 * "~2". Bounds: the walk visits at most the tree's length over 44 nodes (a loop is refused).
 * Recognised: "UTF ", version 0x101, nodes of 44 bytes, and a tree and names inside the file.
 */
#include "arcnames.h"
#include "recwin.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "flutf"
#define UTF_TREE_MAX (64u << 20)
#define UTF_DEPTH 64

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
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

typedef struct walker {
    const unsigned char *tree, *names;
    size_t tn, nn;
    uint64_t data, size;
    size_t visits, max_visits;
    vgarc_entry *e;
    size_t ne, cap;
    char *pool;
    size_t pn, pcap;
    char *err;
    size_t errlen;
} walker;

static int add(walker *W, const char *path, size_t pl, uint32_t kind, uint64_t at, uint64_t n)
{
    if (W->ne == W->cap) {
        size_t c = W->cap ? W->cap * 2 : 128;
        vgarc_entry *q = realloc(W->e, c * sizeof *q);
        if (!q) return VG_ERR;
        W->e = q;
        W->cap = c;
    }
    if (W->pn + pl > W->pcap) {
        size_t c = W->pcap ? W->pcap * 2 : 65536;
        while (c < W->pn + pl) c *= 2;
        char *q = realloc(W->pool, c);
        if (!q) return VG_ERR;
        W->pool = q;
        W->pcap = c;
    }
    memcpy(W->pool + W->pn, path, pl);
    memset(&W->e[W->ne], 0, sizeof W->e[W->ne]);
    W->e[W->ne].name = (const unsigned char *)(uintptr_t)W->pn;
    W->e[W->ne].name_n = pl;
    W->e[W->ne].kind = kind;
    W->e[W->ne].at = n ? at : 0;
    W->e[W->ne].n = n;
    W->pn += pl;
    return ++W->ne > VG_MAX_MEMBERS ? VG_ERR : VG_OK;
}

/* the siblings from node `off` under the folder path[0, pl) */
static int walk(walker *W, uint32_t off, char *path, size_t pl, int depth)
{
    if (depth > UTF_DEPTH) { seterr(W->err, W->errlen, WHO ": folders nested past %d", UTF_DEPTH); return VG_ERR; }
    for (;;) {
        if (++W->visits > W->max_visits) { seterr(W->err, W->errlen, WHO ": the tree loops"); return VG_ERR; }
        if ((size_t)off > W->tn || W->tn - off < 44) { seterr(W->err, W->errlen, WHO ": a node lies outside the tree"); return VG_ERR; }
        const unsigned char *n = W->tree + off;
        const uint32_t next = le32(n), name = le32(n + 4), flags = le32(n + 8), child = le32(n + 16), len = le32(n + 24);
        if (name >= W->nn) { seterr(W->err, W->errlen, WHO ": a node's name lies outside the names"); return VG_ERR; }
        size_t q = pl;
        if (pl) path[q++] = '/';
        for (size_t s = name; s < W->nn && W->names[s] && q < VG_MAX_PATH - 8; ++s) {
            const unsigned char ch = W->names[s];
            if (ch == '/' || ch == '\\') q += (size_t)snprintf(path + q, 4, "%%%02X", ch);
            else path[q++] = (char)ch;
        }
        if (q == pl + (pl ? 1 : 0)) q += (size_t)snprintf(path + q, 4, "%%2E");   /* (a node with no name) */
        if (flags & 0x10) {
            if (add(W, path, q, VG_DIR, 0, 0) != VG_OK) goto oom;
            if (child && walk(W, child, path, q, depth + 1) != VG_OK) return VG_ERR;
        } else {
            if ((uint64_t)child + len > W->size - W->data || W->data > W->size) { seterr(W->err, W->errlen, WHO ": a node's data lies outside the file"); return VG_ERR; }
            if (add(W, path, q, VG_FILE, W->data + child, len) != VG_OK) goto oom;
        }
        if (!next) return VG_OK;
        off = next;
    }
oom:
    seterr(W->err, W->errlen, WHO ": out of memory, or too many nodes");
    return VG_ERR;
}

static int parse(const vg_reader *c, walker *W, char *err, size_t errlen)
{
    memset(W, 0, sizeof *W);
    W->err = err;
    W->errlen = errlen;
    unsigned char h[56];
    if (c->size < 56 || rd(c, 0, h, 56) != VG_OK || memcmp(h, "UTF ", 4) != 0 || le32(h + 4) != 0x101 || le32(h + 20) != 44) {
        seterr(err, errlen, WHO ": not a UTF file (\"UTF \", 0x101, 44-byte nodes)");
        return VG_ERR;
    }
    const uint64_t to = le32(h + 8), tn = le32(h + 12), no = le32(h + 24), nn = le32(h + 28);
    if (tn < 44 || tn > UTF_TREE_MAX || to > c->size || tn > c->size - to || no > c->size || nn > c->size - no || nn > UTF_TREE_MAX || !nn) {
        seterr(err, errlen, WHO ": its tree or names lie outside the file");
        return VG_ERR;
    }
    unsigned char *t = malloc((size_t)tn), *s = malloc((size_t)nn);
    char *path = malloc(VG_MAX_PATH);
    int rc = VG_ERR;
    if (!t || !s || !path) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    if (rd(c, to, t, (size_t)tn) != VG_OK || rd(c, no, s, (size_t)nn) != VG_OK) { seterr(err, errlen, WHO ": the tree does not read"); goto done; }
    W->tree = t;
    W->names = s;
    W->tn = (size_t)tn;
    W->nn = (size_t)nn;
    W->data = le32(h + 36);
    W->size = c->size;
    W->max_visits = (size_t)tn / 44;
    /* the root ("\") is a folder: its children are the top-level nodes */
    const unsigned char *root = t;
    if (!(le32(root + 8) & 0x10)) { seterr(err, errlen, WHO ": the root is not a folder"); goto done; }
    W->visits = 1;
    rc = le32(root + 16) ? walk(W, le32(root + 16), path, 0, 0) : VG_OK;
    if (rc == VG_OK) for (size_t i = 0; i < W->ne; ++i) W->e[i].name = (const unsigned char *)W->pool + (uintptr_t)W->e[i].name;
done:
    free(t);
    free(s);
    free(path);
    W->tree = W->names = NULL;
    if (rc != VG_OK) { free(W->e); free(W->pool); W->e = NULL; W->pool = NULL; }
    return rc;
}

/* (arc-recmem, 12-23) parse's answer with the tree's nodes read through eight 16 KiB windows (recwins_at, recwin.h: the
 * real trees are laid out level by level and read depth first, about 1.5 times the tree's bytes read), no paths or
 * entries made:
 * parse read the tree and the names whole and made every path (70 MB for a 28 MB Freelancer file whose tree is 11 MB).
 * The same walk and checks; only the number of members is kept (parse refuses more than VG_MAX_MEMBERS). */
typedef struct rwalker { recwins w; uint64_t to, tn, nn, data, size; size_t visits, max_visits, ne; } rwalker;
static int rwalk(rwalker *W, uint32_t off, int depth)
{
    if (depth > UTF_DEPTH) return VG_ERR;
    for (;;) {
        if (++W->visits > W->max_visits) return VG_ERR;
        if ((uint64_t)off > W->tn || W->tn - off < 44) return VG_ERR;
        const unsigned char *n = recwins_at(&W->w, W->to + off, 44);
        if (!n) return VG_ERR;
        const uint32_t next = le32(n), name = le32(n + 4), flags = le32(n + 8), child = le32(n + 16), len = le32(n + 24);
        if (name >= W->nn) return VG_ERR;
        if (++W->ne > VG_MAX_MEMBERS) return VG_ERR;
        if (flags & 0x10) {
            if (child && rwalk(W, child, depth + 1) != VG_OK) return VG_ERR;
        } else if ((uint64_t)child + len > W->size - W->data || W->data > W->size) return VG_ERR;
        if (!next) return VG_OK;
        off = next;
    }
}

static int utf_recognise(const vg_reader *c)
{
    unsigned char h[56];
    if (c->size < 56 || rd(c, 0, h, 56) != VG_OK || memcmp(h, "UTF ", 4) != 0 || le32(h + 4) != 0x101 || le32(h + 20) != 44) return 0;
    const uint64_t to = le32(h + 8), tn = le32(h + 12), no = le32(h + 24), nn = le32(h + 28);
    if (tn < 44 || tn > UTF_TREE_MAX || to > c->size || tn > c->size - to || no > c->size || nn > c->size - no || nn > UTF_TREE_MAX || !nn) return 0;
    rwalker W;
    memset(&W, 0, sizeof W);
    if (recwins_open(&W.w, c, 16u << 10)) return 0;
    W.to = to; W.tn = tn; W.nn = nn; W.data = le32(h + 36); W.size = c->size; W.max_visits = (size_t)(tn / 44);
    const unsigned char *root = recwins_at(&W.w, to, 44);
    int ok = 0;
    if (root && (le32(root + 8) & 0x10)) {   /* (the root ("\\") is a folder: its children are the top-level nodes) */
        const uint32_t first = le32(root + 16);
        W.visits = 1;
        ok = !first || rwalk(&W, first, 0) == VG_OK;
    }
    recwins_close(&W.w);
    return ok;
}
static int utf_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    walker W;
    if (parse(c, &W, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgarc_emit(W.e, W.ne, 0, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
    free(W.e);
    free(W.pool);
    return rc;
}

const vg_plugin vg_plugin_flutf = {
    VG_PLUGIN_ABI, "FLUTF", 1,
    "Freelancer UTF file (\"UTF \": .utf sound banks, .mat/.txm/.cmp/.3db with embedded TGA/DDS): every data node a range",
    utf_recognise, utf_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
