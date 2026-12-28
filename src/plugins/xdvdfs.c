/*
 * xdvdfs.c - the XDVDFS format plugin, version 1 (vgplugin.h): the files and folders of the original Xbox's DVD file
 * system, the one its game discs carry (and the Xbox 360's, whose game partitions use it too). It is a listed-only
 * format: every file is one contiguous range of the image, so list gives VG_IN_CONTAINER extents and there is no decode
 * and no encoder. It reads no side inputs.
 *
 * Where the file system is. Its volume descriptor is sector 32 (2048-byte sectors, so byte 0x10000) of the game
 * partition: "MICROSOFT*XBOX*MEDIA" at its first byte and again at byte 0x7EC, with the root folder's sector and size
 * between. The game partition begins at one of four places, tried in this order, and the first whose descriptor carries
 * both signatures is read: 0 (an "xiso", the game partition alone, as extract-xiso and most dumping tools write it);
 * 0x18300000 (a full Redump image of an Xbox disc, XGD1, whose video partition comes first); 0xFD90000 (a full XGD2
 * image) and 0x2080000 (a full XGD3 image), the offsets extract-xiso uses for the Xbox 360's discs. Every
 * sector number the file system holds counts from the partition's start, so the extents given are partition offset +
 * sector * 2048.
 *
 * What it reads. A folder is a table of entries forming a binary search tree: each entry has the offsets of its left and
 * right subtrees (in 4-byte units from the start of the table, 0 or 0xFFFF for none), the sector and size of its data,
 * its attributes and its name. The tree starts with the entry at offset 0. A folder whose size is 0, or whose first
 * entry begins with four bytes of 0xFF (the padding a table is filled with), is empty. An entry with the directory
 * attribute (0x10) is a folder whose data is its own table; any other entry is a file. A file of no bytes is listed with
 * no extent, whatever sector its entry names. The other attributes (read-only, hidden, system, archive, normal) are not
 * kept: the ABI has no place for them.
 *
 * Which names. A name is bytes, read as Windows-1252 into UTF-8: 0x00 to 0x7F as themselves, 0x80 to 0x9F by the table
 * below (its five undefined bytes, 0x81, 0x8D, 0x8F, 0x90 and 0x9D, taken as the C1 controls of the same number, as the
 * WHATWG encoding standard and the CAB plugin do), 0xA0 to 0xFF as U+00A0 to U+00FF. So every path is UTF-8 and the same
 * bytes always give the same name. A byte a path part may not hold (NUL, '/', '\\', tab, CR, LF) becomes '_', and a name
 * that would be empty, "." or ".." becomes "_", "_" or "__".
 *
 * Duplicates. The Xbox compares names without regard to case, and names that differ only in case are different paths
 * here: both are listed, as they are. Two entries that give the very same name in one folder (which only a damaged or
 * crafted image holds, or two names that differ only in a byte made '_') are never merged and never dropped. One of them
 * keeps the name: a folder before a file (so the paths beneath it stay as they are), then the entry that lies first in
 * the folder's table. Each other one is renamed to its name followed by "~" and its entry's offset in the table in
 * 4-byte units, "NAME~12", which no two entries of one table share. Should the new names clash again, each loser takes
 * "~" and its offset once more, and after a few rounds the listing is refused.
 *
 * Hostile input. Every offset, length and count is checked against the image's size before it is used, and against the
 * ABI's limits (VG_MAX_MEMBERS, VG_MAX_PATH). Within one table every entry is visited once: an entry reached a second
 * time (a subtree that points back at an entry above it, at itself, or at an entry another one already points at) is
 * refused, as is an entry or name that runs past its table's end. A folder whose table is already being listed (a loop
 * back up, or two folders sharing one table) is refused, as are folders past the image's end and more table bytes than
 * the image holds (which overlapping tables would otherwise make grow without bound). A file whose data runs past the
 * image's end is refused, not cut: an XDVDFS image has no reason to hold one, and a cut image (a damaged download) should
 * not list as though it were whole. Only the first 256 KiB of a table can be reached by its 16-bit offsets, so no more
 * of it is read. The tree is walked with a stack of its own, never by recursion, so its shape (a chain of thousands of
 * entries to one side) cannot exhaust the C stack. Everything is read before the first member is given, so a refused
 * image gives no member at all.
 *
 * Not read by version 1: the video partition of a full image (an ISO 9660 / UDF file system of its own, for the ISO9660
 * plugin), the Xbox 360's security sectors and other partitions, and game partitions at offsets other than the four.
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SECTOR 2048u
#define DESCRIPTOR_SECTOR 32u
#define MAGIC "MICROSOFT*XBOX*MEDIA"
#define MAGIC_LEN 20u
#define MAGIC2_AT 0x7ECu                     /* the second signature, at the end of the descriptor */
#define ENTRY_HEAD 14u                       /* an entry's fixed part, before its name */
#define NO_CHILD_A 0u                        /* a subtree offset that names no subtree */
#define NO_CHILD_B 0xFFFFu
#define ATTR_DIR 0x10u
#define REACH (0xFFFFu * 4u + ENTRY_HEAD + 255u)   /* the bytes of a table its 16-bit offsets can reach */
#define MAX_RENAME_ROUNDS 8
#define MAX_NAME_BYTES (256u << 20)          /* every name together */
#define TMP_BYTES (3u * 255u + VG_MAX_PATH + 64u)
#define NONE UINT32_MAX

/* where the game partition may begin, tried in this order */
static const uint64_t partition_at[] = { 0, 0x18300000ull, 0xFD90000ull, 0x2080000ull };
#define NPARTITIONS (sizeof partition_at / sizeof *partition_at)

typedef struct {
    uint32_t parent;
    uint32_t name, namelen;           /* in the name arena, NUL-terminated */
    uint32_t child, nchild;           /* a folder's children: contiguous, since a folder's table is read at once */
    uint64_t at;                      /* a file's data or a folder's table, in bytes from the image's start */
    uint32_t size;                    /* a file's bytes, or a folder's table's */
    uint16_t ordinal;                 /* the entry's offset in its table, in 4-byte units */
    uint16_t pathlen, depth;          /* the path's bytes; a folder's depth (the root is 0) */
    uint8_t kind;
} node;

typedef struct {
    const vg_reader *r;
    uint64_t size, base;
    char *err;
    size_t errlen;

    node *nodes;
    size_t nnodes, capnodes;
    char *names;
    size_t nnames, capnames;
    uint64_t *seen;                   /* the tables entered, by first byte + 1 (0: a free slot) */
    size_t nseen, capseen;
    uint64_t tablebytes;
    unsigned maxdepth;

    unsigned char *tab;               /* one table's reachable bytes */
    uint8_t *visited;                 /* one bit per 4-byte offset of the table being walked */
    uint16_t *stack;                  /* the entries still to visit (each pushed once, so at most 0x10000) */
    char *tmp;
    uint32_t *idx, *idx2;
    size_t capidx;
} st;

static int fail(st *s, const char *fmt, ...)
{
    if (s->err && s->errlen) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(s->err, s->errlen, fmt, ap);
        va_end(ap);
    }
    return VG_ERR;
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint32_t le16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }

/* n bytes at `at`, refused when any of them lies past the image's end */
static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return r->read(r->ctx, at, buf, n) == VG_OK ? VG_OK : VG_ERR;
}

/* *p grown to hold `need` elements of `elem` bytes */
static int grow(st *s, void **p, size_t *cap, size_t need, size_t elem)
{
    if (need <= *cap) return VG_OK;
    size_t c = *cap ? *cap : 64;
    while (c < need) {
        if (c > SIZE_MAX / 4 / elem) return fail(s, "out of memory");
        c *= 2;
    }
    void *q = realloc(*p, c * elem);
    if (!q) return fail(s, "out of memory");
    *p = q;
    *cap = c;
    return VG_OK;
}

/* n bytes and a NUL into the name arena; *off is where they went */
static int arena_put(st *s, const char *p, size_t n, uint32_t *off)
{
    if (s->nnames + n + 1 > MAX_NAME_BYTES) return fail(s, "the names add up to more than %u bytes", MAX_NAME_BYTES);
    if (grow(s, (void **)&s->names, &s->capnames, s->nnames + n + 1, 1)) return VG_ERR;
    memcpy(s->names + s->nnames, p, n);
    s->names[s->nnames + n] = 0;
    *off = (uint32_t)s->nnames;
    s->nnames += n + 1;
    return VG_OK;
}

/* ---- names ------------------------------------------------------------------------------------------------------ */

/* Windows-1252's 0x80..0x9F (its five undefined bytes are taken as the C1 controls of the same number, as the WHATWG
 * encoding standard does); 0xA0..0xFF are U+00A0..U+00FF. */
static const uint16_t cp1252_80[32] = {
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
    0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178 };

/* A name's bytes as UTF-8 (the rule at the top of this file). Writes at most 3n bytes. */
static size_t conv_name(char *o, const unsigned char *p, size_t n)
{
    size_t k = 0;
    for (size_t i = 0; i < n; ++i) {
        uint32_t u = p[i];
        if (u >= 0x80 && u < 0xA0) u = cp1252_80[u - 0x80];
        if (u == 0 || u == '/' || u == '\\' || u == '\t' || u == '\r' || u == '\n') u = '_';
        if (u < 0x80) o[k++] = (char)u;
        else if (u < 0x800) { o[k++] = (char)(0xC0 | u >> 6); o[k++] = (char)(0x80 | (u & 0x3F)); }
        else { o[k++] = (char)(0xE0 | u >> 12); o[k++] = (char)(0x80 | (u >> 6 & 0x3F)); o[k++] = (char)(0x80 | (u & 0x3F)); }
    }
    if (k == 0 || (k == 1 && o[0] == '.')) { o[0] = '_'; k = 1; }
    else if (k == 2 && o[0] == '.' && o[1] == '.') o[0] = o[1] = '_';
    return k;
}

/* ---- tables already entered ------------------------------------------------------------------------------------- */

/* 1 when a table beginning at `at` was entered before, 0 when it is now recorded, VG_ERR when out of memory */
static int seen_add(st *s, uint64_t at)
{
    uint64_t key = at + 1;
    if ((s->nseen + 1) * 2 > s->capseen) {
        size_t c = s->capseen ? s->capseen * 2 : 1024;
        uint64_t *t = calloc(c, sizeof *t);
        if (!t) return fail(s, "out of memory");
        for (size_t i = 0; i < s->capseen; ++i) {
            if (!s->seen[i]) continue;
            size_t h = (size_t)((s->seen[i] * 0x9E3779B97F4A7C15ull) >> 20) & (c - 1);
            while (t[h]) h = (h + 1) & (c - 1);
            t[h] = s->seen[i];
        }
        free(s->seen);
        s->seen = t;
        s->capseen = c;
    }
    size_t h = (size_t)((key * 0x9E3779B97F4A7C15ull) >> 20) & (s->capseen - 1);
    while (s->seen[h]) {
        if (s->seen[h] == key) return 1;
        h = (h + 1) & (s->capseen - 1);
    }
    s->seen[h] = key;
    ++s->nseen;
    return 0;
}

/* ---- sorting ---------------------------------------------------------------------------------------------------- */

typedef int (*cmp_fn)(const st *s, uint32_t a, uint32_t b);

/* a stable bottom-up merge sort of n indices, with t as room */
static void msort(uint32_t *a, uint32_t *t, size_t n, cmp_fn cmp, const st *s)
{
    for (size_t w = 1; w < n; w *= 2) {
        for (size_t lo = 0; lo < n; lo += 2 * w) {
            size_t mid = lo + w < n ? lo + w : n, hi = lo + 2 * w < n ? lo + 2 * w : n;
            size_t i = lo, j = mid, k = lo;
            while (i < mid && j < hi) t[k++] = cmp(s, a[j], a[i]) < 0 ? a[j++] : a[i++];
            while (i < mid) t[k++] = a[i++];
            while (j < hi) t[k++] = a[j++];
        }
        memcpy(a, t, n * sizeof *a);
    }
}

static int cmp_name(const st *s, uint32_t a, uint32_t b)
{
    const node *x = &s->nodes[a], *y = &s->nodes[b];
    size_t m = x->namelen < y->namelen ? x->namelen : y->namelen;
    int c = memcmp(s->names + x->name, s->names + y->name, m);
    if (c) return c;
    return x->namelen < y->namelen ? -1 : x->namelen > y->namelen;
}

/* Listing order within one folder. An event is a child's own entry (index << 1) or, for a folder, its contents
 * ((index << 1) | 1). Paths compare bytewise, and a folder's contents all begin with "name/", so they come together at
 * the place "name/" takes among its siblings' names: after the folder itself, but after any sibling such as "name.txt"
 * or "name-2" whose next byte sorts before '/'. Sorting the events by name, with "/" after a contents event's name,
 * therefore gives the whole listing in bytewise path order. */
static int cmp_event(const st *s, uint32_t a, uint32_t b)
{
    const node *x = &s->nodes[a >> 1], *y = &s->nodes[b >> 1];
    const unsigned char *p = (const unsigned char *)s->names + x->name, *q = (const unsigned char *)s->names + y->name;
    size_t la = x->namelen, lb = y->namelen, m = la < lb ? la : lb;
    int c = memcmp(p, q, m);
    if (c) return c;
    if (la == lb) return (int)(a & 1) - (int)(b & 1);
    if (la < lb) return !(a & 1) || '/' < q[la] ? -1 : 1;
    return !(b & 1) || '/' < p[lb] ? 1 : -1;
}

/* ---- duplicate names -------------------------------------------------------------------------------------------- */

/* whether a keeps a shared name rather than b (the rule at the top of this file) */
static int keeps_name(const st *s, uint32_t a, uint32_t b)
{
    const node *x = &s->nodes[a], *y = &s->nodes[b];
    if ((x->kind == VG_DIR) != (y->kind == VG_DIR)) return x->kind == VG_DIR;
    return x->ordinal < y->ordinal;
}

static int rename_node(st *s, uint32_t i)
{
    node *nd = &s->nodes[i];
    size_t n = nd->namelen;
    if (n + 8 > VG_MAX_PATH) return fail(s, "a renamed duplicate's name is longer than a path may be");
    memcpy(s->tmp, s->names + nd->name, n);
    n += (size_t)snprintf(s->tmp + n, 8, "~%u", (unsigned)nd->ordinal);
    uint32_t off;
    if (arena_put(s, s->tmp, n, &off)) return VG_ERR;
    s->nodes[i].name = off;
    s->nodes[i].namelen = (uint32_t)n;
    return VG_OK;
}

/* Names made unique among the children [first, last) of one folder. */
static int dedup(st *s, size_t first, size_t last)
{
    size_t n = last - first;
    if (n < 2) return VG_OK;
    if (grow(s, (void **)&s->idx, &s->capidx, n, sizeof *s->idx)) return VG_ERR;
    uint32_t *t = realloc(s->idx2, s->capidx * sizeof *t);
    if (!t) return fail(s, "out of memory");
    s->idx2 = t;
    for (int round = 0;; ++round) {
        for (size_t i = 0; i < n; ++i) s->idx[i] = (uint32_t)(first + i);
        msort(s->idx, s->idx2, n, cmp_name, s);
        int clash = 0;
        for (size_t i = 0; i < n;) {
            size_t j = i + 1;
            while (j < n && cmp_name(s, s->idx[i], s->idx[j]) == 0) ++j;
            if (j - i > 1) {
                if (round >= MAX_RENAME_ROUNDS) return fail(s, "entries in one folder keep giving one name: \"%s\"", s->names + s->nodes[s->idx[i]].name);
                clash = 1;
                uint32_t w = s->idx[i];
                for (size_t k = i + 1; k < j; ++k)
                    if (keeps_name(s, s->idx[k], w)) w = s->idx[k];
                for (size_t k = i; k < j; ++k)
                    if (s->idx[k] != w && rename_node(s, s->idx[k])) return VG_ERR;
            }
            i = j;
        }
        if (!clash) return VG_OK;
    }
}

/* ---- reading the tree ------------------------------------------------------------------------------------------- */

/* a folder's name for a message ("/" for the root) */
static const char *dir_name(const st *s, uint32_t di) { return di ? s->names + s->nodes[di].name : "/"; }

/* the subtree at offset o (in 4-byte units) onto the stack, unless there is none; refused when it was reached before */
static int push(st *s, uint32_t o, size_t *top, uint32_t di)
{
    if (o == NO_CHILD_A || o == NO_CHILD_B) return VG_OK;
    if (s->visited[o >> 3] & (1u << (o & 7)))
        return fail(s, "an entry of the folder \"%s\" is reached twice in its tree (a loop)", dir_name(s, di));
    s->visited[o >> 3] |= (uint8_t)(1u << (o & 7));
    s->stack[(*top)++] = (uint16_t)o;
    return VG_OK;
}

/* Every entry of the folder di's table, as its children (contiguous, at the end of the nodes). */
static int read_dir(st *s, uint32_t di)
{
    uint64_t at = s->nodes[di].at;
    uint32_t len = s->nodes[di].size;
    unsigned depth = s->nodes[di].depth;
    if (len == 0) return VG_OK;
    if (at > s->size || len > s->size - at) return fail(s, "the table of the folder \"%s\" runs past the image's end", dir_name(s, di));
    uint32_t n = len < REACH ? len : REACH;
    s->tablebytes += n;
    if (s->tablebytes > s->size) return fail(s, "the folders' tables add up to more than the image holds (tables overlap)");
    if (rd(s->r, at, s->tab, n)) return fail(s, "the table of the folder \"%s\" does not read", dir_name(s, di));
    if (n >= 4 && s->tab[0] == 0xFF && s->tab[1] == 0xFF && s->tab[2] == 0xFF && s->tab[3] == 0xFF) return VG_OK;   /* empty */
    int r = seen_add(s, at);
    if (r < 0) return VG_ERR;
    if (r) return fail(s, "the folder \"%s\" points at a table already listed (a directory loop)", dir_name(s, di));

    /* The stack grows from the start of its array and the entries already visited are written from its end, so that
     * their bits can be cleared afterwards. Each offset is pushed once, so the two never hold more than the 0xFFFF
     * offsets a table has and never meet. */
    size_t first = s->nnodes, top = 0, nvis = 0;
    s->visited[0] = 1;
    s->stack[top++] = 0;
    while (top) {
        uint32_t o = s->stack[--top];
        s->stack[0x10000 - 1 - nvis++] = (uint16_t)o;
        uint32_t eo = o * 4u;
        if (eo + ENTRY_HEAD > n) return fail(s, "an entry of the folder \"%s\" lies past its table's end", dir_name(s, di));
        const unsigned char *e = s->tab + eo;
        unsigned nl = e[13];
        if (eo + ENTRY_HEAD + nl > n) return fail(s, "an entry's name in the folder \"%s\" runs past its table's end", dir_name(s, di));
        if (push(s, le16(e), &top, di) || push(s, le16(e + 2), &top, di)) return VG_ERR;

        if (s->nnodes - 1 >= VG_MAX_MEMBERS) return fail(s, "more than %u members", VG_MAX_MEMBERS);
        node nd;
        memset(&nd, 0, sizeof nd);
        nd.parent = di;
        nd.ordinal = (uint16_t)o;
        nd.at = s->base + (uint64_t)le32(e + 4) * SECTOR;
        nd.size = le32(e + 8);
        nd.kind = e[12] & ATTR_DIR ? VG_DIR : VG_FILE;
        if (nd.kind == VG_FILE && nd.size && (nd.at > s->size || nd.size > s->size - nd.at))
            return fail(s, "a file in the folder \"%s\" runs past the image's end", dir_name(s, di));
        if (nd.kind == VG_DIR) {
            nd.depth = (uint16_t)(depth + 1);
            if (depth + 1 > s->maxdepth) s->maxdepth = depth + 1;
        }
        size_t k = conv_name(s->tmp, e + ENTRY_HEAD, nl);
        if (arena_put(s, s->tmp, k, &nd.name)) return VG_ERR;
        nd.namelen = (uint32_t)k;
        if (grow(s, (void **)&s->nodes, &s->capnodes, s->nnodes + 1, sizeof *s->nodes)) return VG_ERR;
        s->nodes[s->nnodes++] = nd;
    }
    for (size_t i = 0; i < nvis; ++i) {
        uint16_t o = s->stack[0x10000 - 1 - i];
        s->visited[o >> 3] &= (uint8_t)~(1u << (o & 7));
    }
    size_t last = s->nnodes;
    s->nodes[di].child = (uint32_t)first;
    s->nodes[di].nchild = (uint32_t)(last - first);
    if (dedup(s, first, last)) return VG_ERR;
    for (size_t i = first; i < last; ++i) {
        size_t pl = (size_t)s->nodes[di].pathlen + (di ? 1 : 0) + s->nodes[i].namelen;
        if (pl > VG_MAX_PATH) return fail(s, "a path is longer than %u bytes", VG_MAX_PATH);
        s->nodes[i].pathlen = (uint16_t)pl;
    }
    return VG_OK;
}

/* Where the game partition begins (the first of partition_at whose volume descriptor carries both signatures) and its
 * descriptor's bytes in d; 0 when there is none. */
static int find_partition(const vg_reader *c, uint64_t *base, unsigned char *d)
{
    for (size_t i = 0; i < NPARTITIONS; ++i) {
        uint64_t at = partition_at[i] + (uint64_t)DESCRIPTOR_SECTOR * SECTOR;
        if (rd(c, at, d, SECTOR)) continue;
        if (memcmp(d, MAGIC, MAGIC_LEN) == 0 && memcmp(d + MAGIC2_AT, MAGIC, MAGIC_LEN) == 0) { *base = partition_at[i]; return 1; }
    }
    return 0;
}

static int xdvdfs_recognise(const vg_reader *c)
{
    unsigned char d[SECTOR];
    uint64_t base;
    return find_partition(c, &base, d);
}

static int load(st *s)
{
    unsigned char d[SECTOR];
    if (!find_partition(s->r, &s->base, d))
        return fail(s, "not an XDVDFS image (no MICROSOFT*XBOX*MEDIA volume descriptor at sector 32 of a game partition at 0, 0x18300000, 0xFD90000 or 0x2080000)");
    node root;
    memset(&root, 0, sizeof root);
    root.parent = NONE;
    root.kind = VG_DIR;
    root.at = s->base + (uint64_t)le32(d + 20) * SECTOR;
    root.size = le32(d + 24);
    if (arena_put(s, "", 0, &root.name)) return VG_ERR;
    if (grow(s, (void **)&s->nodes, &s->capnodes, 1, sizeof *s->nodes)) return VG_ERR;
    s->nodes[s->nnodes++] = root;
    /* breadth first: each folder's children are appended together, after every folder already known */
    for (size_t q = 0; q < s->nnodes; ++q)
        if (s->nodes[q].kind == VG_DIR && read_dir(s, (uint32_t)q)) return VG_ERR;
    return VG_OK;
}

/* ---- giving the members ----------------------------------------------------------------------------------------- */

typedef struct { size_t begin, end, pos, prefix; } frame;

/* the events of folder d's children, sorted, at ev[*top...] */
static void folder_events(st *s, uint32_t d, uint32_t *ev, uint32_t *room, size_t *top)
{
    const node *f = &s->nodes[d];
    size_t b = *top;
    for (uint32_t i = 0; i < f->nchild; ++i) {
        uint32_t c = f->child + i;
        ev[(*top)++] = c << 1;
        if (s->nodes[c].kind == VG_DIR && s->nodes[c].nchild) ev[(*top)++] = c << 1 | 1;
    }
    msort(ev + b, room, *top - b, cmp_event, s);
}

static int emit(st *s, vg_member_fn fn, void *user)
{
    size_t nev = 2 * s->nnodes + 2;
    uint32_t *ev = malloc(nev * sizeof *ev), *room = malloc(nev * sizeof *room);
    frame *fr = malloc(((size_t)s->maxdepth + 2) * sizeof *fr);
    char *path = malloc(VG_MAX_PATH + 1);
    int rc = VG_OK;
    if (!ev || !room || !fr || !path) { rc = fail(s, "out of memory"); goto out; }
    size_t top = 0;
    int depth = 0;
    fr[0].begin = fr[0].pos = 0;
    fr[0].prefix = 0;
    folder_events(s, 0, ev, room, &top);
    fr[0].end = top;
    while (depth >= 0) {
        frame *f = &fr[depth];
        if (f->pos == f->end) { top = f->begin; --depth; continue; }
        uint32_t e = ev[f->pos++], c = e >> 1;
        const node *nd = &s->nodes[c];
        size_t pl = f->prefix;
        if (pl) path[pl++] = '/';
        memcpy(path + pl, s->names + nd->name, nd->namelen);
        pl += nd->namelen;
        path[pl] = 0;
        if (e & 1) {
            frame *g = &fr[++depth];
            g->begin = g->pos = top;
            g->prefix = pl;
            folder_events(s, c, ev, room, &top);
            g->end = top;
            continue;
        }
        vg_member m;
        vg_extent x;
        memset(&m, 0, sizeof m);
        m.path = path;
        m.kind = nd->kind;
        m.where = VG_IN_CONTAINER;
        if (nd->kind == VG_FILE && nd->size) {
            x.at = nd->at;
            x.n = nd->size;
            m.size = nd->size;
            m.nextents = 1;
            m.extents = &x;
        }
        int r = fn(user, &m);
        if (r == VG_STOP) break;
        if (r != VG_OK) { rc = fail(s, "the host refused the member \"%s\"", path); break; }
    }
out:
    free(ev);
    free(room);
    free(fr);
    free(path);
    return rc;
}

static int xdvdfs_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    st *s = calloc(1, sizeof *s);
    if (!s) {
        if (err && errlen) snprintf(err, errlen, "out of memory");
        return VG_ERR;
    }
    s->r = c;
    s->size = c->size;
    s->err = err;
    s->errlen = errlen;
    s->tab = malloc(REACH);
    s->visited = calloc(0x10000 / 8, 1);
    s->stack = malloc(0x10000 * sizeof *s->stack);
    s->tmp = malloc(TMP_BYTES);
    int rc = s->tab && s->visited && s->stack && s->tmp ? load(s) : fail(s, "out of memory");
    if (rc == VG_OK) rc = emit(s, fn, user);
    free(s->nodes);
    free(s->names);
    free(s->seen);
    free(s->tab);
    free(s->visited);
    free(s->stack);
    free(s->tmp);
    free(s->idx);
    free(s->idx2);
    free(s);
    return rc;
}

const vg_plugin vg_plugin_xdvdfs = {
    VG_PLUGIN_ABI,
    "XDVDFS",
    1,
    "Xbox DVD file system (XDVDFS): an xiso, or the game partition of a full XGD1, XGD2 or XGD3 image",
    xdvdfs_recognise,
    xdvdfs_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
