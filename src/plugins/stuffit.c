/* stuffit.c - the STUFFIT format plugin, version 1 (vgplugin.h): StuffIt archives, the classic Mac OS archiver's, both
 * forks of every file as members. A coded format over segrec.h. It reads no side inputs.
 *
 * THE FORMATS (big-endian; read from the real files and checked against their CRCs).
 *
 * CLASSIC (StuffIt 1.5 to 4.x: "SIT!", or "ST46", "ST50", "ST60", "ST65", "STin", "STi2", "STi3", "STi4", with "rLau" at
 * 10). A 22-byte header (magic, u16 entries at the top level, u32 the archive's length, "rLau", a version byte, 7 more),
 * then entries of a 112-byte header: the resource fork's method byte and the data fork's, the name's length and the
 * name (63 bytes, Mac OS Roman), type, creator, Finder flags, two dates, u32 each fork's decoded and coded length, each
 * fork's CRC-16, 6 bytes, and the header's own CRC-16 (CRC-16/ARC of the 110 bytes before it); then the resource fork's
 * coded bytes and the data fork's. A method byte of 32 opens a folder (its header names it; no fork data follows), 33
 * closes one; 16 added to a method marks an encrypted fork. The archive's length may be larger than the file (a file cut
 * short).
 *
 * STUFFIT 5 ("StuffIt (c)1997-...", version 5 at 82). A 100-byte header (the text, u32 the archive's length at 84, u16
 * the top folder's entries at 92, u32 its first entry at 94), then entries, each "\xA5\xA5\xA5\xA5", a version byte, a
 * byte, u16 the first part's length, a byte, flags (0x40 a folder, 0x20 encrypted), two dates, u32 the previous, next and
 * parent entries, u16 the name's length, the header's CRC-16; a folder then has u32 its first entry and u16 its entries
 * at 46, its name at 48; a file u32 the data fork's decoded and coded lengths, its CRC-16, 2 bytes, its method and its
 * password's length (and password) at 46, then its name. A file's second part (36 bytes: u16 flags, 2 bytes, type,
 * creator, Finder flags, 22 bytes) follows the first, and when its flags' bit 0 is set the resource fork's decoded and
 * coded lengths, CRC-16, 2 bytes, method, password length and password; then the resource fork's coded bytes and the data
 * fork's. Folders list their entries by `next`; a folder entry whose first entry is FFFFFFFF ends a folder's chain.
 *
 * METHODS decoded: 0 stored, 2 LZW (sitlzw.h), 3 Huffman (sithuff.h), 15 Arsenic (arsenic.h). A fork of another method
 * (1 RLE90, 5 LZAH, 6, 8, 13, 14: none in the library's files) or an encrypted one is not decoded: its bytes stay in the
 * record and it is no member.
 *
 * MEMBERS: each file's data fork under its path (folders by '/'; a name's bytes read as Mac OS Roman and written as UTF-8,
 * a '/' in it as %2F, a '\' as %5C), its resource fork, when it has bytes, as "<path>.rsrc" (as MACBIN names them); each
 * folder. A fork the file holds only part of (cut short) is a member when it is Huffman: the bytes its whole codes give
 * (list decodes it to count them; the only case where list reads coded data).
 *
 * CONTENT: the decoded forks, in the container's order.
 *
 * RECORD LAYOUT STUFFIT/1 (segrec.h, trailer magic "VGSTUF01"). HEAD: varint the number of Huffman trees, then each tree
 * as varint its length in bits and its bits (as the stream begins with them). Segments: SR_RAW (headers, gaps, forks not
 * decoded), SR_STORED (stored forks), SR_KEEP (a coded piece the encoders here do not make again: its bytes kept, its
 * decoded bytes still in the content), and three coded kinds, each a piece of one fork:
 *   K_HUFF (arg: the tree): a piece of a Huffman fork of about a megabyte: the codes of the content's bytes. Record:
 *     varint flags (1 the tree first, 2 the fork's last piece), and unless it is the first piece varint the bits of the
 *     code before it that are in its first byte and varint that code's byte; for the last piece varint the bits after
 *     its last code and those bits (padding, or a code the file cuts short).
 *   K_LZW: a piece of an LZW fork from a restart point (after a clear code) of about a megabyte. Record: varint flags (1
 *     it starts after a clear, 2 the group buffer follows), the 14 bytes of the group buffer, varint the clears and each
 *     as varint offset from the one before (from the piece's start), varint the early group ends and each as varint
 *     kind, high bits, unused bytes and those bytes (kind 2), varint the last byte's high bits.
 *   K_ARS: one Arsenic block (the first also the stream's head; the last its end, CRC and the coder's last bits).
 *     Record: varint flags (1 head, 2 last, 4 randomised, 8 transform index given, 16 the coder's state follows, 32 the
 *     end kept as bits), varint block bits, [varint low, range, f0, f1, lead bits, lead], varint carries from later
 *     blocks, [varint transform index], [last: varint CRC, varint the bits after the coder's end (or after its last
 *     symbol, flag 32) and those bits].
 *
 * SEEKING: a Huffman piece is made from its own content; an LZW piece from its restart point; an Arsenic piece from its
 * block's recorded coder state. Pieces are about a megabyte of the container (Huffman and LZW, LZW only where the
 * compressor cleared: a fork that never clears is one piece) or one Arsenic block (a block's decoded bytes, at most 2^24
 * run-coded bytes). No piece needs any other.
 *
 * Recognised: a classic magic with "rLau" at 10 and its first entry's header CRC, or StuffIt 5's text and version.
 */
#include "arcnames.h"
#include "arsenic.h"
#include "segrec.h"
#include "sithuff.h"
#include "sitlzw.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

#define WHO "stuffit"
#define SEG_TARGET (1u << 20)           /* container bytes per Huffman or LZW piece */
#define FORK_MAX (1ull << 30)           /* the largest fork decoded (coded or decoded bytes) */
#define MAX_DEPTH 64
#define MAX_TREES 65536u
#define MAX_ARS_BLOCKS 65536u
#define MAX_CLEARS (1u << 20)

enum { K_HUFF = SR_CODED, K_LZW, K_ARS, NKINDS_END };
#define NKINDS (NKINDS_END - SR_CODED)

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static unsigned be16(const unsigned char *p) { return (unsigned)p[0] << 8 | p[1]; }

static unsigned crc16arc(const unsigned char *p, size_t n)
{
    unsigned c = 0;
    for (size_t i = 0; i < n; ++i) {
        c ^= p[i];
        for (int k = 0; k < 8; ++k) c = (c & 1) ? (c >> 1) ^ 0xA001u : c >> 1;
    }
    return c;
}

/* Mac OS Roman's upper half as Unicode */
static const uint16_t ROMAN[128] = {
    0x00C4, 0x00C5, 0x00C7, 0x00C9, 0x00D1, 0x00D6, 0x00DC, 0x00E1, 0x00E0, 0x00E2, 0x00E4, 0x00E3, 0x00E5, 0x00E7, 0x00E9, 0x00E8,
    0x00EA, 0x00EB, 0x00ED, 0x00EC, 0x00EE, 0x00EF, 0x00F1, 0x00F3, 0x00F2, 0x00F4, 0x00F6, 0x00F5, 0x00FA, 0x00F9, 0x00FB, 0x00FC,
    0x2020, 0x00B0, 0x00A2, 0x00A3, 0x00A7, 0x2022, 0x00B6, 0x00DF, 0x00AE, 0x00A9, 0x2122, 0x00B4, 0x00A8, 0x2260, 0x00C6, 0x00D8,
    0x221E, 0x00B1, 0x2264, 0x2265, 0x00A5, 0x00B5, 0x2202, 0x2211, 0x220F, 0x03C0, 0x222B, 0x00AA, 0x00BA, 0x03A9, 0x00E6, 0x00F8,
    0x00BF, 0x00A1, 0x00AC, 0x221A, 0x0192, 0x2248, 0x2206, 0x00AB, 0x00BB, 0x2026, 0x00A0, 0x00C0, 0x00C3, 0x00D5, 0x0152, 0x0153,
    0x2013, 0x2014, 0x201C, 0x201D, 0x2018, 0x2019, 0x00F7, 0x25CA, 0x00FF, 0x0178, 0x2044, 0x20AC, 0x2039, 0x203A, 0xFB01, 0xFB02,
    0x2021, 0x00B7, 0x201A, 0x201E, 0x2030, 0x00C2, 0x00CA, 0x00C1, 0x00CB, 0x00C8, 0x00CD, 0x00CE, 0x00CF, 0x00CC, 0x00D3, 0x00D4,
    0xF8FF, 0x00D2, 0x00DA, 0x00DB, 0x00D9, 0x0131, 0x02C6, 0x02DC, 0x00AF, 0x02D8, 0x02D9, 0x02DA, 0x00B8, 0x02DD, 0x02DB, 0x02C7
};

/* ---- the archive's layout --------------------------------------------------------------------------------------------- */

typedef struct sfork {
    uint64_t at, n;            /* its coded bytes in the container (n: what the file holds) */
    uint64_t un;               /* its decoded length (the header's) */
    unsigned method;
    int usable;                /* decoded: a method here, not encrypted, sizes sane */
    int cut;                   /* the header's coded length runs past the file's end */
    uint64_t clen;             /* its content length */
    uint64_t c_at;             /* where it is in the content */
} sfork;

typedef struct sentry {
    uint64_t hdr_at, hdr_n;    /* its header's bytes (kept) */
    unsigned char *path;       /* UTF-8 (allocated) */
    size_t path_n;
    int is_dir;                /* a folder (no forks) */
    int marker;                /* no member (a folder's end) */
    sfork f[2];                /* the resource fork, then the data fork (the container's order) */
} sentry;

typedef struct sarc {
    int format;                /* 1 classic, 5 StuffIt 5 */
    sentry *e;
    size_t ne, cap;
    uint64_t content;          /* the content's length */
} sarc;

static void arc_free(sarc *A)
{
    for (size_t i = 0; i < A->ne; ++i) free(A->e[i].path);
    free(A->e);
    memset(A, 0, sizeof *A);
}

static sentry *arc_add(sarc *A)
{
    if (A->ne >= VG_MAX_MEMBERS) return NULL;
    if (A->ne == A->cap) {
        size_t c = A->cap ? A->cap * 2 : 16;
        sentry *q = realloc(A->e, c * sizeof *q);
        if (!q) return NULL;
        A->e = q;
        A->cap = c;
    }
    sentry *e = &A->e[A->ne++];
    memset(e, 0, sizeof *e);
    return e;
}

/* a name's bytes as one path part: Mac OS Roman as UTF-8, '/' as %2F, '\' as %5C */
static size_t name_part(const unsigned char *s, size_t n, unsigned char *o)
{
    size_t k = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned ch = s[i], u = ch < 0x80 ? ch : ROMAN[ch - 0x80];
        if (u == '/' || u == '\\') { o[k++] = '%'; o[k++] = '2' + (u == '\\' ? 3 : 0); o[k++] = u == '/' ? 'F' : 'C'; }
        else if (u < 0x80) o[k++] = (unsigned char)u;
        else if (u < 0x800) { o[k++] = (unsigned char)(0xC0 | u >> 6); o[k++] = (unsigned char)(0x80 | (u & 63)); }
        else { o[k++] = (unsigned char)(0xE0 | u >> 12); o[k++] = (unsigned char)(0x80 | ((u >> 6) & 63)); o[k++] = (unsigned char)(0x80 | (u & 63)); }
    }
    return k;
}

/* the folders' path parts, joined, and a last part */
typedef struct pstack { unsigned char *p; size_t n, cap; size_t mark[MAX_DEPTH + 1]; int depth; } pstack;

static int ps_push(pstack *P, const unsigned char *name, size_t nn)
{
    if (P->depth >= MAX_DEPTH) return -1;
    size_t need = P->n + 1 + nn * 3;
    if (need > VG_MAX_PATH) return -1;
    if (need > P->cap) {
        size_t c = P->cap ? P->cap : 256;
        while (c < need) c *= 2;
        unsigned char *q = realloc(P->p, c);
        if (!q) return -1;
        P->p = q;
        P->cap = c;
    }
    P->mark[P->depth++] = P->n;
    if (P->n) P->p[P->n++] = '/';
    P->n += name_part(name, nn, P->p + P->n);
    return 0;
}

static void ps_pop(pstack *P) { if (P->depth > 0) P->n = P->mark[--P->depth]; }

static int set_path(sentry *e, const pstack *P)
{
    e->path = malloc(P->n ? P->n : 1);
    if (!e->path) return -1;
    if (P->n) memcpy(e->path, P->p, P->n);
    e->path_n = P->n;
    return 0;
}

static int method_known(unsigned m) { return m == 0 || m == 2 || m == 3 || m == 15; }

/* reads a Huffman fork's tree (the start of its bytes) */
static int read_tree(const vg_reader *c, const sfork *f, sithuff_tree *t, size_t *bits)
{
    unsigned char buf[(SITHUFF_MAX_TREE_BITS + 7) / 8 + 1];
    size_t k = f->n < sizeof buf ? (size_t)f->n : sizeof buf;
    if (sr_rd(c, f->at, buf, k) != VG_OK) return -1;
    return sithuff_tree_read(buf, k, t, bits);
}

/* a cut Huffman fork's whole codes (streamed: at most `un`) */
static int count_cut_huff(const vg_reader *c, const sfork *f, uint64_t *count)
{
    unsigned char *buf = malloc(f->n ? (size_t)f->n : 1);
    uint8_t *out = malloc(f->un ? (size_t)f->un : 1);
    if (!buf || !out) { free(buf); free(out); return -1; }
    int rc = -1;
    sithuff_tree t;
    size_t tb, k;
    uint64_t eb;
    if (sr_rd(c, f->at, buf, (size_t)f->n) == VG_OK && sithuff_tree_read(buf, (size_t)f->n, &t, &tb) == 0 &&
        sithuff_decode(&t, buf, (size_t)f->n, tb, out, (size_t)f->un, &k, &eb) == 0) {
        *count = k;
        rc = 0;
    }
    free(buf); free(out);
    return rc;
}

/* sets a fork's place and whether it is decoded */
static void fork_set(const vg_reader *c, sfork *f, uint64_t at, uint64_t hdr_n, uint64_t un, unsigned method, int encrypted)
{
    f->at = at;
    f->un = un;
    f->method = method;
    f->n = hdr_n;
    if (at >= c->size) f->n = 0, f->cut = hdr_n > 0;
    else if (hdr_n > c->size - at) { f->n = c->size - at; f->cut = 1; }
    f->usable = 0;
    if (encrypted || !method_known(method) || hdr_n > FORK_MAX || un > FORK_MAX) return;
    if (hdr_n == 0) { f->usable = un == 0; f->clen = 0; return; }
    if (method == 0) { if (!f->cut && un == hdr_n) { f->usable = 1; f->clen = un; } return; }
    if (f->cut) {
        if (method != 3) return;
        sithuff_tree t;
        size_t tb;
        uint64_t k;
        if (read_tree(c, f, &t, &tb) == 0 && count_cut_huff(c, f, &k) == 0) { f->usable = 1; f->clen = k; }
        return;
    }
    if (method == 3) {
        sithuff_tree t;
        size_t tb;
        if (read_tree(c, f, &t, &tb) != 0) return;
    }
    f->usable = 1;
    f->clen = un;
}

static const unsigned char CLASSIC_MAGIC[][4] = {
    { 'S', 'I', 'T', '!' }, { 'S', 'T', '4', '6' }, { 'S', 'T', '5', '0' }, { 'S', 'T', '6', '0' }, { 'S', 'T', '6', '5' },
    { 'S', 'T', 'i', 'n' }, { 'S', 'T', 'i', '2' }, { 'S', 'T', 'i', '3' }, { 'S', 'T', 'i', '4' }
};

static int is_classic(const unsigned char *h)
{
    if (memcmp(h + 10, "rLau", 4) != 0) return 0;
    for (size_t i = 0; i < sizeof CLASSIC_MAGIC / sizeof CLASSIC_MAGIC[0]; ++i) if (!memcmp(h, CLASSIC_MAGIC[i], 4)) return 1;
    return 0;
}

static const char SIT5_TEXT[] = "StuffIt (c)1997-";

static int parse_classic(const vg_reader *c, sarc *A, int listing)
{
    unsigned char h[112];
    if (sr_rd(c, 0, h, 22) != VG_OK || !is_classic(h)) return -1;
    uint64_t arclen = be32(h + 6), end = c->size;
    if (arclen >= 22 && arclen < end) end = arclen;
    uint64_t pos = 22;
    pstack P = { 0 };
    int rc = 0;
    while (pos + 112 <= end) {
        if (sr_rd(c, pos, h, 112) != VG_OK) { rc = -1; break; }
        if (crc16arc(h, 110) != be16(h + 110)) break;   /* not an entry: the rest is kept as it is */
        unsigned rm = h[0], dm = h[1], nl = h[2] > 63 ? 63 : h[2];
        sentry *e = arc_add(A);
        if (!e) { rc = -1; break; }
        e->hdr_at = pos;
        e->hdr_n = 112;
        if (rm == 32 || dm == 32) {
            if (ps_push(&P, h + 3, nl) || set_path(e, &P)) { rc = -1; break; }
            e->is_dir = 1;
            pos += 112;
            continue;
        }
        if (rm == 33 || dm == 33) {
            e->marker = 1;
            ps_pop(&P);
            pos += 112;
            continue;
        }
        if (rm > 33 || dm > 33) { --A->ne; break; }
        uint64_t rl = be32(h + 84), dl = be32(h + 88), rcn = be32(h + 92), dcn = be32(h + 96);
        if (ps_push(&P, h + 3, nl) || set_path(e, &P)) { rc = -1; break; }
        ps_pop(&P);
        (void)listing;
        fork_set(c, &e->f[0], pos + 112, rcn, rl, rm & 15, (rm & 16) != 0);
        fork_set(c, &e->f[1], pos + 112 + rcn, dcn, dl, dm & 15, (dm & 16) != 0);
        pos += 112 + rcn + dcn;
        if (pos > end) break;
    }
    free(P.p);
    return rc;
}

/* StuffIt 5: entries walked folder by folder */
static int parse_sit5(const vg_reader *c, sarc *A)
{
    unsigned char h[100];
    if (c->size < 100 || sr_rd(c, 0, h, 100) != VG_OK || memcmp(h, SIT5_TEXT, sizeof SIT5_TEXT - 1) || h[82] != 5) return -1;
    struct { uint64_t pos, left; } st[MAX_DEPTH + 1];
    int sp = 0;
    st[0].pos = be32(h + 94);
    st[0].left = be16(h + 92);
    pstack P = { 0 };
    uint64_t visited = 0;
    int rc = 0;
    unsigned char *eh = malloc(65536 + 64);
    if (!eh) return -1;
    while (sp >= 0 && rc == 0) {
        if (st[sp].left == 0 || st[sp].pos == 0 || st[sp].pos == 0xFFFFFFFFu) {
            if (sp > 0) ps_pop(&P);
            --sp;
            continue;
        }
        uint64_t p = st[sp].pos;
        --st[sp].left;
        if (++visited > VG_MAX_MEMBERS || p + 48 > c->size || sr_rd(c, p, eh, 48) != VG_OK || be32(eh) != 0xA5A5A5A5u) { rc = -1; break; }
        unsigned hs = be16(eh + 6), flags = eh[9], nl = be16(eh + 30);
        if (hs < 48 || p + hs > c->size || sr_rd(c, p, eh, hs) != VG_OK) { rc = -1; break; }
        st[sp].pos = be32(eh + 22);
        sentry *e = arc_add(A);
        if (!e) { rc = -1; break; }
        e->hdr_at = p;
        if (flags & 0x40) {
            uint64_t first = be32(eh + 34);
            e->hdr_n = hs;
            if (first == 0xFFFFFFFFu) { e->marker = 1; continue; }   /* a folder chain's end */
            if (48 + (uint64_t)nl > hs || ps_push(&P, eh + 48, nl) || set_path(e, &P)) { rc = -1; break; }
            e->is_dir = 1;
            if (sp >= MAX_DEPTH) { rc = -1; break; }
            ++sp;
            st[sp].pos = first;
            st[sp].left = be16(eh + 46);
            continue;
        }
        unsigned pl = eh[47];
        if (48 + (uint64_t)pl + nl > hs) { rc = -1; break; }
        uint64_t dl = be32(eh + 34), dcn = be32(eh + 38);
        unsigned dm = eh[46];
        unsigned char p2[36 + 14];
        if (p + hs + 36 > c->size || sr_rd(c, p + hs, p2, 36) != VG_OK) { rc = -1; break; }
        unsigned f2 = be16(p2);
        uint64_t q = p + hs + 36, rl = 0, rcn = 0;
        unsigned rm = 0;
        if (f2 & 1) {
            if (q + 14 > c->size || sr_rd(c, q, p2 + 36, 14) != VG_OK) { rc = -1; break; }
            rl = be32(p2 + 36);
            rcn = be32(p2 + 40);
            rm = p2[48];
            q += 14 + p2[49];
        }
        if (ps_push(&P, eh + 48 + pl, nl) || set_path(e, &P)) { rc = -1; break; }
        ps_pop(&P);
        e->hdr_n = q - p;
        int enc = (flags & 0x20) != 0;
        fork_set(c, &e->f[0], q, rcn, rl, rm, enc);
        fork_set(c, &e->f[1], q + rcn, dcn, dl, dm, enc);
    }
    free(eh);
    free(P.p);
    return rc;
}

static int cmp_entry(const void *a, const void *b)
{
    const sentry *x = a, *y = b;
    return x->hdr_at < y->hdr_at ? -1 : x->hdr_at > y->hdr_at;
}

/* the archive's entries in the container's order, every piece after the one before it; content offsets set */
static int arc_open(const vg_reader *c, sarc *A, char *err, size_t errlen)
{
    memset(A, 0, sizeof *A);
    unsigned char h[22];
    int rc = -1;
    if (c->size >= 22 && sr_rd(c, 0, h, 22) == VG_OK && is_classic(h)) { A->format = 1; rc = parse_classic(c, A, 0); }
    else if (c->size >= 100) { A->format = 5; rc = parse_sit5(c, A); }
    if (rc) { arc_free(A); sr_seterr(err, errlen, WHO ": not a StuffIt archive, or its entries do not read"); return VG_ERR; }
    if (A->format == 5) qsort(A->e, A->ne, sizeof *A->e, cmp_entry);
    uint64_t end = A->format == 5 ? 100 : 22, cat = 0;
    for (size_t i = 0; i < A->ne; ++i) {
        sentry *e = &A->e[i];
        if (e->hdr_at < end) { arc_free(A); sr_seterr(err, errlen, WHO ": entries overlap"); return VG_ERR; }
        end = e->hdr_at + e->hdr_n;
        for (int k = 0; k < 2; ++k) {
            sfork *f = &e->f[k];
            if (e->is_dir || e->marker) { memset(f, 0, sizeof *f); continue; }
            if (f->n && f->at < end) { arc_free(A); sr_seterr(err, errlen, WHO ": entries overlap"); return VG_ERR; }
            if (f->n) end = f->at + f->n;
            if (f->usable) { f->c_at = cat; cat += f->clen; }
        }
    }
    A->content = cat;
    return VG_OK;
}

static int st_recognise(const vg_reader *c)
{
    unsigned char h[112];
    if (c->size >= 22 + 112 && sr_rd(c, 0, h, 22) == VG_OK && is_classic(h)) {
        if (sr_rd(c, 22, h, 112) != VG_OK) return 0;
        return crc16arc(h, 110) == be16(h + 110);
    }
    if (c->size >= 100 && sr_rd(c, 0, h, 100) == VG_OK && !memcmp(h, SIT5_TEXT, sizeof SIT5_TEXT - 1) && h[82] == 5)
        return 1;
    return 0;
}

static int st_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    sarc A;
    if (arc_open(c, &A, err, errlen) != VG_OK) return VG_ERR;
    vgarc_entry *v = calloc(A.ne * 2 + 1, sizeof *v);
    unsigned char **names = calloc(A.ne + 1, sizeof *names);
    if (!v || !names) { free(v); free(names); arc_free(&A); sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    size_t nv = 0, nn = 0;
    int rc = VG_OK;
    for (size_t i = 0; i < A.ne && rc == VG_OK; ++i) {
        sentry *e = &A.e[i];
        if (e->marker) continue;
        if (e->is_dir) {
            v[nv].name = e->path; v[nv].name_n = e->path_n; v[nv].kind = VG_DIR; ++nv;
            continue;
        }
        if (e->f[1].usable) { v[nv].name = e->path; v[nv].name_n = e->path_n; v[nv].at = e->f[1].c_at; v[nv].n = e->f[1].clen; ++nv; }
        if (e->f[0].usable && e->f[0].clen) {
            unsigned char *r = malloc(e->path_n + 5);
            if (!r) { rc = VG_ERR; sr_seterr(err, errlen, WHO ": out of memory"); break; }
            memcpy(r, e->path, e->path_n);
            memcpy(r + e->path_n, ".rsrc", 5);
            names[nn++] = r;
            v[nv].name = r; v[nv].name_n = e->path_n + 5; v[nv].at = e->f[0].c_at; v[nv].n = e->f[0].clen; ++nv;
        }
    }
    if (rc == VG_OK) rc = vgarc_emit(v, nv, 0, VG_IN_CONTENT, WHO, fn, user, err, errlen);
    for (size_t i = 0; i < nn; ++i) free(names[i]);
    free(names); free(v);
    arc_free(&A);
    return rc;
}

/* ---- records ---------------------------------------------------------------------------------------------------------- */

typedef struct rbuf { unsigned char *p; size_t n, cap; int bad; } rbuf;

static void rb_put(rbuf *r, const void *d, size_t n)
{
    if (r->bad) return;
    if (r->n + n > r->cap) {
        size_t c = r->cap ? r->cap : 64;
        while (c < r->n + n) c *= 2;
        unsigned char *q = realloc(r->p, c);
        if (!q) { r->bad = 1; return; }
        r->p = q;
        r->cap = c;
    }
    memcpy(r->p + r->n, d, n);
    r->n += n;
}

static void rb_v(rbuf *r, uint64_t v)
{
    unsigned char t[10];
    rb_put(r, t, sr_put_v(t, v));
}

/* reading a record */
typedef struct rrd { const unsigned char *p; size_t n, i; int bad; } rrd;

static uint64_t rd_v(rrd *r)
{
    uint64_t v = 0;
    if (r->bad || sr_get_v(r->p, r->n, &r->i, &v)) { r->bad = 1; return 0; }
    return v;
}

static const unsigned char *rd_bytes(rrd *r, size_t k)
{
    if (r->bad || k > r->n - r->i) { r->bad = 1; return NULL; }
    const unsigned char *q = r->p + r->i;
    r->i += k;
    return q;
}

/* ---- the generators --------------------------------------------------------------------------------------------------- */

typedef struct gstate { sithuff_tree *trees; size_t ntrees; } gstate;

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    gstate *g = calloc(1, sizeof *g);
    if (!g) { sr_seterr(err, errlen, WHO ": out of memory"); return NULL; }
    rrd r = { head, head_n, 0, 0 };
    uint64_t nt = head_n ? rd_v(&r) : 0;
    if (r.bad || nt > MAX_TREES) { free(g); sr_seterr(err, errlen, WHO ": the record's head does not read"); return NULL; }
    g->trees = calloc(nt ? (size_t)nt : 1, sizeof *g->trees);
    if (!g->trees) { free(g); sr_seterr(err, errlen, WHO ": out of memory"); return NULL; }
    for (uint64_t i = 0; i < nt; ++i) {
        uint64_t bits = rd_v(&r);
        if (bits == 0 || bits > SITHUFF_MAX_TREE_BITS) r.bad = 1;
        const unsigned char *b = rd_bytes(&r, (size_t)((bits + 7) / 8));
        size_t got;
        if (r.bad || sithuff_tree_read(b, (size_t)((bits + 7) / 8), &g->trees[i], &got) || got != bits) {
            free(g->trees); free(g);
            sr_seterr(err, errlen, WHO ": the record's head holds a tree that does not read");
            return NULL;
        }
    }
    if (r.i != head_n) { free(g->trees); free(g); sr_seterr(err, errlen, WHO ": the record's head does not read"); return NULL; }
    g->ntrees = (size_t)nt;
    return g;
}

static void g_free(void *s)
{
    gstate *g = s;
    if (!g) return;
    free(g->trees);
    free(g);
}

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_HUFF && s->arg != 0) { sr_seterr(err, errlen, WHO ": a segment's argument is out of place"); return VG_ERR; }
    return VG_OK;
}

/* the bits of v (nbits, highest first) appended at bit `at` of out (cap bytes); -1 when they do not fit */
static int put_bits(uint8_t *out, size_t cap, uint64_t *at, const unsigned char *bytes, uint64_t nbits)
{
    for (uint64_t i = 0; i < nbits; ++i) {
        uint64_t p = *at;
        if (p >> 3 >= cap) return -1;
        if ((p & 7) == 0) out[p >> 3] = 0;
        if (bytes[i >> 3] >> (7 - (i & 7)) & 1) out[p >> 3] |= (uint8_t)(0x80u >> (p & 7));
        ++*at;
    }
    return 0;
}

static int gen_huff(gstate *g, const sr_seg *s, const unsigned char *content, const unsigned char *rec, unsigned char *out,
                    char *err, size_t errlen)
{
    if (s->arg >= g->ntrees) { sr_seterr(err, errlen, WHO ": a Huffman piece names a tree the head does not have"); return VG_ERR; }
    const sithuff_tree *t = &g->trees[s->arg];
    rrd r = { rec, (size_t)s->r_n, 0, 0 };
    uint64_t flags = rd_v(&r), lead_n = 0, prev = 0, tail_n = 0;
    const unsigned char *tail = NULL;
    if (!(flags & 1)) { lead_n = rd_v(&r); prev = rd_v(&r); }
    if (flags & 2) { tail_n = rd_v(&r); tail = rd_bytes(&r, (size_t)((tail_n + 7) / 8)); }
    if (r.bad || r.i != r.n || flags > 3 || prev > 255 || (lead_n && (!t->leaf[prev] || lead_n > t->len[prev]))) {
        sr_seterr(err, errlen, WHO ": a Huffman piece's record does not read");
        return VG_ERR;
    }
    sithuff_bw w = { out, (size_t)s->n, 0, 0 };
    if (flags & 1) sithuff_put_tree(&w, t);
    if (lead_n) sithuff_bw_put(&w, t->code[prev] & (((uint64_t)1 << lead_n) - 1), (unsigned)lead_n);
    if (sithuff_put_codes(&w, t, content, (size_t)s->c_n)) { sr_seterr(err, errlen, WHO ": a byte the Huffman tree does not code"); return VG_ERR; }
    if (flags & 2) {
        if (w.overflow) { sr_seterr(err, errlen, WHO ": a Huffman piece is longer than its bytes"); return VG_ERR; }
        uint64_t at = w.bits;
        if (put_bits(out, (size_t)s->n, &at, tail, tail_n) || at != s->n * 8) {
            sr_seterr(err, errlen, WHO ": a Huffman piece's length does not match its bytes");
            return VG_ERR;
        }
    } else if (!w.overflow && w.bits != s->n * 8) {
        sr_seterr(err, errlen, WHO ": a Huffman piece is shorter than its bytes");
        return VG_ERR;
    }
    return VG_OK;
}

static int gen_lzw(const sr_seg *s, const unsigned char *content, const unsigned char *rec, unsigned char *out, char *err,
                   size_t errlen)
{
    rrd r = { rec, (size_t)s->r_n, 0, 0 };
    uint64_t flags = rd_v(&r);
    const unsigned char *stale = (flags & 2) ? rd_bytes(&r, 14) : NULL;
    uint64_t ncl = rd_v(&r);
    int rc = VG_ERR;
    uint64_t *cl = NULL;
    sitlzw_pad *pads = NULL;
    if (r.bad || flags > 3 || ncl > MAX_CLEARS || ncl > s->c_n) goto bad;
    cl = malloc((ncl ? (size_t)ncl : 1) * sizeof *cl);
    if (!cl) goto oom;
    uint64_t at = 0;
    for (uint64_t i = 0; i < ncl; ++i) { at += rd_v(&r); cl[i] = at; }
    uint64_t np = rd_v(&r);
    if (r.bad || np > s->n) goto bad;
    pads = calloc(np ? (size_t)np : 1, sizeof *pads);
    if (!pads) goto oom;
    for (uint64_t i = 0; i < np; ++i) {
        uint64_t kind = rd_v(&r), hi = rd_v(&r), n = rd_v(&r);
        if (r.bad || kind > 2 || hi > 255 || n > 14) goto bad;
        pads[i].kind = (uint8_t)kind; pads[i].hi = (uint8_t)hi; pads[i].n = (uint8_t)n;
        if (kind == SITLZW_PAD_BYTES) {
            const unsigned char *b = rd_bytes(&r, (size_t)n);
            if (!b) goto bad;
            memcpy(pads[i].bytes, b, (size_t)n);
        }
    }
    uint64_t lastbits = rd_v(&r);
    if (r.bad || r.i != r.n || lastbits > 255) goto bad;
    sitlzw_piece pc = { cl, (size_t)ncl, pads, (size_t)np, (uint8_t)lastbits, (int)(flags & 1), stale };
    size_t k = sitlzw_encode(content, (size_t)s->c_n, &pc, out, (size_t)s->n);
    if (k != s->n) { sr_seterr(err, errlen, WHO ": an LZW piece does not come out at its length"); goto done; }
    rc = VG_OK;
    goto done;
oom:
    sr_seterr(err, errlen, WHO ": out of memory");
    goto done;
bad:
    sr_seterr(err, errlen, WHO ": an LZW piece's record does not read");
done:
    free(cl); free(pads);
    return rc;
}

/* adds v at the end of the big-endian number out[0, n) */
static void add_at_end(unsigned char *out, uint64_t n, uint64_t v)
{
    for (uint64_t k = n; k-- > 0 && v;) {
        uint64_t x = out[k] + (v & 0xFF);
        out[k] = (unsigned char)x;
        v = (v >> 8) + (x >> 8);
    }
}

static int gen_ars(const sr_seg *s, const unsigned char *content, const unsigned char *rec, unsigned char *out, char *err,
                   size_t errlen)
{
    rrd r = { rec, (size_t)s->r_n, 0, 0 };
    uint64_t flags = rd_v(&r), bb = rd_v(&r);
    arsenic_state st = { 0, 0, 0, 0 };
    uint64_t lead_n = 0, lead = 0;
    if (flags & 16) {
        uint64_t lo = rd_v(&r), ra = rd_v(&r), f0 = rd_v(&r), f1 = rd_v(&r);
        lead_n = rd_v(&r); lead = rd_v(&r);
        if (lo > UINT32_MAX || ra > UINT32_MAX || f0 > 0xFFFF || f1 > 0xFFFF || lead_n > 7 || lead > 255) r.bad = 1;
        st.low = (uint32_t)lo; st.range = (uint32_t)ra; st.f0 = (uint16_t)f0; st.f1 = (uint16_t)f1;
    }
    uint64_t carries = rd_v(&r), primary = (flags & 8) ? rd_v(&r) : ARSENIC_ROW, crc = 0, tail_n = 0;
    const unsigned char *tail = NULL;
    if (flags & 2) { crc = rd_v(&r); tail_n = rd_v(&r); tail = rd_bytes(&r, (size_t)((tail_n + 7) / 8)); }
    if (r.bad || r.i != r.n || flags > 63 || bb < 9 || bb > 24 || primary > UINT32_MAX || crc > UINT32_MAX ||
        ((flags & 16) != 0) == ((flags & 1) != 0) || tail_n > s->n * 8 + 64) {
        sr_seterr(err, errlen, WHO ": an Arsenic piece's record does not read");
        return VG_ERR;
    }
    size_t cap = (size_t)s->n + 16;
    uint8_t *buf = malloc(cap);
    if (!buf) { sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    arsenic_enc *e = arsenic_enc_new(buf, cap, (flags & 16) ? &st : NULL, (uint32_t)lead, (unsigned)lead_n);
    int rc = e ? 0 : -1;
    if (!rc && (flags & 1)) rc = arsenic_enc_head(e, (unsigned)bb, 0);
    if (!rc) rc = arsenic_enc_block(e, (unsigned)bb, content, (size_t)s->c_n, (flags & 4) != 0, (uint32_t)primary,
                                    (flags & 2) != 0, (uint32_t)crc);
    uint64_t bits = 0;
    if (!rc && (flags & 2)) {
        if (!(flags & 32)) rc = arsenic_enc_flush(e);
        bits = rc ? 0 : arsenic_enc_bits(e);
        if (!rc && put_bits(buf, cap, &bits, tail, tail_n)) rc = -1;
        if (!rc && bits != s->n * 8) rc = -1;
    } else if (!rc) {
        bits = arsenic_enc_bits(e);
        if (bits < s->n * 8) rc = -1;
    }
    arsenic_enc_free(e);
    if (rc) { free(buf); sr_seterr(err, errlen, WHO ": an Arsenic piece does not come out at its length"); return VG_ERR; }
    memcpy(out, buf, (size_t)s->n);
    free(buf);
    add_at_end(out, s->n, carries);
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    switch (s->kind) {
    case K_HUFF: return gen_huff(state, s, content, rec, out, err, errlen);
    case K_LZW: return gen_lzw(s, content, rec, out, err, errlen);
    case K_ARS: return gen_ars(s, content, rec, out, err, errlen);
    }
    sr_seterr(err, errlen, WHO ": a segment of a kind this version does not make");
    return VG_ERR;
}

static const sr_plugin SP = { WHO, { 'V', 'G', 'S', 'T', 'U', 'F', '0', '1' }, NKINDS, gen, g_new, g_free, g_check };

/* ---- decode ------------------------------------------------------------------------------------------------------------ */

typedef struct dctx {
    sr_build *b;
    const vg_reader *c;
    uint64_t at;               /* container bytes covered */
    uint64_t kept;             /* coded pieces kept (fallbacks) */
    char *err;
    size_t errlen;
} dctx;

static int raw_to(dctx *d, uint64_t to)
{
    if (to <= d->at) return VG_OK;
    int rc = sr_raw(d->b, d->c, d->at, to - d->at, d->err, d->errlen);
    d->at = to;
    return rc;
}

/* a coded piece: put when it checks, else kept */
static int put_piece(dctx *d, uint32_t kind, uint32_t arg, const unsigned char *orig, uint64_t n, const unsigned char *content,
                     uint64_t c_n, const rbuf *rec)
{
    if (rec->bad) { sr_seterr(d->err, d->errlen, WHO ": out of memory"); return VG_ERR; }
    int r = sr_check(d->b, sr_build_count(d->b), kind, arg, orig, n, content, c_n, rec->p, rec->n, d->err, d->errlen);
    int rc;
    if (r < 0) rc = VG_ERR;
    else if (r) rc = sr_put(d->b, kind, arg, n, content, c_n, rec->p, rec->n, d->err, d->errlen);
    else { rc = sr_keep(d->b, orig, n, content, c_n, d->err, d->errlen); ++d->kept; }
    d->at += n;
    return rc;
}

/* a fork kept whole (in pieces of at most SR_MAX_SEG) with its decoded bytes */
static int keep_fork(dctx *d, const unsigned char *orig, uint64_t n, const unsigned char *dec, uint64_t dn)
{
    uint64_t big = n > dn ? n : dn, k = big / SR_MAX_SEG + 1;
    for (uint64_t i = 0; i < k; ++i) {
        uint64_t a = n * i / k, b2 = n * (i + 1) / k, ca = dn * i / k, cb = dn * (i + 1) / k;
        if (sr_keep(d->b, orig + a, b2 - a, dec + ca, cb - ca, d->err, d->errlen) != VG_OK) return VG_ERR;
    }
    ++d->kept;
    d->at += n;
    return VG_OK;
}

static int huff_fork(dctx *d, const unsigned char *src, const sfork *f, uint8_t *out, uint32_t tree_index, const sithuff_tree *t,
                     size_t tb)
{
    uint64_t n = f->n, total = 0, pos = tb, s = 0;
    unsigned prev = 0, lead_n = 0;
    int first = 1;
    size_t got;
    uint64_t eb;
    if (sithuff_decode(t, src, (size_t)n, tb, out, (size_t)f->clen, &got, &eb) || got != f->clen) {
        sr_seterr(d->err, d->errlen, WHO ": a Huffman fork does not decode");
        return VG_ERR;
    }
    while (s < n) {
        uint64_t e = s + SEG_TARGET < n ? s + SEG_TARGET : n, k = 0;
        int last = e == n;
        if (!last) {
            sithuff_decode_to(t, src, (size_t)n, pos, e * 8, out + total, (size_t)(f->clen - total), &got, &eb);
            k = got;
            if (total + k == f->clen) last = 1, e = n;
        }
        if (last) { k = f->clen - total; eb = 0; sithuff_decode(t, src, (size_t)n, pos, out + total, (size_t)k, &got, &eb); }
        if (k > SR_MAX_SEG || e - s > SR_MAX_SEG) return keep_fork(d, src + s, n - s, out + total, f->clen - total);
        rbuf rec = { 0 };
        rb_v(&rec, (first ? 1u : 0u) | (last ? 2u : 0u));
        if (!first) { rb_v(&rec, lead_n); rb_v(&rec, prev); }
        if (last) {
            uint64_t tn = n * 8 - eb;
            rb_v(&rec, tn);
            unsigned char *tb2 = calloc((size_t)((tn + 7) / 8) + 1, 1);
            if (!tb2) { free(rec.p); sr_seterr(d->err, d->errlen, WHO ": out of memory"); return VG_ERR; }
            for (uint64_t i = 0; i < tn; ++i)
                if (src[(eb + i) >> 3] >> (7 - ((eb + i) & 7)) & 1) tb2[i >> 3] |= (uint8_t)(0x80u >> (i & 7));
            rb_put(&rec, tb2, (size_t)((tn + 7) / 8));
            free(tb2);
        }
        int rc = put_piece(d, K_HUFF, tree_index, src + s, e - s, out + total, k, &rec);
        free(rec.p);
        if (rc != VG_OK) return rc;
        if (k) prev = out[total + k - 1];
        lead_n = last ? 0 : (unsigned)(eb - e * 8);
        total += k;
        pos = eb;
        s = e;
        first = 0;
    }
    return VG_OK;
}

static int lzw_fork(dctx *d, const unsigned char *src, const sfork *f, uint8_t *out)
{
    size_t maxc = (size_t)(f->n / 9 + 2) < MAX_CLEARS ? (size_t)(f->n / 9 + 2) : MAX_CLEARS;
    size_t maxp = (size_t)(f->n / 9 + 8);
    sitlzw_info in;
    memset(&in, 0, sizeof in);
    in.clears = malloc(maxc * sizeof *in.clears);
    in.clear_src = malloc(maxc * sizeof *in.clear_src);
    in.clear_pad = malloc(maxc * sizeof *in.clear_pad);
    in.clear_stale = malloc(maxc * sizeof *in.clear_stale);
    in.pads = malloc(maxp * sizeof *in.pads);
    in.maxclears = maxc;
    in.maxpads = maxp;
    int rc = VG_ERR;
    size_t got;
    if (!in.clears || !in.clear_src || !in.clear_pad || !in.clear_stale || !in.pads) { sr_seterr(d->err, d->errlen, WHO ": out of memory"); goto done; }
    if (sitlzw_decode(src, (size_t)f->n, out, (size_t)f->un, &got, &in) || got != f->un) {
        sr_seterr(d->err, d->errlen, WHO ": an LZW fork does not decode");
        goto done;
    }
    if (in.used != f->n) { rc = keep_fork(d, src, f->n, out, f->un); goto done; }   /* bytes after the codes */
    /* pieces from restart point to restart point, about SEG_TARGET of the container each */
    size_t ci = 0;            /* clears before the piece */
    uint64_t s = 0, cs = 0;   /* its stream and decoded starts */
    while (s < f->n) {
        size_t cj = ci;
        while (cj < in.nclears && in.clear_src[cj] - s < SEG_TARGET) ++cj;
        int last = cj >= in.nclears;
        if (!last) ++cj;                           /* the piece ends at the first restart point far enough on */
        if (!last && in.clear_src[cj - 1] >= f->n) { last = 1; cj = in.nclears; }
        uint64_t e = last ? f->n : in.clear_src[cj - 1], ce = last ? f->un : in.clears[cj - 1];
        size_t cl_end = last ? in.nclears : cj;    /* the clears inside (the last one at its end when not last) */
        size_t p0 = ci ? in.clear_pad[ci - 1] : 0, p1 = last ? in.npads : in.clear_pad[cj - 1];
        if (e - s > SR_MAX_SEG || ce - cs > SR_MAX_SEG) { rc = keep_fork(d, src + s, f->n - s, out + cs, f->un - cs); goto done; }
        rbuf rec = { 0 };
        rb_v(&rec, (ci ? 1u : 0u) | (ci ? 2u : 0u));
        if (ci) rb_put(&rec, in.clear_stale[ci - 1], 14);
        rb_v(&rec, cl_end - ci);
        uint64_t prevc = cs;
        for (size_t k = ci; k < cl_end; ++k) { rb_v(&rec, in.clears[k] - prevc); prevc = in.clears[k]; }
        rb_v(&rec, p1 - p0);
        for (size_t k = p0; k < p1; ++k) {
            rb_v(&rec, in.pads[k].kind); rb_v(&rec, in.pads[k].hi); rb_v(&rec, in.pads[k].n);
            if (in.pads[k].kind == SITLZW_PAD_BYTES) rb_put(&rec, in.pads[k].bytes, in.pads[k].n);
        }
        rb_v(&rec, last ? in.lastbits : 0);
        int r2 = put_piece(d, K_LZW, 0, src + s, e - s, out + cs, ce - cs, &rec);
        free(rec.p);
        if (r2 != VG_OK) goto done;
        s = e; cs = ce; ci = cj;
        if (last) break;
    }
    rc = VG_OK;
done:
    free(in.clears); free(in.clear_src); free(in.clear_pad); free(in.clear_stale); free(in.pads);
    return rc;
}

static int ars_fork(dctx *d, const unsigned char *src, const sfork *f, uint8_t *out)
{
    size_t maxb = (size_t)(f->n * 8 / 16 + 2) < MAX_ARS_BLOCKS ? (size_t)(f->n * 8 / 16 + 2) : MAX_ARS_BLOCKS;
    arsenic_info in;
    memset(&in, 0, sizeof in);
    in.blocks = malloc(maxb * sizeof *in.blocks);
    in.maxblocks = maxb;
    if (!in.blocks) { sr_seterr(d->err, d->errlen, WHO ": out of memory"); return VG_ERR; }
    size_t got;
    int rc = VG_ERR;
    if (arsenic_decode(src, (size_t)f->n, out, (size_t)f->un, &got, &in) || got != f->un) {
        sr_seterr(d->err, d->errlen, WHO ": an Arsenic fork does not decode");
        goto done;
    }
    if (in.nblocks == 0 || !in.model_holds || in.databits + 26 > f->n * 8) { rc = keep_fork(d, src, f->n, out, f->un); goto done; }
    uint64_t cs = 0;
    for (size_t j = 0; j < in.nblocks; ++j) {
        const arsenic_block *B = &in.blocks[j];
        int last = j + 1 == in.nblocks;
        uint64_t s = j ? B->bit >> 3 : 0, e = last ? f->n : in.blocks[j + 1].bit >> 3;
        if (e - s > SR_MAX_SEG || B->dlen > SR_MAX_SEG || e < s || (!last && e - s < 8)) {
            rc = keep_fork(d, src + s, f->n - s, out + cs, f->un - cs);
            goto done;
        }
        rbuf rec = { 0 };
        int end_bits = 0;
        if (last) {
            /* the coder's end: its 26 bits of low, or kept as bits */
            uint64_t low = in.end.low, v = 0;
            for (unsigned i = 0; i < 26; ++i) {
                uint64_t p = in.databits + i;
                v = v << 1 | (uint64_t)(src[p >> 3] >> (7 - (p & 7)) & 1);
            }
            end_bits = v != low;
        }
        rb_v(&rec, (j == 0 ? 1u : 0u) | (last ? 2u : 0u) | (B->rnd ? 4u : 0u) | (j ? 16u : 0u) | (end_bits ? 32u : 0u));
        rb_v(&rec, in.blockbits);
        if (j) {
            rb_v(&rec, B->st.low); rb_v(&rec, B->st.range); rb_v(&rec, B->st.f0); rb_v(&rec, B->st.f1);
            rb_v(&rec, B->bit & 7); rb_v(&rec, B->lead);
        }
        uint64_t carries = 0;
        if (!last) {
            const arsenic_block *N = &in.blocks[j + 1];
            uint64_t lb = N->bit >> 3, fin = 0, pre = 0;
            for (int i = 0; i < 8; ++i) {
                uint64_t p = lb - 8 + (uint64_t)i;
                fin = fin << 8 | (lb >= 8 - (uint64_t)i ? src[p] : 0);
                pre = pre << 8 | N->pre[i];
            }
            carries = fin - pre;
        }
        rb_v(&rec, carries);
        if (last) {
            uint64_t from = end_bits ? in.databits : in.databits + 26, tn = f->n * 8 - from;
            rb_v(&rec, in.crc);
            rb_v(&rec, tn);
            unsigned char *tb2 = calloc((size_t)((tn + 7) / 8) + 1, 1);
            if (!tb2) { free(rec.p); sr_seterr(d->err, d->errlen, WHO ": out of memory"); goto done; }
            for (uint64_t i = 0; i < tn; ++i)
                if (src[(from + i) >> 3] >> (7 - ((from + i) & 7)) & 1) tb2[i >> 3] |= (uint8_t)(0x80u >> (i & 7));
            rb_put(&rec, tb2, (size_t)((tn + 7) / 8));
            free(tb2);
        }
        int r2 = put_piece(d, K_ARS, 0, src + s, e - s, out + cs, B->dlen, &rec);
        free(rec.p);
        if (r2 != VG_OK) goto done;
        cs += B->dlen;
    }
    rc = VG_OK;
done:
    free(in.blocks);
    return rc;
}

static int do_fork(dctx *d, const sfork *f, uint32_t *ntrees)
{
    if (!f->usable || f->n == 0) return VG_OK;   /* not decoded: its bytes go with the next raw piece */
    if (raw_to(d, f->at) != VG_OK) return VG_ERR;
    if (f->method == 0) {
        int rc = sr_stored(d->b, d->c, f->at, f->n, d->err, d->errlen);
        d->at += f->n;
        return rc;
    }
    unsigned char *src = malloc((size_t)f->n);
    uint8_t *out = malloc(f->clen ? (size_t)f->clen : 1);
    int rc = VG_ERR;
    if (!src || !out) { sr_seterr(d->err, d->errlen, WHO ": out of memory"); goto done; }
    if (sr_rd(d->c, f->at, src, (size_t)f->n) != VG_OK) { sr_seterr(d->err, d->errlen, WHO ": a fork does not read"); goto done; }
    if (f->method == 2) rc = lzw_fork(d, src, f, out);
    else if (f->method == 15) rc = ars_fork(d, src, f, out);
    else if (f->method == 3) {
        sithuff_tree t;
        size_t tb;
        if (sithuff_tree_read(src, (size_t)f->n, &t, &tb)) { sr_seterr(d->err, d->errlen, WHO ": a Huffman tree does not read"); goto done; }
        rc = huff_fork(d, src, f, out, (*ntrees)++, &t, tb);
    }
done:
    free(src); free(out);
    return rc;
}

static int st_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (err && errlen) err[0] = 0;
    sarc A;
    if (arc_open(c, &A, err, errlen) != VG_OK) return VG_ERR;
    /* the head: every Huffman fork's tree, in order */
    rbuf head = { 0 };
    uint32_t ntrees = 0;
    for (size_t i = 0; i < A.ne; ++i)
        for (int k = 0; k < 2; ++k) if (A.e[i].f[k].usable && A.e[i].f[k].method == 3 && A.e[i].f[k].n) ++ntrees;
    if (ntrees > MAX_TREES) { arc_free(&A); sr_seterr(err, errlen, WHO ": more than %u Huffman forks", MAX_TREES); return VG_ERR; }
    rb_v(&head, ntrees);
    for (size_t i = 0; i < A.ne; ++i)
        for (int k = 0; k < 2; ++k) {
            const sfork *f = &A.e[i].f[k];
            if (!(f->usable && f->method == 3 && f->n)) continue;
            unsigned char buf[(SITHUFF_MAX_TREE_BITS + 7) / 8 + 1];
            size_t kb = f->n < sizeof buf ? (size_t)f->n : sizeof buf, tb;
            sithuff_tree t;
            if (sr_rd(c, f->at, buf, kb) != VG_OK || sithuff_tree_read(buf, kb, &t, &tb)) {
                free(head.p); arc_free(&A); sr_seterr(err, errlen, WHO ": a Huffman tree does not read"); return VG_ERR;
            }
            rb_v(&head, tb);
            size_t nb = (tb + 7) / 8;
            if (tb & 7) buf[nb - 1] &= (uint8_t)(0xFF00u >> (tb & 7));
            rb_put(&head, buf, nb);
        }
    if (head.bad) { arc_free(&A); sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    sr_build *b = sr_build_new(&SP, content, record, head.p, head.n, err, errlen);
    free(head.p);
    if (!b) { arc_free(&A); return VG_ERR; }
    dctx d = { b, c, 0, 0, err, errlen };
    int rc = VG_OK;
    uint32_t ti = 0;
    for (size_t i = 0; i < A.ne && rc == VG_OK; ++i)
        for (int k = 0; k < 2 && rc == VG_OK; ++k) rc = do_fork(&d, &A.e[i].f[k], &ti);
    if (rc == VG_OK) rc = raw_to(&d, c->size);
    if (rc == VG_OK) rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, WHO ": %llu segments, %llu kept", (unsigned long long)sr_build_count(b), (unsigned long long)d.kept);
    sr_build_free(b);
    arc_free(&A);
    return rc;
}

static uint64_t st_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *st_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int st_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void st_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t stuffit_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_stuffit = {
    VG_PLUGIN_ABI, "STUFFIT", 1,
    "StuffIt archives (classic 1.5-4.x and StuffIt 5): both forks of every file, stored, LZW, Huffman and Arsenic made "
    "again bit for bit",
    st_recognise, st_list, st_decode, st_encoded_size, st_encoder_open, st_encode, st_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = stuffit_record_kept
};

/* ---- record_kept (vgplugin.h): K_HUFF, K_LZW and K_ARS pieces keep their coder's state at the piece's bounds, clears,
 * group ends and padding bits (parameters): exact; SR_KEEP keeps its bytes; forks not decoded are RAW ---- */
static uint64_t stuffit_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, (1u << NKINDS) - 1u, NULL); }
