/* esp.c - the ESP format plugin, version 1: Bethesda's plugin files (.esm, .esp, .esl) as their RECORDS, each a member.
 * TES4 files (Oblivion; Fallout 3, New Vegas; Skyrim LE, SE and AE with its Creation Club .esl files; Fallout 4 and
 * Starfield share the layout) and TES3 files (Morrowind and its mods).
 *
 * THE FORMAT. A TES4 file is a sequence of RECORDS and GROUPS. A record is a header (24 bytes; Oblivion's 20) - its
 * signature (4 bytes), the size of its data, its flags, its FormID, then version-control fields - and its data. A group
 * is a header of the same length ("GRUP", its size counting the header, its label, its type, then a stamp and other
 * fields) followed by records and groups up to its size. Top groups (type 0) hold one signature's records; world,
 * cell and topic children (types 1, 6, 7) follow their WRLD, CELL or DIAL record and hold blocks and sub-blocks of
 * cells (2-5), persistent, temporary and visible-distant children (8-10). A record whose flags have 0x40000 is
 * COMPRESSED: its data is the decompressed size (4 bytes) and a zlib stream (header, deflate, Adler-32). The first record
 * is TES4, whose first field is HEDR (at byte 20 or 24: that fixes the header length). A TES3 file is records only: a
 * 16-byte header (signature, data size, a field always 0, flags) and data, the first one TES3 (HEDR at byte 16); no
 * groups, no compression.
 *
 * ITEMS. Read in order, the file is items: a GROUP header, a RECORD, a compressed record (ZREC), or a GAP. A GAP is what
 * does not read as the format: where a header would not fit, or a record or group would pass the end of the group (or
 * file) it is in, or groups nest deeper than ESP_MAXDEPTH, the rest of that group (or file) is a gap, kept in the record
 * as it is. A compressed record is a ZREC when its data has at least 8 bytes, a valid zlib header (deflate, no preset
 * dictionary) and a stated size of at most ESP_MAX_STATED and 1032 times its stream's bytes plus 1024; otherwise it is a
 * RECORD like any other (kept compressed: a FALLBACK). These rules use headers only, so list and decode agree on them.
 *
 * CONTENT: every record as a member, back to back in file order. A record's member is its bytes as they are, except
 * that a TES4 record's VERSION-CONTROL bytes (16-19 of its header: the stamp the Creation Kit gives every record it saves
 * and the user's) are zero in it: Bethesda's builds stamp records again without changing them (Skyrim SE's Skyrim.esm:
 * 54,282 of the 54,577 records that differ from one build to the next differ only there), so a record is its CID across
 * builds and mods only without them; they are kept in the record. A ZREC's
 * member is the record DECOMPRESSED: its header with flag 0x40000 cleared and its size the stated decompressed size, then
 * the inflated bytes (followed by zeros up to the stated size when the stream makes fewer; a stream that does not inflate
 * or makes more than stated is refused, the whole file: list states its size from the header). So every member is a
 * record a plugin could hold uncompressed, and the same record in two builds or two mods is found by its CID.
 *
 * MEMBERS (paths). TES4: a group is a folder - a top group by its label's signature ("NPC_"), then "world_<FormID>",
 * "block_<n>", "subblock_<n>" (interior: the label as a number), "block_<x>_<y>", "subblock_<x>_<y>" (exterior: the
 * label's high and low 16 bits as signed numbers), "cell_<FormID>", "topic_<FormID>", "persistent", "temporary",
 * "distant", "group<type>_<label>" for any other type (FormIDs and labels as 8 upper-case hex digits); a record is the
 * file "<signature>_<FormID>" in its group's folder ("TES4_00000000" at the top). TES3: a record is "<signature>/<id>":
 * the id is its NAME (INFO: INAM, in the folder "INFO/<its DIAL's NAME>"; SCPT: the name in SCHD; SKIL, MGEF: INDX as a
 * number; LAND: INTV as "<x>,<y>"; an exterior CELL, and a PGRD whose grid is not 0,0: "<x>,<y>"); a record without one
 * is "_<n>", the n-th such of its signature. Ids end at their first NUL, at most ESP_MAX_ID bytes; they are taken as
 * Windows-1252 (an undefined byte, a control byte and / \ % # : * ? " < > | ~ become %XX), "." and ".." become %2E and
 * %2E%2E, an empty id counts as none. A signature byte outside A-Z, a-z, 0-9 and _ is %XX. Duplicates: in file order, a
 * path already taken gets "~2" after it, or "~3", the first one free ('~' is never in a name otherwise).
 *
 * RECORD: per BLOCK of items (at most ESP_BLOCK_ITEMS, closed once its items span ESP_BLOCK_SPAN bytes of the file) the
 * BODIES of its items, then its ENTRIES compressed with zlib; then the block TABLE, the HEAD and a 64-byte TRAILER.
 *   An entry is a tag byte (bits 0-1 the kind: 0 RECORD, 1 ZREC, 2 GROUP, 3 GAP; the rest flags) and fields. A TES4
 *   RECORD or ZREC whose version-control bytes are not those of the block's latest record (0 for its first) has flag 32
 *   and those 4 bytes first.
 *     RECORD  nothing else (its size and FormID are in its member's header, in the content).
 *     ZREC    flags 4: its zlib header is kept (2 body bytes; else the HEAD's usual one), 8: the bytes after its stream
 *             are kept (else they are the 4-byte Adler-32 of its inflated bytes), 16: zeros pad its inflated bytes up to
 *             the stated size. Fields: the stream's bytes, the unit's record bytes, [the kept tail's length], [the zeros].
 *             Its body: [the zlib header], its deflate UNIT (deflate.h: the zlib family's setting when zlib makes the
 *             stream again, else a model or its tokens), [the kept tail].
 *     GROUP   flags 4: its label is the FormID of the block's latest record, 8: the label of the block's latest group,
 *             16: its last header bytes (after the type: 8, Oblivion's 4) are those of the block's latest group.
 *             Fields: the type, [the label: 4 bytes], the size, [the last header bytes].
 *     GAP     the length; its bytes are its body.
 *   (Numbers are LEB128 varints. "The block's latest" is reset at each block, so a block reads alone.)
 *   TABLE: per block 56 bytes: its first item's number, where it starts in the file, in the content, where its bodies
 *   start in the record (all 8 bytes), where its entries are (8) and their compressed and own lengths and its item count
 *   (4 each), 4 zero bytes. HEAD (varints): the variant (0 TES4, 1 TES4 with 20-byte headers, 2 TES3), the usual zlib
 *   header, then the items, records, ZRECs (zlib family, model, tokens), fallbacks, groups, gaps and gap bytes.
 *   TRAILER: "VGESPRC1", the file's size, the content's size, where the table begins, the blocks, where the head begins
 *   and its length, 8 zero bytes.
 *
 * The encoder walks the items of the block holding the byte asked for, sizes and FormIDs from the members' headers.
 * Decode checks itself: every unit is checked by deflate.h as it is made, every header the encoder makes (a group's, a
 * ZREC's) is made here and compared with the file's, every block's entries are read back as the encoder reads them, and
 * each implied Adler-32 is compared. Bounds: at most VG_MAX_MEMBERS members, paths of at most VG_MAX_PATH bytes.
 */
#include "deflate.h"
#include "vgplugin.h"
#include "zfamily.h"

#include <zlib.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NONE UINT32_MAX
#define ESP_MAXDEPTH 32
#define ESP_BLOCK_ITEMS 1024u
#define ESP_BLOCK_SPAN (1u << 20)
#define ESP_MAX_STATED (1u << 30)
#define ESP_MAX_ID 255u
#define ESP_ENTRY_MAX 40u                       /* an entry's bytes at most (tag, 5 varints, 4 + 8 bytes) */
#define WIN (1u << 20)                          /* decode's and list's window on the file */
#define CWIN (64u << 10)                        /* the encoder's window on the content */
#define TRAILER 64
#define TROW 56
static const unsigned char MAGIC[8] = { 'V', 'G', 'E', 'S', 'P', 'R', 'C', '1' };

enum { K_REC = 0, K_ZREC = 1, K_GROUP = 2, K_GAP = 3 };
#define F_ZHDR 4u
#define F_TAIL 8u
#define F_PAD 16u
#define F_VC 32u                                /* a TES4 record: its version-control bytes kept */
#define F_LREC 4u
#define F_LGRP 8u
#define F_GSAME 16u
enum { V_TES4 = 0, V_TES4_20 = 1, V_TES3 = 2 };
#define SIG_GRUP 0x50555247u                    /* "GRUP" */
#define ZFLAG 0x40000u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const unsigned char *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static void wr32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

static unsigned hdr_len(int variant) { return variant == V_TES3 ? 16 : variant == V_TES4_20 ? 20 : 24; }

/* the variant of a file from its first bytes, or -1 */
static int variant_of(const unsigned char *h, size_t n, uint64_t size)
{
    if (n >= 24 && memcmp(h, "TES3", 4) == 0 && memcmp(h + 16, "HEDR", 4) == 0 && 16 + (uint64_t)rd32(h + 4) <= size) return V_TES3;
    if (n < 28 || memcmp(h, "TES4", 4) != 0) return -1;
    if (memcmp(h + 24, "HEDR", 4) == 0 && 24 + (uint64_t)rd32(h + 4) <= size) return V_TES4;
    if (memcmp(h + 20, "HEDR", 4) == 0 && 20 + (uint64_t)rd32(h + 4) <= size) return V_TES4_20;
    return -1;
}

/* ---- growable bytes and varints ----------------------------------------------------------------------------------- */

typedef struct vbuf { unsigned char *p; size_t n, cap; int oom; } vbuf;
static void vb_put(vbuf *b, const void *d, size_t n)
{
    if (b->oom) return;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap * 2 : 4096;
        while (c < b->n + n) c *= 2;
        unsigned char *q = realloc(b->p, c);
        if (!q) { b->oom = 1; return; }
        b->p = q;
        b->cap = c;
    }
    if (n) memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void vb_v(vbuf *b, uint64_t v)
{
    unsigned char t[10];
    size_t k = 0;
    do { t[k] = (unsigned char)(v & 0x7F); v >>= 7; if (v) t[k] |= 0x80; ++k; } while (v);
    vb_put(b, t, k);
}
static int gv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    uint64_t r = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*i >= n) return -1;
        unsigned char b = p[(*i)++];
        r |= (uint64_t)(b & 0x7F) << s;
        if (!(b & 0x80)) { *v = r; return 0; }
    }
    return -1;
}

/* ---- a window on a reader ----------------------------------------------------------------------------------------- */

typedef struct window { const vg_reader *r; unsigned char *p; uint64_t at; size_t n, cap; } window;

/* n bytes at `at` (n <= cap), or NULL when they do not read */
static const unsigned char *win_get(window *w, uint64_t at, size_t n)
{
    if (n > w->cap || at > w->r->size || n > w->r->size - at) return NULL;
    if (at >= w->at && at - w->at + n <= w->n) return w->p + (at - w->at);
    size_t k = w->r->size - at < w->cap ? (size_t)(w->r->size - at) : w->cap;
    w->n = 0;
    if (rd(w->r, at, w->p, k) != VG_OK) return NULL;
    w->at = at;
    w->n = k;
    return w->p;
}

/* ---- the walk: a file's items in order (list and decode share it) ------------------------------------------------- */

typedef struct walker {
    window W;
    int variant;
    unsigned hs;
    uint64_t pos, size;
    uint64_t ends[ESP_MAXDEPTH + 1];
    unsigned depth;
} walker;

typedef struct witem {
    int kind;                 /* K_*, or -1: the end */
    uint64_t at, n;           /* its range of the file (a group: its header) */
    unsigned depth;           /* the depth it is at (0: the top) */
    unsigned char hdr[24];
    uint32_t sig, dsize, flags, formid;   /* a record */
    uint32_t label, type, gsize;          /* a group */
    uint32_t stated;                      /* a ZREC: its stated decompressed size */
    unsigned char zh[2];                  /* a ZREC: its zlib header */
} witem;

static int walk_open(walker *w, const vg_reader *c, char *err, size_t errlen)
{
    memset(w, 0, sizeof *w);
    w->W.r = c;
    w->W.cap = WIN;
    w->W.p = malloc(WIN);
    w->pos = 0;
    w->size = c->size;
    w->depth = 0;
    w->ends[0] = c->size;
    if (!w->W.p) { seterr(err, errlen, "esp: out of memory"); return VG_ERR; }
    const unsigned char *h = win_get(&w->W, 0, c->size < 28 ? (size_t)c->size : 28);
    w->variant = h ? variant_of(h, c->size < 28 ? (size_t)c->size : 28, c->size) : -1;
    if (w->variant < 0) { seterr(err, errlen, "esp: not a TES4 or TES3 plugin file"); return VG_ERR; }
    w->hs = hdr_len(w->variant);
    return VG_OK;
}

static int zhdr_ok(const unsigned char *z) { return (z[0] & 0x0F) == 8 && (z[0] >> 4) <= 7 && !(z[1] & 0x20) && (((unsigned)z[0] << 8) | z[1]) % 31 == 0; }

/* the next item; VG_ERR only when the file does not read */
static int walk_next(walker *w, witem *it, char *err, size_t errlen)
{
    memset(it, 0, sizeof *it);
    while (w->depth > 0 && w->pos == w->ends[w->depth]) w->depth--;
    if (w->depth == 0 && w->pos == w->size) { it->kind = -1; return VG_OK; }
    uint64_t end = w->ends[w->depth], rem = end - w->pos;
    it->at = w->pos;
    it->depth = w->depth;
    unsigned hs = w->hs;
    if (rem >= hs) {
        const unsigned char *h = win_get(&w->W, w->pos, hs);
        if (!h) { seterr(err, errlen, "esp: the file does not read at byte %llu", (unsigned long long)w->pos); return VG_ERR; }
        memcpy(it->hdr, h, hs);
        uint32_t sig = rd32(h), size = rd32(h + 4);
        if (w->variant != V_TES3 && sig == SIG_GRUP) {
            if (size >= hs && size <= rem && w->depth < ESP_MAXDEPTH) {
                it->kind = K_GROUP;
                it->n = hs;
                it->gsize = size;
                it->label = rd32(h + 8);
                it->type = rd32(h + 12);
                w->depth++;
                w->ends[w->depth] = w->pos + size;
                w->pos += hs;
                return VG_OK;
            }
        } else if (hs + (uint64_t)size <= rem) {
            it->kind = K_REC;
            it->n = hs + (uint64_t)size;
            it->sig = sig;
            it->dsize = size;
            if (w->variant == V_TES3) it->flags = rd32(h + 12);
            else {
                it->flags = rd32(h + 8);
                it->formid = rd32(h + 12);
                if ((it->flags & ZFLAG) && size >= 8) {
                    const unsigned char *z = win_get(&w->W, w->pos + hs, 6);
                    if (!z) { seterr(err, errlen, "esp: the file does not read at byte %llu", (unsigned long long)w->pos); return VG_ERR; }
                    uint32_t st = rd32(z);
                    if (zhdr_ok(z + 4) && st <= ESP_MAX_STATED && (uint64_t)st <= 1032ull * (size - 6) + 1024) {
                        it->kind = K_ZREC;
                        it->stated = st;
                        it->zh[0] = z[4];
                        it->zh[1] = z[5];
                    }
                }
            }
            w->pos += it->n;
            return VG_OK;
        }
    }
    it->kind = K_GAP;
    it->n = rem;
    w->pos = end;
    return VG_OK;
}

/* a TES4 record's header as the file has it, from its member's header (the content's: version control zero) */
static void rec_header(unsigned char *out, const unsigned char *member, unsigned hs, uint32_t vc)
{
    memcpy(out, member, hs);
    wr32(out + 16, vc);
}

/* a ZREC's header as the file has it, from its member's header and its stream's length */
static void zrec_header(unsigned char *out, const unsigned char *member, unsigned hs, uint32_t vc, uint64_t zlen)
{
    rec_header(out, member, hs, vc);
    wr32(out + 4, (uint32_t)zlen);
    wr32(out + 8, rd32(member + 8) | ZFLAG);
}

/* a group's header */
static void group_header(unsigned char *out, unsigned hs, uint32_t gsize, uint32_t label, uint32_t type, const unsigned char *gtail)
{
    wr32(out, SIG_GRUP);
    wr32(out + 4, gsize);
    wr32(out + 8, label);
    wr32(out + 12, type);
    memcpy(out + 16, gtail, hs - 16);
}

/* ---- names -------------------------------------------------------------------------------------------------------- */

static const uint16_t CP1252[32] = {
    0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0,
    0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178
};

static size_t put_hex(char *o, unsigned c)
{
    static const char H[] = "0123456789ABCDEF";
    o[0] = '%'; o[1] = H[(c >> 4) & 15]; o[2] = H[c & 15];
    return 3;
}

/* an id (Windows-1252 bytes, up to its first NUL, at most ESP_MAX_ID) as a path part; 0 when it is empty. out holds
 * 3 * ESP_MAX_ID + 1 bytes. */
static size_t id_name(const unsigned char *s, size_t n, char *out)
{
    size_t k = 0, o = 0;
    while (k < n && k < ESP_MAX_ID && s[k]) ++k;
    if (k == 1 && s[0] == '.') return put_hex(out, '.');
    if (k == 2 && s[0] == '.' && s[1] == '.') { put_hex(out, '.'); put_hex(out + 3, '.'); return 6; }
    for (size_t i = 0; i < k; ++i) {
        unsigned c = s[i];
        if (c < 0x20 || c == 0x7F || strchr("/\\%#:*?\"<>|~", (int)c)) o += put_hex(out + o, c);
        else if (c < 0x80) out[o++] = (char)c;
        else {
            unsigned u = c < 0xA0 ? CP1252[c - 0x80] : c;
            if (!u) o += put_hex(out + o, c);
            else if (u < 0x800) { out[o++] = (char)(0xC0 | u >> 6); out[o++] = (char)(0x80 | (u & 63)); }
            else { out[o++] = (char)(0xE0 | u >> 12); out[o++] = (char)(0x80 | ((u >> 6) & 63)); out[o++] = (char)(0x80 | (u & 63)); }
        }
    }
    return o;
}

static size_t sig_name(uint32_t sig, char *o)
{
    size_t k = 0;
    for (int i = 0; i < 4; ++i) {
        unsigned c = (sig >> (8 * i)) & 0xFF;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') o[k++] = (char)c;
        else k += put_hex(o + k, c);
    }
    return k;
}

/* ---- list --------------------------------------------------------------------------------------------------------- */

enum { NK_REC = 0, NK_GROUP = 1, NK_STR = 2, NK_SIG = 3, NK_IDX = 4 };

typedef struct lnode {
    uint32_t parent;          /* NONE: the top */
    uint8_t kind, nk;
    uint32_t a, b;            /* NK_REC: sig, FormID; NK_GROUP: label, type; NK_STR: pool offset, length; NK_SIG: sig;
                                 NK_IDX: sig, n */
    uint64_t at, n;           /* a file's extent in the content */
} lnode;

typedef struct lstate {
    lnode *nd;
    uint32_t nn, cap;
    char *pool;
    size_t pn, pcap;
    int oom;
    uint32_t *first, *kids;   /* the children of node i: kids[first[i] .. first[i + 1]) (the top: i = nn) */
    vg_member_fn fn;
    void *user;
    char *path;
    int stop;
} lstate;

static uint32_t add_node(lstate *L, uint32_t parent, uint8_t kind, uint8_t nk, uint32_t a, uint32_t b, uint64_t at, uint64_t n)
{
    if (L->nn >= VG_MAX_MEMBERS) { L->oom = 2; return NONE; }
    if (L->nn == L->cap) {
        uint32_t c = L->cap ? L->cap * 2 : 4096;
        lnode *q = realloc(L->nd, (size_t)c * sizeof *q);
        if (!q) { L->oom = 1; return NONE; }
        L->nd = q;
        L->cap = c;
    }
    lnode *x = &L->nd[L->nn];
    x->parent = parent; x->kind = kind; x->nk = nk; x->a = a; x->b = b; x->at = at; x->n = n;
    return L->nn++;
}

static uint32_t add_str(lstate *L, const char *s, size_t n)
{
    if (L->pn + n > L->pcap) {
        size_t c = L->pcap ? L->pcap * 2 : 65536;
        while (c < L->pn + n) c *= 2;
        char *q = realloc(L->pool, c);
        if (!q) { L->oom = 1; return 0; }
        L->pool = q;
        L->pcap = c;
    }
    memcpy(L->pool + L->pn, s, n);
    uint32_t at = (uint32_t)L->pn;
    L->pn += n;
    return at;
}

/* node i's name (with its duplicate's suffix: dup > 1) into o (room for 3 * ESP_MAX_ID + 16) */
static size_t node_name(const lstate *L, uint32_t i, uint32_t dup, char *o)
{
    const lnode *x = &L->nd[i];
    size_t k = 0;
    switch (x->nk) {
    case NK_REC: k = sig_name(x->a, o); k += (size_t)sprintf(o + k, "_%08X", (unsigned)x->b); break;
    case NK_SIG: k = sig_name(x->a, o); break;
    case NK_IDX: k = (size_t)sprintf(o, "_%u", (unsigned)x->b); break;
    case NK_STR: memcpy(o, L->pool + x->a, x->b); k = x->b; break;
    default: {
        uint32_t lb = x->a;
        int hi = (int16_t)(uint16_t)(lb >> 16), lo = (int16_t)(uint16_t)(lb & 0xFFFF);
        switch (x->b) {
        case 0: k = sig_name(lb, o); break;
        case 1: k = (size_t)sprintf(o, "world_%08X", (unsigned)lb); break;
        case 2: k = (size_t)sprintf(o, "block_%d", (int)(int32_t)lb); break;
        case 3: k = (size_t)sprintf(o, "subblock_%d", (int)(int32_t)lb); break;
        case 4: k = (size_t)sprintf(o, "block_%d_%d", hi, lo); break;
        case 5: k = (size_t)sprintf(o, "subblock_%d_%d", hi, lo); break;
        case 6: k = (size_t)sprintf(o, "cell_%08X", (unsigned)lb); break;
        case 7: k = (size_t)sprintf(o, "topic_%08X", (unsigned)lb); break;
        case 8: k = (size_t)sprintf(o, "persistent"); break;
        case 9: k = (size_t)sprintf(o, "temporary"); break;
        case 10: k = (size_t)sprintf(o, "distant"); break;
        default: k = (size_t)sprintf(o, "group%u_%08X", (unsigned)x->b, (unsigned)lb); break;
        }
    }
    }
    if (dup > 1) k += (size_t)sprintf(o + k, "~%u", (unsigned)dup);
    return k;
}

/* the children of one folder, sorted */
typedef struct kname { uint32_t node, off, len, dup; uint8_t sub; } kname;

static int kcmp(const char *pool, const kname *x, const kname *y)
{
    /* a key is the name, then '/' for a folder's subtree */
    size_t lx = x->len + x->sub, ly = y->len + y->sub, n = lx < ly ? lx : ly;
    for (size_t i = 0; i < n; ++i) {
        unsigned a = i < x->len ? (unsigned char)pool[x->off + i] : '/', b = i < y->len ? (unsigned char)pool[y->off + i] : '/';
        if (a != b) return a < b ? -1 : 1;
    }
    if (lx != ly) return lx < ly ? -1 : 1;
    return x->node < y->node ? -1 : x->node > y->node ? 1 : (x->sub < y->sub ? -1 : x->sub > y->sub);
}

static void msort(kname *a, kname *t, size_t n, const char *pool)
{
    if (n < 2) return;
    if (n <= 16) {
        for (size_t i = 1; i < n; ++i) {
            kname v = a[i];
            size_t j = i;
            while (j > 0 && kcmp(pool, &v, &a[j - 1]) < 0) { a[j] = a[j - 1]; --j; }
            a[j] = v;
        }
        return;
    }
    size_t h = n / 2;
    msort(a, t, h, pool);
    msort(a + h, t, n - h, pool);
    if (kcmp(pool, &a[h - 1], &a[h]) <= 0) return;
    size_t i = 0, j = h, k = 0;
    while (i < h && j < n) t[k++] = kcmp(pool, &a[j], &a[i]) < 0 ? a[j++] : a[i++];
    while (i < h) t[k++] = a[i++];
    while (j < n) t[k++] = a[j++];
    memcpy(a, t, n * sizeof *a);
}

/* emits folder f's members (f = nn: the top), its path in L->path[0 .. plen) */
static int emit_dir(lstate *L, uint32_t f, size_t plen, unsigned depth, char *err, size_t errlen)
{
    uint32_t k0 = L->first[f], k1 = L->first[f + 1], k = k1 - k0;
    if (!k) return VG_OK;
    if (depth > ESP_MAXDEPTH + 2) { seterr(err, errlen, "esp: folders nest too deep"); return VG_ERR; }
    int rc = VG_ERR;
    size_t nev = 0;
    for (uint32_t i = k0; i < k1; ++i) nev += L->nd[L->kids[i]].kind == VG_DIR ? 2 : 1;
    kname *ev = malloc(nev * sizeof *ev), *tmp = malloc(nev * sizeof *tmp);
    char *names = NULL;
    size_t cap = (size_t)k * 24 + 64, used = 0;
    names = malloc(cap);
    char nb[3 * ESP_MAX_ID + 32];
    if (!ev || !tmp || !names) { seterr(err, errlen, "esp: out of memory"); goto done; }
    /* by name, then file order: duplicates' numbers */
    for (int pass = 0; pass < 2; ++pass) {
        used = 0;
        for (uint32_t i = 0; i < k; ++i) {
            uint32_t nd = L->kids[k0 + i];
            size_t m = node_name(L, nd, pass ? ev[i].dup : 0, nb);
            if (used + m > cap) {
                while (used + m > cap) cap *= 2;
                char *q = realloc(names, cap);
                if (!q) { seterr(err, errlen, "esp: out of memory"); goto done; }
                names = q;
            }
            memcpy(names + used, nb, m);
            uint32_t dup = pass ? ev[i].dup : 0;
            ev[i].node = nd; ev[i].off = (uint32_t)used; ev[i].len = (uint32_t)m; ev[i].sub = 0; ev[i].dup = dup;
            used += m;
        }
        if (pass) break;
        msort(ev, tmp, k, names);
        int any = 0;
        for (uint32_t i = 0; i < k; ++i) {
            ev[i].dup = 1;
            if (i && ev[i - 1].len == ev[i].len && memcmp(names + ev[i - 1].off, names + ev[i].off, ev[i].len) == 0) {
                ev[i].dup = ev[i - 1].dup + 1;
                any = 1;
            }
        }
        if (!any) break;
        /* back into the children's order, the numbers kept: then named again with them */
        for (uint32_t i = 0; i < k; ++i) tmp[i] = ev[i];
        for (uint32_t i = 0; i < k; ++i) {
            /* the children are in node order (kids built in increasing node order), so a child's slot is found by a search */
            uint32_t lo = 0, hi = k;
            while (lo < hi) { uint32_t mid = (lo + hi) / 2; if (L->kids[k0 + mid] < tmp[i].node) lo = mid + 1; else hi = mid; }
            ev[lo].dup = tmp[i].dup;
        }
    }
    /* a free name for a duplicate is the first number no other name has: "~2" can only be taken by another "~2" */
    {
        size_t ne = k;
        for (uint32_t i = 0; i < k; ++i)
            if (L->nd[ev[i].node].kind == VG_DIR) { ev[ne] = ev[i]; ev[ne].sub = 1; ++ne; }
        msort(ev, tmp, ne, names);
        for (size_t i = 1; i < ne; ++i)
            if (ev[i].sub == ev[i - 1].sub && ev[i].len == ev[i - 1].len && memcmp(names + ev[i].off, names + ev[i - 1].off, ev[i].len) == 0) {
                seterr(err, errlen, "esp: two members of one folder have one name"); goto done;
            }
        for (size_t i = 0; i < ne && !L->stop; ++i) {
            const kname *e = &ev[i];
            size_t pl = plen + (plen ? 1 : 0) + e->len;
            if (pl > VG_MAX_PATH) { seterr(err, errlen, "esp: a member's path is longer than %u bytes", VG_MAX_PATH); goto done; }
            if (plen) L->path[plen] = '/';
            memcpy(L->path + plen + (plen ? 1 : 0), names + e->off, e->len);
            L->path[pl] = 0;
            const lnode *x = &L->nd[e->node];
            if (e->sub) {
                if (emit_dir(L, e->node, pl, depth + 1, err, errlen) != VG_OK) goto done;
                continue;
            }
            vg_member m;
            vg_extent ex;
            memset(&m, 0, sizeof m);
            m.path = L->path;
            m.kind = x->kind;
            if (x->kind == VG_FILE) {
                m.where = VG_IN_CONTENT;
                m.size = x->n;
                ex.at = x->at;
                ex.n = x->n;
                m.nextents = x->n ? 1 : 0;
                m.extents = &ex;
            }
            int r = L->fn(L->user, &m);
            if (r == VG_STOP) L->stop = 1;
            else if (r != VG_OK) { seterr(err, errlen, "esp: listing stopped by its caller"); goto done; }
        }
    }
    rc = VG_OK;
done:
    L->path[plen] = 0;
    free(ev);
    free(tmp);
    free(names);
    return rc;
}

/* a TES3 record's id: into id (3 * ESP_MAX_ID + 1 bytes); its length, 0 when it has none */
static size_t tes3_id(walker *w, const witem *it, char *id, int *dial_kind)
{
    uint64_t p = it->at + 16, end = it->at + it->n;
    uint32_t want = 0x454D414Eu;              /* NAME */
    uint32_t sig = it->sig;
    if (sig == 0x4F464E49u) want = 0x4D414E49u;                                /* INFO: INAM */
    else if (sig == 0x54504353u) want = 0x44484353u;                           /* SCPT: SCHD */
    else if (sig == 0x4C494B53u || sig == 0x4645474Du) want = 0x58444E49u;     /* SKIL, MGEF: INDX */
    else if (sig == 0x444E414Cu) want = 0x56544E49u;                           /* LAND: INTV */
    int cell = sig == 0x4C4C4543u, pgrd = sig == 0x44524750u;                  /* CELL, PGRD */
    *dial_kind = sig == 0x4C414944u;                                           /* DIAL */
    unsigned char name[ESP_MAX_ID];
    size_t nlen = 0;
    int have_name = 0, have_grid = 0;
    uint32_t dflags = 0;
    int32_t gx = 0, gy = 0;
    for (int s = 0; s < 8 && end - p >= 8; ++s) {
        const unsigned char *h = win_get(&w->W, p, 8);
        if (!h) return 0;
        uint32_t ss = rd32(h), sl = rd32(h + 4);
        if (sl > end - p - 8) break;
        uint64_t d = p + 8;
        if (ss == want && !have_name) {
            size_t k = sl < ESP_MAX_ID ? sl : ESP_MAX_ID;
            if (want == 0x58444E49u || want == 0x56544E49u) {
                const unsigned char *q = win_get(&w->W, d, sl >= 8 ? 8 : sl >= 4 ? 4 : 0);
                if (!q) return 0;
                if (want == 0x58444E49u && sl >= 4) return (size_t)sprintf(id, "%u", (unsigned)rd32(q));
                if (want == 0x56544E49u && sl >= 8) return (size_t)sprintf(id, "%d,%d", (int)(int32_t)rd32(q), (int)(int32_t)rd32(q + 4));
                return 0;
            }
            const unsigned char *q = win_get(&w->W, d, k);
            if (!q) return 0;
            memcpy(name, q, k);
            nlen = k;
            have_name = 1;
            if (!cell && !pgrd) break;
        } else if ((cell || pgrd) && ss == 0x41544144u && sl >= 12) {           /* DATA */
            const unsigned char *q = win_get(&w->W, d, 12);
            if (!q) return 0;
            if (cell) { dflags = rd32(q); gx = (int32_t)rd32(q + 4); gy = (int32_t)rd32(q + 8); }
            else { gx = (int32_t)rd32(q); gy = (int32_t)rd32(q + 4); }
            have_grid = 1;
        }
        if (have_name && have_grid) break;
        p = d + sl;
    }
    if (cell && have_grid && !(dflags & 1)) return (size_t)sprintf(id, "%d,%d", (int)gx, (int)gy);
    if (pgrd && have_grid && (gx || gy)) return (size_t)sprintf(id, "%d,%d", (int)gx, (int)gy);
    if (have_name) {
        size_t k = id_name(name, nlen, id);
        if (k) return k;
    }
    if (pgrd && have_grid) return (size_t)sprintf(id, "%d,%d", (int)gx, (int)gy);
    return 0;
}

typedef struct sigdir { uint32_t sig, node, noid; } sigdir;

static int esp_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    walker w;
    lstate L;
    memset(&L, 0, sizeof L);
    L.fn = fn;
    L.user = user;
    int rc = VG_ERR;
    sigdir *sd = NULL;
    size_t nsd = 0, sdcap = 0;
    uint32_t stack[ESP_MAXDEPTH + 2];
    if (walk_open(&w, c, err, errlen) != VG_OK) goto done;
    L.path = malloc(VG_MAX_PATH + 1);
    if (!L.path) { seterr(err, errlen, "esp: out of memory"); goto done; }
    stack[0] = NONE;
    uint64_t cat = 0;
    uint32_t info_dir = NONE, dial_str = 0, dial_len = 0;
    int have_dial = 0;
    char id[3 * ESP_MAX_ID + 32];
    for (;;) {
        witem it;
        if (walk_next(&w, &it, err, errlen) != VG_OK) goto done;
        if (it.kind < 0) break;
        if (it.kind == K_GAP) continue;
        uint32_t parent = stack[it.depth];
        if (it.kind == K_GROUP) {
            stack[it.depth + 1] = add_node(&L, parent, VG_DIR, NK_GROUP, it.label, it.type, 0, 0);
        } else if (w.variant != V_TES3) {
            uint64_t n = it.kind == K_ZREC ? w.hs + (uint64_t)it.stated : it.n;
            add_node(&L, parent, VG_FILE, NK_REC, it.sig, it.formid, cat, n);
            cat += n;
        } else {
            int is_dial = 0;
            size_t il = tes3_id(&w, &it, id, &is_dial);
            /* its signature's folder */
            size_t s = 0;
            while (s < nsd && sd[s].sig != it.sig) ++s;
            if (s == nsd) {
                if (nsd == sdcap) {
                    size_t cc = sdcap ? sdcap * 2 : 32;
                    sigdir *q = realloc(sd, cc * sizeof *q);
                    if (!q) { seterr(err, errlen, "esp: out of memory"); goto done; }
                    sd = q;
                    sdcap = cc;
                }
                sd[nsd].sig = it.sig;
                sd[nsd].node = add_node(&L, NONE, VG_DIR, NK_SIG, it.sig, 0, 0, 0);
                sd[nsd].noid = 0;
                ++nsd;
            }
            uint32_t dir = sd[s].node;
            if (it.sig == 0x4F464E49u) {          /* INFO: in its DIAL's folder */
                if (info_dir == NONE) {
                    if (have_dial) info_dir = add_node(&L, dir, VG_DIR, NK_STR, dial_str, dial_len, 0, 0);
                    else { uint32_t o = add_str(&L, "_none", 5); info_dir = add_node(&L, dir, VG_DIR, NK_STR, o, 5, 0, 0); }
                }
                dir = info_dir;
            }
            if (il) {
                uint32_t o = add_str(&L, id, il);
                add_node(&L, dir, VG_FILE, NK_STR, o, (uint32_t)il, cat, it.n);
                if (is_dial) { have_dial = 1; dial_str = o; dial_len = (uint32_t)il; info_dir = NONE; }
            } else {
                add_node(&L, dir, VG_FILE, NK_IDX, it.sig, ++sd[s].noid, cat, it.n);
                if (is_dial) { have_dial = 0; info_dir = NONE; }
            }
            cat += it.n;
        }
        if (L.oom) {
            seterr(err, errlen, L.oom == 2 ? "esp: more than %u members" : "esp: out of memory", VG_MAX_MEMBERS);
            goto done;
        }
    }
    /* the folders' children, in node order */
    L.first = calloc((size_t)L.nn + 2, sizeof *L.first);
    L.kids = malloc(((size_t)L.nn + 1) * sizeof *L.kids);
    if (!L.first || !L.kids) { seterr(err, errlen, "esp: out of memory"); goto done; }
    for (uint32_t i = 0; i < L.nn; ++i) L.first[(L.nd[i].parent == NONE ? L.nn : L.nd[i].parent) + 1]++;
    for (uint32_t i = 0; i <= L.nn; ++i) L.first[i + 1] += L.first[i];
    {
        uint32_t *fill = malloc(((size_t)L.nn + 1) * sizeof *fill);
        if (!fill) { seterr(err, errlen, "esp: out of memory"); goto done; }
        memcpy(fill, L.first, ((size_t)L.nn + 1) * sizeof *fill);
        for (uint32_t i = 0; i < L.nn; ++i) { uint32_t p = L.nd[i].parent == NONE ? L.nn : L.nd[i].parent; L.kids[fill[p]++] = i; }
        free(fill);
    }
    L.path[0] = 0;
    if (emit_dir(&L, L.nn, 0, 0, err, errlen) != VG_OK) goto done;
    rc = VG_OK;
done:
    free(w.W.p);
    free(L.nd);
    free(L.pool);
    free(L.first);
    free(L.kids);
    free(L.path);
    free(sd);
    return rc;
}

static int esp_recognise(const vg_reader *c)
{
    unsigned char h[28];
    size_t n = c->size < 28 ? (size_t)c->size : 28;
    if (n < 24 || rd(c, 0, h, n) != VG_OK) return 0;
    return variant_of(h, n, c->size) >= 0;
}

/* ---- entries: written by decode, read by the encoder (and by decode, to check them) -------------------------------- */

typedef struct eitem {
    uint8_t kind, flags;
    uint32_t type, label, gsize;
    unsigned char gtail[8];
    uint64_t used, unit_n, tail_n, pad, gap_n;
    /* not in the entry: what the walk knows (decode) or reads from the content (encoder) */
    uint32_t formid;
    uint32_t vc;              /* a TES4 record's version-control bytes (16-19 of its header): in the entry or the latest's */
} eitem;

/* what "the block's latest" is while its entries are read */
typedef struct bstate { int has_fid, has_grp; uint32_t fid, label, vc; unsigned char gtail[8]; } bstate;

static void put_entry(vbuf *b, const eitem *e, unsigned hs)
{
    unsigned char tag = (unsigned char)(e->kind | e->flags);
    vb_put(b, &tag, 1);
    if ((e->kind == K_REC || e->kind == K_ZREC) && (e->flags & F_VC)) { unsigned char v[4]; wr32(v, e->vc); vb_put(b, v, 4); }
    switch (e->kind) {
    case K_ZREC:
        vb_v(b, e->used);
        vb_v(b, e->unit_n);
        if (e->flags & F_TAIL) vb_v(b, e->tail_n);
        if (e->flags & F_PAD) vb_v(b, e->pad);
        break;
    case K_GROUP:
        vb_v(b, e->type);
        if (!(e->flags & (F_LREC | F_LGRP))) { unsigned char l[4]; wr32(l, e->label); vb_put(b, l, 4); }
        vb_v(b, e->gsize);
        if (!(e->flags & F_GSAME)) vb_put(b, e->gtail, hs - 16);
        break;
    case K_GAP:
        vb_v(b, e->gap_n);
        break;
    default: break;
    }
}

/* one entry from p[*i ..]; 0, or -1 when it does not read (a group's label and tail resolved from st) */
static int get_entry(const unsigned char *p, size_t n, size_t *i, const bstate *st, unsigned hs, int variant, eitem *e)
{
    memset(e, 0, sizeof *e);
    if (*i >= n) return -1;
    unsigned char tag = p[(*i)++];
    e->kind = tag & 3;
    e->flags = tag & ~3u;
    uint64_t v;
    switch (e->kind) {
    case K_REC:
        if (variant == V_TES3 ? e->flags != 0 : (e->flags & ~F_VC) != 0) return -1;
        break;
    case K_ZREC:
        if (variant == V_TES3 || (e->flags & ~(F_ZHDR | F_TAIL | F_PAD | F_VC))) return -1;
        break;
    default: break;
    }
    if (e->kind == K_REC || e->kind == K_ZREC) {
        if (e->flags & F_VC) { if (n - *i < 4) return -1; e->vc = rd32(p + *i); *i += 4; }
        else e->vc = st->vc;
    }
    switch (e->kind) {
    case K_REC:
        break;
    case K_ZREC:
        if (gv(p, n, i, &e->used) || gv(p, n, i, &e->unit_n)) return -1;
        e->tail_n = 4;
        if ((e->flags & F_TAIL) && gv(p, n, i, &e->tail_n)) return -1;
        if ((e->flags & F_PAD) && (gv(p, n, i, &e->pad) || !e->pad)) return -1;
        if (e->used < 2 || e->used > ESP_MAX_STATED * 2ull || e->unit_n == 0 || e->unit_n > (1ull << 40) || e->tail_n > (1ull << 32)) return -1;
        break;
    case K_GROUP:
        if (variant == V_TES3 || (e->flags & ~(F_LREC | F_LGRP | F_GSAME)) || (e->flags & F_LREC && e->flags & F_LGRP)) return -1;
        if (gv(p, n, i, &v) || v > UINT32_MAX) return -1;
        e->type = (uint32_t)v;
        if (e->flags & F_LREC) { if (!st->has_fid) return -1; e->label = st->fid; }
        else if (e->flags & F_LGRP) { if (!st->has_grp) return -1; e->label = st->label; }
        else { if (n - *i < 4) return -1; e->label = rd32(p + *i); *i += 4; }
        if (gv(p, n, i, &v) || v > UINT32_MAX || v < hs) return -1;
        e->gsize = (uint32_t)v;
        if (e->flags & F_GSAME) { if (!st->has_grp) return -1; memcpy(e->gtail, st->gtail, hs - 16); }
        else { if (n - *i < hs - 16) return -1; memcpy(e->gtail, p + *i, hs - 16); *i += hs - 16; }
        break;
    default:
        if (e->flags || gv(p, n, i, &e->gap_n) || !e->gap_n) return -1;
        break;
    }
    return 0;
}

static void st_after(bstate *st, const eitem *e, unsigned hs)
{
    if (e->kind == K_REC || e->kind == K_ZREC) { st->has_fid = 1; st->fid = e->formid; st->vc = e->vc; }
    else if (e->kind == K_GROUP) { st->has_grp = 1; st->label = e->label; memcpy(st->gtail, e->gtail, hs - 16); }
}

/* a body's bytes in the record */
static uint64_t body_n(const eitem *e)
{
    if (e->kind == K_GAP) return e->gap_n;
    if (e->kind != K_ZREC) return 0;
    return ((e->flags & F_ZHDR) ? 2 : 0) + e->unit_n + ((e->flags & F_TAIL) ? e->tail_n : 0);
}

/* ---- decode ------------------------------------------------------------------------------------------------------- */

typedef struct counted { vg_writer *w; uint64_t n; } counted;
static int counted_write(void *ctx, const void *b, size_t n)
{
    counted *c = ctx;
    if (c->w->write(c->w->ctx, b, n) != VG_OK) return VG_ERR;
    c->n += n;
    return VG_OK;
}

static int write_zeros(vg_writer *w, uint64_t n)
{
    static const unsigned char z[4096];
    while (n) {
        size_t k = n < sizeof z ? (size_t)n : sizeof z;
        if (w->write(w->ctx, z, k) != VG_OK) return VG_ERR;
        n -= k;
    }
    return VG_OK;
}

/* the file's [at, at + n) to w, through the walk's window */
static int copy_out(window *W, uint64_t at, uint64_t n, vg_writer *w)
{
    while (n) {
        size_t k = n < W->cap ? (size_t)n : W->cap;
        const unsigned char *p = win_get(W, at, k);
        if (!p || w->write(w->ctx, p, k) != VG_OK) return VG_ERR;
        at += k;
        n -= k;
    }
    return VG_OK;
}

/* Inflates the raw deflate stream at [at, at + n): the bytes it uses, makes, and their Adler-32. 1: a whole stream of
 * at most max bytes; 0: none. */
static int zpre(const vg_reader *c, uint64_t at, uint64_t n, uint64_t max, uint64_t *used, uint64_t *made, uint32_t *adler,
                unsigned char *ib, unsigned char *ob, size_t bufn)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, -15) != Z_OK) return 0;
    uint64_t in = 0, out = 0;
    uint32_t ad = (uint32_t)adler32(0, NULL, 0);
    int r = Z_OK;
    while (r == Z_OK) {
        if (z.avail_in == 0) {
            if (in >= n) break;
            size_t k = n - in < bufn ? (size_t)(n - in) : bufn;
            if (rd(c, at + in, ib, k) != VG_OK) break;
            in += k;
            z.next_in = ib;
            z.avail_in = (uInt)k;
        }
        z.next_out = ob;
        z.avail_out = (uInt)bufn;
        r = inflate(&z, Z_NO_FLUSH);
        size_t got = bufn - z.avail_out;
        ad = (uint32_t)adler32(ad, ob, (uInt)got);
        out += got;
        if (out > max) { r = Z_DATA_ERROR; break; }
        if (r == Z_BUF_ERROR && z.avail_in == 0 && in < n) r = Z_OK;
    }
    int ok = r == Z_STREAM_END;
    *used = in - z.avail_in;
    *made = out;
    *adler = ad;
    inflateEnd(&z);
    return ok;
}

typedef struct stats { uint64_t items, recs, zrecs, zfam, zmodel, ztok, fallback, groups, gaps, gap_bytes; } stats;

/* a block being made */
typedef struct dblock {
    eitem *it;
    uint32_t n;
    vbuf ent;
    bstate st;
    uint64_t item0, cat, ctat, bat, bsum;
} dblock;

static int flush_block(dblock *B, counted *rc_, vg_writer *record, vbuf *table, unsigned hs, int variant, char *err, size_t errlen)
{
    if (!B->n) return VG_OK;
    if (B->ent.oom) { seterr(err, errlen, "esp: out of memory"); return VG_ERR; }
    uLongf zn = compressBound((uLong)B->ent.n);
    unsigned char *z = malloc((size_t)zn), *back = malloc(B->ent.n + 1);
    int rc = VG_ERR;
    if (!z || !back) { seterr(err, errlen, "esp: out of memory"); goto done; }
    if (compress2(z, &zn, B->ent.p, (uLong)B->ent.n, 9) != Z_OK) { seterr(err, errlen, "esp: a block's entries do not compress"); goto done; }
    /* read back as the encoder reads them */
    uLongf bn = (uLongf)B->ent.n;
    if (uncompress(back, &bn, z, zn) != Z_OK || bn != B->ent.n) { seterr(err, errlen, "esp: a block's entries do not decompress"); goto done; }
    {
        bstate st;
        memset(&st, 0, sizeof st);
        size_t i = 0;
        for (uint32_t k = 0; k < B->n; ++k) {
            eitem e;
            const eitem *x = &B->it[k];
            if (get_entry(back, bn, &i, &st, hs, variant, &e) != 0 || e.kind != x->kind || e.flags != x->flags) goto bad;
            if (e.kind == K_ZREC && (e.used != x->used || e.unit_n != x->unit_n || e.tail_n != x->tail_n || e.pad != x->pad)) goto bad;
            if (e.kind == K_GROUP && (e.type != x->type || e.label != x->label || e.gsize != x->gsize || memcmp(e.gtail, x->gtail, hs - 16))) goto bad;
            if (e.kind == K_GAP && e.gap_n != x->gap_n) goto bad;
            if ((e.kind == K_REC || e.kind == K_ZREC) && e.vc != x->vc) goto bad;
            e.formid = x->formid;
            st_after(&st, &e, hs);
        }
        if (i != bn) goto bad;
    }
    {
        unsigned char row[TROW];
        memset(row, 0, sizeof row);
        wr64(row, B->item0); wr64(row + 8, B->cat); wr64(row + 16, B->ctat); wr64(row + 24, B->bat);
        wr64(row + 32, rc_->n); wr32(row + 40, (uint32_t)zn); wr32(row + 44, (uint32_t)B->ent.n); wr32(row + 48, B->n);
        vb_put(table, row, TROW);
        if (table->oom) { seterr(err, errlen, "esp: out of memory"); goto done; }
    }
    if (record->write(record->ctx, z, (size_t)zn) != VG_OK) { seterr(err, errlen, "esp: the record cannot be written"); goto done; }
    rc = VG_OK;
    goto done;
bad:
    seterr(err, errlen, "esp: a block's entries do not read back as written");
done:
    free(z);
    free(back);
    B->n = 0;
    B->bsum = 0;
    B->ent.n = 0;
    memset(&B->st, 0, sizeof B->st);
    return rc;
}

static int esp_decode(const vg_reader *c, vg_writer *content_out, vg_writer *record_out, char *err, size_t errlen)
{
    walker w;
    memset(&w, 0, sizeof w);
    counted cc = { content_out, 0 }, rc_ = { record_out, 0 };
    vg_writer content_w = { &cc, counted_write }, record_w = { &rc_, counted_write };
    vg_writer *content = &content_w, *record = &record_w;
    int rc = VG_ERR;
    size_t bufn = 1u << 18;
    unsigned char *ib = malloc(bufn), *ob = malloc(bufn);
    vgz_search *zs = vgz_search_new();
    dblock B;
    memset(&B, 0, sizeof B);
    B.it = malloc(ESP_BLOCK_ITEMS * sizeof *B.it);
    vbuf table = { 0 }, head = { 0 };
    stats st;
    memset(&st, 0, sizeof st);
    uint32_t zhdr = 0x78DA;
    int have_zhdr = 0;
    if (!ib || !ob || !zs || !B.it) { seterr(err, errlen, "esp: out of memory"); goto done; }
    if (walk_open(&w, c, err, errlen) != VG_OK) goto done;
    unsigned hs = w.hs;
    for (;;) {
        witem it;
        if (walk_next(&w, &it, err, errlen) != VG_OK) goto done;
        if (it.kind < 0) break;
        if (!B.n) { B.item0 = st.items; B.cat = it.at; B.ctat = cc.n; B.bat = rc_.n; }
        eitem e;
        memset(&e, 0, sizeof e);
        e.kind = (uint8_t)it.kind;
        e.formid = it.formid;
        if (w.variant != V_TES3 && (it.kind == K_REC || it.kind == K_ZREC)) {
            /* version control out of the member: the same record in two builds is one CID */
            e.vc = rd32(it.hdr + 16);
            if (e.vc != B.st.vc) e.flags |= F_VC;
        }
        if (it.kind == K_REC) {
            st.recs++;
            if (w.variant == V_TES3) {
                if (copy_out(&w.W, it.at, it.n, content) != VG_OK) { seterr(err, errlen, "esp: the content cannot be written"); goto done; }
            } else {
                unsigned char mh[24], back[24];
                if (it.flags & ZFLAG) st.fallback++;
                memcpy(mh, it.hdr, hs);
                wr32(mh + 16, 0);
                rec_header(back, mh, hs, e.vc);
                if (memcmp(back, it.hdr, hs) != 0) { seterr(err, errlen, "esp: internal error: the record at byte %llu", (unsigned long long)it.at); goto done; }
                if (content->write(content->ctx, mh, hs) != VG_OK || copy_out(&w.W, it.at + hs, it.n - hs, content) != VG_OK) {
                    seterr(err, errlen, "esp: the content cannot be written"); goto done;
                }
            }
        } else if (it.kind == K_GAP) {
            st.gaps++;
            st.gap_bytes += it.n;
            e.gap_n = it.n;
            if (copy_out(&w.W, it.at, it.n, record) != VG_OK) { seterr(err, errlen, "esp: the record cannot be written"); goto done; }
        } else if (it.kind == K_GROUP) {
            st.groups++;
            e.type = it.type;
            e.label = it.label;
            e.gsize = it.gsize;
            memcpy(e.gtail, it.hdr + 16, hs - 16);
            if (B.st.has_fid && B.st.fid == it.label) e.flags |= F_LREC;
            else if (B.st.has_grp && B.st.label == it.label) e.flags |= F_LGRP;
            if (B.st.has_grp && memcmp(B.st.gtail, e.gtail, hs - 16) == 0) e.flags |= F_GSAME;
            unsigned char h[24];
            group_header(h, hs, e.gsize, e.label, e.type, e.gtail);
            if (memcmp(h, it.hdr, hs) != 0) { seterr(err, errlen, "esp: internal error: the group at byte %llu", (unsigned long long)it.at); goto done; }
        } else {
            /* a ZREC: the stream inflated once to learn its length, then made a unit */
            uint64_t zat = it.at + hs + 6, zn = it.dsize - 6, used = 0, made = 0;
            uint32_t ad = 0;
            if (!zpre(c, zat, zn, it.stated, &used, &made, &ad, ib, ob, bufn)) {
                seterr(err, errlen, "esp: the compressed record at byte %llu does not decode to at most its stated %u bytes", (unsigned long long)it.at, (unsigned)it.stated);
                goto done;
            }
            st.zrecs++;
            uint32_t hv = (uint32_t)it.zh[0] << 8 | it.zh[1];
            if (!have_zhdr) { zhdr = hv; have_zhdr = 1; }
            if (hv != zhdr) {
                e.flags |= F_ZHDR;
                if (record->write(record->ctx, it.zh, 2) != VG_OK) { seterr(err, errlen, "esp: the record cannot be written"); goto done; }
            }
            unsigned char mh[24], back[24];
            memcpy(mh, it.hdr, hs);
            wr32(mh + 4, it.stated);
            wr32(mh + 8, it.flags & ~ZFLAG);
            wr32(mh + 16, 0);
            e.used = used;
            e.tail_n = zn - used;
            zrec_header(back, mh, hs, e.vc, 6 + used + e.tail_n);
            if (memcmp(back, it.hdr, hs) != 0) { seterr(err, errlen, "esp: internal error: the record at byte %llu", (unsigned long long)it.at); goto done; }
            if (content->write(content->ctx, mh, hs) != VG_OK) { seterr(err, errlen, "esp: the content cannot be written"); goto done; }
            uint64_t rec_at = rc_.n;
            vgu_decode_args ua = { c, zat, used, made, NULL, 0, content, record, rec_at, NULL, NULL, zs, NULL, NULL };
            vgu_decode_result res;
            char why[512];
            if (vgu_decode(&ua, &res, why, sizeof why) != VG_OK) {
                seterr(err, errlen, "esp: the stream at byte %llu: %s", (unsigned long long)zat, why); goto done;
            }
            if (res.used != used || res.produced != made || res.record_end != rc_.n) {
                seterr(err, errlen, "esp: the stream at byte %llu does not read the same twice", (unsigned long long)zat); goto done;
            }
            e.unit_n = res.record_end - rec_at;
            if (res.kind == VGU_FAMILY) st.zfam++; else if (res.kind == VGU_MODEL) st.zmodel++; else st.ztok++;
            unsigned char tb[4];
            int implied = e.tail_n == 4 && rd(c, zat + used, tb, 4) == VG_OK &&
                          ((uint32_t)tb[0] << 24 | (uint32_t)tb[1] << 16 | (uint32_t)tb[2] << 8 | tb[3]) == ad;
            if (!implied) {
                e.flags |= F_TAIL;
                if (copy_out(&w.W, zat + used, e.tail_n, record) != VG_OK) { seterr(err, errlen, "esp: the record cannot be written"); goto done; }
            }
            e.pad = it.stated - made;
            if (e.pad) {
                e.flags |= F_PAD;
                if (write_zeros(content, e.pad) != VG_OK) { seterr(err, errlen, "esp: the content cannot be written"); goto done; }
            }
        }
        /* the bodies so far must be what the entries say */
        B.bsum += body_n(&e);
        if (B.bsum != rc_.n - B.bat) { seterr(err, errlen, "esp: internal error: item %llu's body", (unsigned long long)st.items); goto done; }
        st.items++;
        B.it[B.n++] = e;
        put_entry(&B.ent, &e, hs);
        st_after(&B.st, &e, hs);
        if (B.n >= ESP_BLOCK_ITEMS || w.pos - B.cat >= ESP_BLOCK_SPAN)
            if (flush_block(&B, &rc_, record, &table, hs, w.variant, err, errlen) != VG_OK) goto done;
    }
    if (flush_block(&B, &rc_, record, &table, hs, w.variant, err, errlen) != VG_OK) goto done;
    {
        uint64_t table_at = rc_.n, nblocks = table.n / TROW;
        if (table.n && record->write(record->ctx, table.p, table.n) != VG_OK) { seterr(err, errlen, "esp: the record cannot be written"); goto done; }
        uint64_t head_at = rc_.n;
        vb_v(&head, (uint64_t)w.variant);
        vb_v(&head, zhdr);
        uint64_t f[] = { st.items, st.recs, st.zrecs, st.zfam, st.zmodel, st.ztok, st.fallback, st.groups, st.gaps, st.gap_bytes };
        for (size_t i = 0; i < sizeof f / sizeof f[0]; ++i) vb_v(&head, f[i]);
        unsigned char t[TRAILER];
        memset(t, 0, sizeof t);
        memcpy(t, MAGIC, 8);
        wr64(t + 8, c->size); wr64(t + 16, cc.n); wr64(t + 24, table_at); wr64(t + 32, nblocks); wr64(t + 40, head_at); wr64(t + 48, head.n);
        if (head.oom) { seterr(err, errlen, "esp: out of memory"); goto done; }
        if (record->write(record->ctx, head.p, head.n) != VG_OK || record->write(record->ctx, t, TRAILER) != VG_OK) {
            seterr(err, errlen, "esp: the record cannot be written"); goto done;
        }
    }
    rc = VG_OK;
done:
    free(ib);
    free(ob);
    free(w.W.p);
    free(B.it);
    free(B.ent.p);
    free(table.p);
    free(head.p);
    vgz_search_free(zs);
    return rc;
}

/* ---- encode ------------------------------------------------------------------------------------------------------- */

typedef struct trow { uint64_t item0, cat, ctat, bat, zat; uint32_t zn, rawn, n; } trow;

typedef struct layout {
    uint64_t size, content_size, table_at, nblocks, head_at, head_n;
    int variant;
    unsigned hs;
    uint32_t zhdr;
    uint64_t f[10];
    trow *t;
} layout;

static int load_layout(const vg_reader *record, uint64_t content_size, layout *L, char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    unsigned char t[TRAILER];
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, MAGIC, 8) != 0) {
        seterr(err, errlen, "esp: the record is not an ESP 1 record"); return VG_ERR;
    }
    L->size = rd64(t + 8); L->content_size = rd64(t + 16); L->table_at = rd64(t + 24); L->nblocks = rd64(t + 32);
    L->head_at = rd64(t + 40); L->head_n = rd64(t + 48);
    uint64_t tail = record->size - TRAILER;
    if (L->content_size != content_size) { seterr(err, errlen, "esp: the content is not the size its record says"); return VG_ERR; }
    if (rd64(t + 56) != 0 || L->head_n > 256 || L->head_at > tail || L->head_n != tail - L->head_at || L->table_at > L->head_at ||
        L->nblocks > (L->head_at - L->table_at) / TROW || L->nblocks * TROW != L->head_at - L->table_at || (L->size && !L->nblocks)) {
        seterr(err, errlen, "esp: the record's trailer does not hold together"); return VG_ERR;
    }
    unsigned char hb[256];
    if (rd(record, L->head_at, hb, (size_t)L->head_n) != VG_OK) { seterr(err, errlen, "esp: the record does not read"); return VG_ERR; }
    size_t i = 0;
    uint64_t v, z;
    if (gv(hb, (size_t)L->head_n, &i, &v) || v > V_TES3 || gv(hb, (size_t)L->head_n, &i, &z) || z > 0xFFFF) { seterr(err, errlen, "esp: the record's head does not read"); return VG_ERR; }
    L->variant = (int)v;
    L->hs = hdr_len(L->variant);
    L->zhdr = (uint32_t)z;
    for (int k = 0; k < 10; ++k)
        if (gv(hb, (size_t)L->head_n, &i, &L->f[k])) { seterr(err, errlen, "esp: the record's head does not read"); return VG_ERR; }
    if (i != L->head_n) { seterr(err, errlen, "esp: the record's head does not read"); return VG_ERR; }
    L->t = calloc(L->nblocks ? (size_t)L->nblocks : 1, sizeof *L->t);
    unsigned char *tb = malloc(L->nblocks ? (size_t)(L->nblocks * TROW) : 1);
    if (!L->t || !tb) { free(tb); seterr(err, errlen, "esp: out of memory"); return VG_ERR; }
    if (rd(record, L->table_at, tb, (size_t)(L->nblocks * TROW)) != VG_OK) { free(tb); seterr(err, errlen, "esp: the record does not read"); return VG_ERR; }
    uint64_t item = 0, cat = 0, ctat = 0, rat = 0;
    for (uint64_t b = 0; b < L->nblocks; ++b) {
        const unsigned char *r = tb + b * TROW;
        trow *x = &L->t[b];
        x->item0 = rd64(r); x->cat = rd64(r + 8); x->ctat = rd64(r + 16); x->bat = rd64(r + 24); x->zat = rd64(r + 32);
        x->zn = rd32(r + 40); x->rawn = rd32(r + 44); x->n = rd32(r + 48);
        if (rd32(r + 52) || x->item0 != item || x->n == 0 || x->n > ESP_BLOCK_ITEMS || x->rawn > ESP_BLOCK_ITEMS * ESP_ENTRY_MAX ||
            x->rawn < x->n || x->zn == 0 || (b ? x->cat <= cat : x->cat != 0) || x->cat >= L->size || x->ctat < ctat || x->ctat > content_size ||
            x->bat != rat || x->zat < x->bat || x->zat > L->table_at || x->zn > L->table_at - x->zat) {
            free(tb); seterr(err, errlen, "esp: the record's block %llu does not hold together", (unsigned long long)b); return VG_ERR;
        }
        item += x->n; cat = x->cat; ctat = x->ctat; rat = x->zat + x->zn;
    }
    free(tb);
    if (rat != L->table_at || item != L->f[0]) { seterr(err, errlen, "esp: the record's blocks do not hold together"); return VG_ERR; }
    return VG_OK;
}

static uint64_t esp_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char t[TRAILER];
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, MAGIC, 8) != 0) {
        seterr(err, errlen, "esp: the record is not an ESP 1 record"); return UINT64_MAX;
    }
    if (rd64(t + 16) != content->size) { seterr(err, errlen, "esp: the content is not the size its record says"); return UINT64_MAX; }
    return rd64(t + 8);
}

typedef struct eenc {
    layout L;
    const vg_reader *content, *record;
    vgu_cursor *cur;
    uint64_t cur_item;             /* the item the unit cursor is open on, or UINT64_MAX */
    /* the block being walked */
    uint64_t blk;                  /* its number, or UINT64_MAX */
    unsigned char *raw;            /* its entries */
    size_t rawn, ri;               /* their length, the next entry */
    uint32_t k;                    /* the item `it` is, in the block */
    bstate st;
    /* the item at hand */
    eitem it;
    uint64_t item, cat, clen, ctat, bat;
    unsigned char mh[24];          /* a record's member header (the content's) */
    uint32_t msize;                /* its size field */
    uint64_t ad_item;              /* the item whose Adler-32 ad is, or UINT64_MAX */
    uint32_t ad;
    /* the content's window */
    unsigned char *cw;
    uint64_t cw_at;
    size_t cw_n;
} eenc;

static void esp_encoder_close(void *h)
{
    eenc *e = h;
    if (!e) return;
    free(e->L.t);
    vgu_cursor_free(e->cur);
    free(e->raw);
    free(e->cw);
    free(e);
}

static int cget(eenc *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    if (at > e->content->size || n > e->content->size - at) { seterr(err, errlen, "esp: a read past the content's end"); return VG_ERR; }
    if (n > CWIN / 2) {
        if (rd(e->content, at, buf, n) != VG_OK) { seterr(err, errlen, "esp: the content does not read"); return VG_ERR; }
        return VG_OK;
    }
    if (!(at >= e->cw_at && at - e->cw_at + n <= e->cw_n)) {
        size_t k = e->content->size - at < CWIN ? (size_t)(e->content->size - at) : CWIN;
        e->cw_n = 0;
        if (rd(e->content, at, e->cw, k) != VG_OK) { seterr(err, errlen, "esp: the content does not read"); return VG_ERR; }
        e->cw_at = at;
        e->cw_n = k;
    }
    memcpy(buf, e->cw + (at - e->cw_at), n);
    return VG_OK;
}

static int load_block(eenc *e, uint64_t b, char *err, size_t errlen)
{
    const trow *x = &e->L.t[b];
    e->blk = UINT64_MAX;
    unsigned char *z = malloc(x->zn);
    if (!z) { seterr(err, errlen, "esp: out of memory"); return VG_ERR; }
    if (rd(e->record, x->zat, z, x->zn) != VG_OK) { free(z); seterr(err, errlen, "esp: the record does not read"); return VG_ERR; }
    uLongf n = x->rawn;
    int r = uncompress(e->raw, &n, z, x->zn);
    free(z);
    if (r != Z_OK || n != x->rawn) { seterr(err, errlen, "esp: the record's block %llu does not decompress", (unsigned long long)b); return VG_ERR; }
    e->blk = b;
    e->rawn = x->rawn;
    e->ri = 0;
    e->k = 0;
    memset(&e->st, 0, sizeof e->st);
    e->item = x->item0;
    e->cat = x->cat;
    e->ctat = x->ctat;
    e->bat = x->bat;
    e->clen = 0;
    return VG_OK;
}

/* reads the entry at the walk's place into e->it and works out its lengths (a record's from its member's header) */
static int read_item(eenc *e, char *err, size_t errlen)
{
    const layout *L = &e->L;
    const trow *x = &L->t[e->blk];
    if (e->k >= x->n || get_entry(e->raw, e->rawn, &e->ri, &e->st, L->hs, L->variant, &e->it) != 0) {
        seterr(err, errlen, "esp: the record's block %llu does not read", (unsigned long long)e->blk); return VG_ERR;
    }
    eitem *it = &e->it;
    unsigned hs = L->hs;
    uint64_t clen = 0;
    if (it->kind == K_REC || it->kind == K_ZREC) {
        if (cget(e, e->ctat, e->mh, hs, err, errlen) != VG_OK) return VG_ERR;
        e->msize = rd32(e->mh + 4);
        it->formid = L->variant == V_TES3 ? 0 : rd32(e->mh + 12);
        if (it->kind == K_REC) clen = hs + (uint64_t)e->msize;
        else {
            if (it->pad > e->msize) { seterr(err, errlen, "esp: item %llu pads more than its size", (unsigned long long)e->item); return VG_ERR; }
            clen = hs + 6 + it->used + it->tail_n;
            if (clen - hs > UINT32_MAX) { seterr(err, errlen, "esp: item %llu is too long", (unsigned long long)e->item); return VG_ERR; }
        }
        if (hs + (uint64_t)e->msize > L->content_size - e->ctat) { seterr(err, errlen, "esp: item %llu passes the content's end", (unsigned long long)e->item); return VG_ERR; }
    } else if (it->kind == K_GROUP) clen = hs;
    else clen = it->gap_n;
    if (clen > L->size - e->cat || body_n(it) > x->zat - e->bat) {
        seterr(err, errlen, "esp: item %llu passes the file's or its block's end", (unsigned long long)e->item); return VG_ERR;
    }
    e->clen = clen;
    return VG_OK;
}

/* on to the next item (the next block's first after the last) */
static int next_item(eenc *e, char *err, size_t errlen)
{
    const eitem *it = &e->it;
    uint64_t cat = e->cat + e->clen;
    uint64_t ctat = e->ctat + (it->kind == K_REC || it->kind == K_ZREC ? e->L.hs + (uint64_t)e->msize : 0);
    uint64_t bat = e->bat + body_n(it);
    st_after(&e->st, it, e->L.hs);
    const trow *x = &e->L.t[e->blk];
    if (++e->k < x->n) {
        e->cat = cat; e->ctat = ctat; e->bat = bat; e->item++;
        return read_item(e, err, errlen);
    }
    /* the block's end: where the next one starts */
    if (e->ri != e->rawn || bat != x->zat) { seterr(err, errlen, "esp: the record's block %llu does not end where it should", (unsigned long long)e->blk); return VG_ERR; }
    uint64_t nb = e->blk + 1;
    if (nb == e->L.nblocks) {
        if (cat != e->L.size || ctat != e->L.content_size) { seterr(err, errlen, "esp: the items do not end with the file"); return VG_ERR; }
        e->blk = UINT64_MAX;
        return VG_ERR;  /* (callers never step past the last item) */
    }
    if (cat != e->L.t[nb].cat || ctat != e->L.t[nb].ctat) { seterr(err, errlen, "esp: block %llu does not start where block %llu ends", (unsigned long long)nb, (unsigned long long)e->blk); return VG_ERR; }
    if (load_block(e, nb, err, errlen) != VG_OK) return VG_ERR;
    return read_item(e, err, errlen);
}

static void *esp_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    eenc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "esp: out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    e->cur_item = e->ad_item = e->blk = UINT64_MAX;
    if (load_layout(record, content->size, &e->L, err, errlen) != VG_OK) { esp_encoder_close(e); return NULL; }
    e->cur = vgu_cursor_new();
    e->raw = malloc(ESP_BLOCK_ITEMS * ESP_ENTRY_MAX);
    e->cw = malloc(CWIN);
    if (!e->cur || !e->raw || !e->cw) { esp_encoder_close(e); seterr(err, errlen, "esp: out of memory"); return NULL; }
    /* every block's entries, and every unit's checks (a family unit's zlib among them): a record this build cannot make
     * is refused here */
    for (uint64_t b = 0; b < e->L.nblocks; ++b) {
        if (load_block(e, b, err, errlen) != VG_OK) { esp_encoder_close(e); return NULL; }
        const trow *x = &e->L.t[b];
        uint64_t bat = x->bat;
        bstate st;
        memset(&st, 0, sizeof st);
        size_t i = 0;
        for (uint32_t k = 0; k < x->n; ++k) {
            eitem it;
            if (get_entry(e->raw, e->rawn, &i, &st, e->L.hs, e->L.variant, &it) != 0) {
                seterr(err, errlen, "esp: the record's block %llu does not read", (unsigned long long)b); esp_encoder_close(e); return NULL;
            }
            uint64_t bn = body_n(&it);
            if (bn > x->zat - bat) { seterr(err, errlen, "esp: the record's block %llu's bodies overrun", (unsigned long long)b); esp_encoder_close(e); return NULL; }
            if (it.kind == K_ZREC) {
                uint64_t u = bat + ((it.flags & F_ZHDR) ? 2 : 0);
                char why[512];
                if (vgu_check(e->cur, record, u, u + it.unit_n, why, sizeof why) != VG_OK) {
                    seterr(err, errlen, "esp: item %llu's stream: %s", (unsigned long long)(x->item0 + k), why);
                    esp_encoder_close(e);
                    return NULL;
                }
            }
            /* (a group's label may be the block's latest record's FormID, which only the content says: any value here) */
            it.formid = 0;
            st_after(&st, &it, e->L.hs);
            bat += bn;
        }
        if (i != e->rawn || bat != x->zat) { seterr(err, errlen, "esp: the record's block %llu does not hold together", (unsigned long long)b); esp_encoder_close(e); return NULL; }
    }
    e->blk = UINT64_MAX;
    return e;
}

/* up to k bytes of the item at hand from offset off of its range; how many in *got */
static int item_read(eenc *e, uint64_t off, unsigned char *o, size_t k, size_t *got, char *err, size_t errlen)
{
    const eitem *it = &e->it;
    unsigned hs = e->L.hs;
    size_t m = e->clen - off < k ? (size_t)(e->clen - off) : k;
    *got = m;
    if (it->kind == K_GAP) {
        if (rd(e->record, e->bat + off, o, m) != VG_OK) { seterr(err, errlen, "esp: the record does not read"); return VG_ERR; }
        return VG_OK;
    }
    if (it->kind == K_GROUP) {
        unsigned char h[24];
        group_header(h, hs, it->gsize, it->label, it->type, it->gtail);
        memcpy(o, h + off, m);
        return VG_OK;
    }
    if (it->kind == K_REC) {
        if (e->L.variant == V_TES3 || off >= hs) return cget(e, e->ctat + off, o, m, err, errlen);
        unsigned char h[24];
        rec_header(h, e->mh, hs, it->vc);
        m = hs - off < k ? (size_t)(hs - off) : k;
        memcpy(o, h + off, m);
        *got = m;
        return VG_OK;
    }
    /* a ZREC: its header, the stated size, the zlib header, the stream, the tail */
    uint64_t b = e->bat;
    if (off < hs) {
        unsigned char h[24];
        zrec_header(h, e->mh, hs, it->vc, 6 + it->used + it->tail_n);
        m = hs - off < k ? (size_t)(hs - off) : k;
        memcpy(o, h + off, m);
        *got = m;
        return VG_OK;
    }
    off -= hs;
    if (off < 6) {
        unsigned char s[6];
        wr32(s, e->msize);
        if (it->flags & F_ZHDR) { if (rd(e->record, b, s + 4, 2) != VG_OK) { seterr(err, errlen, "esp: the record does not read"); return VG_ERR; } }
        else { s[4] = (unsigned char)(e->L.zhdr >> 8); s[5] = (unsigned char)e->L.zhdr; }
        m = 6 - off < k ? (size_t)(6 - off) : k;
        memcpy(o, s + off, m);
        *got = m;
        return VG_OK;
    }
    off -= 6;
    uint64_t ub = b + ((it->flags & F_ZHDR) ? 2 : 0), made = e->msize - it->pad;
    if (off < it->used) {
        m = it->used - off < k ? (size_t)(it->used - off) : k;
        *got = m;
        if (e->cur_item != e->item) {
            vgu_unit u = { ub, ub + it->unit_n, e->ctat + hs, made, 0, it->used, it->used, NULL, 0 };
            e->cur_item = UINT64_MAX;
            if (vgu_cursor_open(e->cur, e->content, e->record, &u, err, errlen) != VG_OK) return VG_ERR;
            e->cur_item = e->item;
        }
        if (vgu_cursor_read(e->cur, off, o, m, err, errlen) != VG_OK) { e->cur_item = UINT64_MAX; return VG_ERR; }
        return VG_OK;
    }
    off -= it->used;
    m = it->tail_n - off < k ? (size_t)(it->tail_n - off) : k;
    *got = m;
    if (it->flags & F_TAIL) {
        if (rd(e->record, ub + it->unit_n + off, o, m) != VG_OK) { seterr(err, errlen, "esp: the record does not read"); return VG_ERR; }
        return VG_OK;
    }
    if (e->ad_item != e->item) {
        uint32_t ad = (uint32_t)adler32(0, NULL, 0);
        unsigned char tmp[16384];
        for (uint64_t p = 0; p < made;) {
            size_t c = made - p < sizeof tmp ? (size_t)(made - p) : sizeof tmp;
            if (cget(e, e->ctat + hs + p, tmp, c, err, errlen) != VG_OK) return VG_ERR;
            ad = (uint32_t)adler32(ad, tmp, (uInt)c);
            p += c;
        }
        e->ad = ad;
        e->ad_item = e->item;
    }
    unsigned char t4[4] = { (unsigned char)(e->ad >> 24), (unsigned char)(e->ad >> 16), (unsigned char)(e->ad >> 8), (unsigned char)e->ad };
    memcpy(o, t4 + off, m);
    return VG_OK;
}

static int esp_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    eenc *e = h;
    const layout *L = &e->L;
    unsigned char *o = buf;
    if (at > L->size || n > L->size - at) { seterr(err, errlen, "esp: read past the file's end"); return VG_ERR; }
    while (n) {
        /* the item holding `at`: on from the one at hand when it is ahead, else from its block's start */
        if (e->blk == UINT64_MAX || at < e->cat || (e->blk + 1 < L->nblocks && at >= L->t[e->blk + 1].cat)) {
            uint64_t lo = 0, hi = L->nblocks;
            while (hi - lo > 1) { uint64_t mid = (lo + hi) / 2; if (L->t[mid].cat <= at) lo = mid; else hi = mid; }
            if (load_block(e, lo, err, errlen) != VG_OK || read_item(e, err, errlen) != VG_OK) { e->blk = UINT64_MAX; return VG_ERR; }
        }
        while (at >= e->cat + e->clen)
            if (next_item(e, err, errlen) != VG_OK) { e->blk = UINT64_MAX; return VG_ERR; }
        size_t k;
        if (item_read(e, at - e->cat, o, n, &k, err, errlen) != VG_OK) return VG_ERR;
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}

const vg_plugin vg_plugin_esp = {
    VG_PLUGIN_ABI, "ESP", 1,
    "Bethesda plugin files (.esm, .esp, .esl): TES4 (Oblivion to Starfield) and TES3 (Morrowind), every record a member, compressed records decompressed (the zlib family)",
    esp_recognise, esp_list, esp_decode, esp_encoded_size, esp_encoder_open, esp_encode, esp_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
