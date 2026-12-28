/*
 * iso9660.c - the ISO 9660 format plugin, version 1 (vgplugin.h): the files and folders of an ISO 9660 file system in a
 * cooked disc image, that is one of 2048-byte logical sectors (a plain .iso, or the cooked region a CD's sectors give).
 * It is a listed-only format: every file is one or more ranges of the image, so list gives VG_IN_CONTAINER extents and
 * there is no decode and no encoder.
 *
 * What it reads. ECMA-119 levels 1 to 3, including multi-extent files (several directory records for one file, which
 * become one member with one extent per record, in record order); interleaved files (a file unit size and a gap, which
 * become one extent per unit); extended attribute records (skipped, because a file's data begins after them);
 * associated and hidden files (kept, because they are files); files of no bytes (listed with no extent, whatever block
 * their record names, since mkisofs gives them an impossible one). Rock Ridge, through the System Use Sharing Protocol
 * with its continuation areas: NM names, SL symbolic links, and the CL and RE entries that put a deep folder back where
 * it belongs after mkisofs relocated it. Joliet: UCS-2 big-endian names from the supplementary volume descriptor.
 *
 * Which names. One tree is read, chosen once for the whole image. When the primary volume's root carries the SUSP "SP"
 * entry and a Rock Ridge sign (an ER entry naming RRIP, or an RR or PX entry), the primary tree is read and each record
 * is named by its NM entry; a record without one falls back to its ISO name. Otherwise, when a Joliet supplementary
 * descriptor exists, the Joliet tree is read and named by its UCS-2 names (surrogate pairs joined, anything else that is
 * not a character becoming U+FFFD), with a file's ";1" version removed. Otherwise the primary tree is read and named by
 * the ISO identifier, a file's ";1" version and then one trailing "." removed ("README.;1" is "README"). Bytes that are
 * not UTF-8 (a Rock Ridge name written in Latin-1, an ISO name in a Japanese code page) are each taken as Latin-1, so
 * every path is UTF-8 and the same bytes always give the same name. A byte or character a path part may not hold (NUL,
 * '/', '\\', tab, CR, LF) becomes '_', and a name that would be empty, "." or ".." becomes "_", "_" or "__".
 *
 * Two records that give one name in one folder (a file's versions ";1" and ";2", an associated file beside its main
 * file, two Rock Ridge names alike) are never merged and never dropped. One of them keeps the name: a folder before a
 * file (so the paths beneath it stay as they are), then a file that is not associated before one that is, then the
 * higher version number, then the record that comes first in the folder. Each other one is renamed to its name with its
 * version kept, "NAME;1" (or, when its identifier has no version, its place among the folder's records, "NAME;7"). Should
 * the new names clash again, which only a crafted image can make happen, each loser takes "~" and its place as well,
 * and after a few rounds the listing is refused. Names that differ only in case are different paths and both stay.
 *
 * Symbolic links. The ABI wants a relative target. An absolute Rock Ridge target ("/etc/passwd") is taken as relative
 * to the image's root, written with as many "../" as the link's folder is deep, because a file system image that holds
 * absolute links is a system's root and is read as one.
 *
 * Hostile input. Every offset, length and count is checked against the image's size before it is used, and against the
 * ABI's limits (VG_MAX_MEMBERS, VG_MAX_PATH, VG_MAX_EXTENTS). A folder whose extent is already being listed (a loop back
 * up, or two folders sharing records) is refused, as are records that run past their sector, folders past the image's
 * end, and more folder records or continuation areas than the image can hold without overlapping, since otherwise
 * overlapping folders could make the work grow without bound. A file whose extent runs past the image's end is cut at
 * the end: some copy-protected discs carry such files on purpose, and only the bytes that are there can be served (its
 * size is then what is there). Damaged Rock Ridge entries end that record's system use area; its ISO name is then used.
 * Everything is read before the first member is given, so a refused image gives no member at all.
 *
 * Not read by version 1: UDF, El Torito boot images as members, a later session of a multi-session disc, ISO 9660:1999
 * enhanced volume descriptors, logical blocks of other than 2048 bytes, and Mode 2 Form 2 data (a cooked image has only
 * 2048 bytes of each sector).
 *
 * VERSION 2 lists everything version 1 does, in the same way, and also reads a RAW CD data track (2352-byte sectors, as
 * a Redump .bin keeps it), so that such a disc needs no second, cooked copy of itself. On a cooked image it is version 1
 * exactly: an image is first looked at as cooked, and only when that finds no ISO 9660 volume as raw.
 *
 * A raw track is recognised when its size is a whole number of 2352-byte sectors (from 18 to 450,000: a CD's addresses
 * end at 99:59:74), every one of its first 17 sectors has the sync pattern and a mode byte of 1 or 2, sector 16's
 * address is BCD, sector 16 is Mode 1 or Mode 2 Form 1, and the volume descriptor set reads through it. Logical sector N
 * is raw sector N, and the kind of each sector is decided from its own first 24 bytes, as the CDSECTOR plugin decides
 * it: Mode 1 (user data 2048 bytes at 16), Mode 2 whose two subheader copies agree, Form 2 when the submode's form bit
 * is set (2324 bytes at 24) and Form 1 when not (2048 bytes at 24), and Mode 2 whose copies differ, formless (2336
 * bytes at 16). Unlike CDSECTOR, which carries the last valid mode across a damaged mode byte in its sequential pass,
 * version 2 reads sectors in any order and refuses a sector it has to read that has no sync pattern or a mode byte other
 * than 1 or 2: a guess there would put a file's bytes in the wrong place.
 *
 * Every descriptor, folder and continuation area is read through Mode 1 and Form 1 sectors (any other kind there is
 * refused). A file's extents are ranges of the raw track, one per sector it lies on (two sectors' data are never
 * contiguous in a raw track, so nothing joins across sectors):
 *   - a file that lies only on Mode 1 and Form 1 sectors: each sector's 2048 bytes of user data (the last one only as
 *     far as the file goes), the same bytes a cooked image holds;
 *   - a file that lies on any Form 2 or formless sector (XA audio, STR video, often interleaved with Form 1 sectors):
 *     every one of its sectors whole but for sync and header, 2336 bytes from offset 16 (the subheader, then the
 *     data and its EDC), whatever the length its directory record gives. This is the 2336-byte sector form PS1 tools
 *     (psxrip, dumpsxiso, jPSXdec, mkpsxiso) read and write such files in: the subheader is what tells an XA player a
 *     sector's channel and coding and a video sector from an audio one, and without it the 2324-byte data of a mixed
 *     file could not be taken apart again. A cooked view of the same disc (CDSECTOR's content) holds zeros in a Form 2
 *     sector's place, so these files have no cooked counterpart to agree with; their Form 1 sectors' user data is in
 *     both, at offset 8 of each 2336-byte piece.
 * Memory stays linear in the track: one byte per sector for the kinds already read, and the extents of one member.
 *
 * VERSION 3 is version 2 (and so version 1 on a cooked image) that also reads a raw track whose sectors are each
 * followed by 96 bytes of subchannel, 2448 bytes apart, as Alcohol 120% keeps a disc in an .mdf. The stride is decided
 * by where the sync pattern comes again: a raw track has it at byte 0, and at byte 2352 (a stride of 2352) or at byte
 * 2448 (2448). It must be at exactly one of the two, since a track that has it at both, or at neither, cannot say which
 * it is, and is refused. Everything else is version 2's rule, at the stride: the size a whole number of sectors, the
 * first 17 sectors' sync and mode, sector 16's address and kind, the sectors' kinds, the extents. A sector's subchannel
 * bytes are never part of a file: a whole Form 2 sector is still its 2336 bytes from offset 16.
 *
 * VERSION 4 is version 3 (the image cooked, or a raw track of 2352 or 2448-byte sectors, decided as version 3 decides
 * it), except for a FILE that lies, even in part, where no data can be read for it: on a raw track sector that has no
 * sync pattern or a mode byte other than 1 or 2 (copy-protected discs, SafeDisc's among them, put such sectors under
 * files on purpose), or past the image's end. Versions 2 and 3 refuse the whole listing over such a file, and versions
 * 1 to 3 cut a file at the image's end; version 4 leaves the file OUT of the listing, since its bytes are not there to be
 * served, and lists every other member as version 3 would: the same paths (names are made unique before any file is
 * left out, so a file beside a left-out one keeps the name version 3 gives it) and the same extents. A file of no bytes
 * has no blocks and is never left out. Folders are as before: a folder that does not read through Mode 1 or Form 1
 * sectors, or runs past the image's end, still refuses the listing. The blocks looked at for every file together are
 * bounded by VG_MAX_EXTENTS, as listed extents are.
 *
 * What was left out. The ABI has no channel for a warning beside a listing that succeeds, so a listing that leaves files
 * out succeeds without a word (err untouched), and the left-out files show as the paths that are not there. When files
 * were left out and no file or link remains to be listed, the listing is refused instead (an image of nothing but
 * folders is not a reading of it), and err names the left-out paths in bytewise order, as many as it holds.
 *
 * VERSION 5 is version 4, except that a volume descriptor set may end without a terminator: at the first sector after a
 * primary volume descriptor that is not a descriptor, when that sector is nothing but zeros and the primary descriptor's
 * logical blocks are 2048 bytes (System Shock's CD, SYSTEMSHOCK.BIN of the 2015 Steam release: its sector 17 is blank).
 * Versions 1 to 4 refuse such an image. An image whose set ends in a terminator lists exactly as in version 4.
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SECTOR 2048u
#define FIRST_DESCRIPTOR 16u
#define MAX_DESCRIPTORS 256u          /* how many volume descriptors are looked through for the set's terminator */
#define MAX_CE_HOPS 32u               /* continuation areas followed for one record */
#define MAX_RENAME_ROUNDS 8           /* rounds of renaming before clashing names are refused */
#define MAX_NAME_BYTES (256u << 20)   /* every name and link target together */
#define TMP_BYTES (4u * VG_MAX_PATH + 64u)
#define RAW_SECTOR 2352u
#define RAW_SECTOR_SUB 2448u          /* a raw sector and its 96 bytes of subchannel (version 3) */
#define MAX_RAW_SECTORS 450000u       /* 100 minutes of 75 frames: the largest address a CD header can write */
#define NONE UINT32_MAX

/* a directory record's file flags */
#define F_DIR 0x02
#define F_ASSOC 0x04
#define F_MULTI 0x80                  /* not the file's final directory record */

/* One directory record's share of a file: where its data begins, how long it is, and its interleaving. */
typedef struct {
    uint64_t at;
    uint32_t len;
    uint8_t fus, igs;                 /* file unit size and interleave gap, in blocks (both 0: not interleaved) */
} part;

typedef struct {
    uint32_t parent;
    uint32_t name, namelen;           /* in the name arena, NUL-terminated */
    uint32_t link, linklen;           /* a link's target in the arena, or NONE */
    uint32_t part, nparts;            /* a file's record parts */
    uint32_t child, nchild;           /* a folder's children: contiguous, since a folder's records are read at once */
    uint32_t ordinal;                 /* the record's place among its folder's records, from 1 */
    uint32_t version;                 /* the identifier's version number, when hasver */
    uint64_t dirat;                   /* a folder: where its records begin, and how many bytes they take */
    uint32_t dirlen;
    uint64_t size;
    uint16_t pathlen, depth;          /* the path's bytes; a folder's depth (the root is 0) */
    uint8_t kind, assoc, hasver;
    uint8_t out;                      /* version 4: a file left out (its blocks are not all data sectors) */
} node;

/* the kinds of a raw track's sectors (version 2) */
enum { K_UNREAD = 0, K_MODE1, K_FORM1, K_FORM2, K_FORMLESS, K_BAD };

/* A raw track read as cooked: the raw reader, its stride (2352, or 2448 with subchannel: version 3), its sectors, and
 * each sector's kind once read (NULL: read every time). */
typedef struct {
    const vg_reader *raw;
    uint32_t stride;
    uint64_t nsec;
    unsigned char *kinds;
} rawmap;

typedef struct {
    const vg_reader *r;               /* the image as cooked: the container itself, or the raw track through cooked_read */
    uint64_t size;
    rawmap *raw;                      /* version 2 on a raw track, else NULL */
    vg_reader cooked;
    vg_extent *cext;                  /* one file's extents as ranges of the cooked image, before they become raw */
    size_t capcext;
    char *err;
    size_t errlen;
    int v4;                           /* version 4: a file whose blocks do not all read is left out, not refused */
    int loose;                        /* version 5: a descriptor set may end at a zeroed sector, no terminator */
    uint64_t checked;                 /* version 4: the blocks looked at for every file together */
    uint32_t *left;                   /* version 4: the left-out files' paths, in the name arena */
    size_t nleft, capleft;

    int joliet, rr;                   /* the tree read; whether Rock Ridge names it */
    unsigned skip;                    /* the SP entry's count of bytes to skip at the start of each system use area */

    node *nodes;
    size_t nnodes, capnodes;
    part *parts;
    size_t nparts, capparts;
    char *names;
    size_t nnames, capnames;
    uint64_t *seen;                   /* the folders entered, by first byte + 1 (0: a free slot) */
    size_t nseen, capseen;
    uint64_t extents, dirbytes, cebytes;
    unsigned maxdepth;

    /* one record's Rock Ridge entries */
    char *nm, *sl;
    size_t nmlen, sllen;
    int has_nm, nm_long, has_sl, sl_abs, sl_sep, sl_long, re, cl, rrip;
    uint32_t cl_lba;

    char *tmp;
    uint32_t *idx, *idx2;
    size_t capidx;
    vg_extent *ext;
    size_t capext;
    unsigned char sec[SECTOR], ce[SECTOR], clsec[SECTOR];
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

/* ---- a raw track (version 2) ------------------------------------------------------------------------------------ */

static const unsigned char sync_pattern[12] = { 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0 };

/* The kind of raw sector `sec`, from its first 24 bytes (the rule at the top of this file). */
static unsigned sector_kind(rawmap *m, uint64_t sec)
{
    if (sec >= m->nsec) return K_BAD;
    if (m->kinds && m->kinds[sec]) return m->kinds[sec];
    unsigned char h[24];
    unsigned k;
    if (rd(m->raw, sec * m->stride, h, sizeof h) || memcmp(h, sync_pattern, 12) != 0) k = K_BAD;
    else if (h[15] == 1) k = K_MODE1;
    else if (h[15] != 2) k = K_BAD;
    else if (memcmp(h + 16, h + 20, 4) != 0) k = K_FORMLESS;
    else k = (h[18] & 0x20) ? K_FORM2 : K_FORM1;
    if (m->kinds) m->kinds[sec] = (unsigned char)k;
    return k;
}

/* The cooked image of a raw track: logical sector N is raw sector N's 2048 bytes of user data, and only a Mode 1 or
 * Form 1 sector has them (anything else read through here does not read). */
static int cooked_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    rawmap *m = ctx;
    unsigned char *o = buf;
    while (n) {
        uint64_t sec = at / SECTOR;
        size_t in = (size_t)(at % SECTOR), l = SECTOR - in < n ? SECTOR - in : n;
        unsigned k = sector_kind(m, sec);
        if (k != K_MODE1 && k != K_FORM1) return VG_ERR;
        if (rd(m->raw, sec * m->stride + (k == K_MODE1 ? 16 : 24) + in, o, l)) return VG_ERR;
        o += l;
        at += l;
        n -= l;
    }
    return VG_OK;
}

static int bcd_ok(unsigned b, unsigned below) { return (b >> 4) <= 9 && (b & 15) <= 9 && (b >> 4) * 10 + (b & 15) < below; }

/* Whether the container looks like a raw track of sectors `stride` bytes apart (the rule at the top); *nsec is its
 * count of sectors. */
static int raw_track(const vg_reader *c, uint32_t stride, uint64_t *nsec)
{
    if (c->size % stride || c->size / stride < FIRST_DESCRIPTOR + 2 || c->size / stride > MAX_RAW_SECTORS) return 0;
    *nsec = c->size / stride;
    unsigned char h[24];
    for (uint64_t sec = 0; sec <= FIRST_DESCRIPTOR; ++sec)
        if (rd(c, sec * stride, h, sizeof h) || memcmp(h, sync_pattern, 12) != 0 || (h[15] != 1 && h[15] != 2)) return 0;
    if (!bcd_ok(h[12], 100) || !bcd_ok(h[13], 60) || !bcd_ok(h[14], 75)) return 0;
    rawmap m = { c, stride, *nsec, NULL };
    unsigned k = sector_kind(&m, FIRST_DESCRIPTOR);
    return k == K_MODE1 || k == K_FORM1;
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

/* One code point as UTF-8, with the characters a path part may not hold made '_'. */
static size_t put_cp(char *o, uint32_t cp)
{
    if (cp == 0 || cp == '/' || cp == '\\' || cp == '\t' || cp == '\r' || cp == '\n') cp = '_';
    if (cp < 0x80) { o[0] = (char)cp; return 1; }
    if (cp < 0x800) { o[0] = (char)(0xC0 | cp >> 6); o[1] = (char)(0x80 | (cp & 0x3F)); return 2; }
    if (cp < 0x10000) {
        o[0] = (char)(0xE0 | cp >> 12); o[1] = (char)(0x80 | (cp >> 6 & 0x3F)); o[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    o[0] = (char)(0xF0 | cp >> 18); o[1] = (char)(0x80 | (cp >> 12 & 0x3F));
    o[2] = (char)(0x80 | (cp >> 6 & 0x3F)); o[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

/* The length of the well-formed UTF-8 sequence at p (its code point in *cp), or 0 when there is none there. */
static size_t utf8_seq(const unsigned char *p, size_t n, uint32_t *cp)
{
    unsigned c = p[0];
    size_t l;
    uint32_t v, min;
    if (c < 0x80) { *cp = c; return 1; }
    if (c >= 0xC2 && c <= 0xDF) { l = 2; v = c & 0x1F; min = 0x80; }
    else if (c >= 0xE0 && c <= 0xEF) { l = 3; v = c & 0x0F; min = 0x800; }
    else if (c >= 0xF0 && c <= 0xF4) { l = 4; v = c & 0x07; min = 0x10000; }
    else return 0;
    if (l > n) return 0;
    for (size_t i = 1; i < l; ++i) {
        if ((p[i] & 0xC0) != 0x80) return 0;
        v = v << 6 | (p[i] & 0x3F);
    }
    if (v < min || v > 0x10FFFF || (v >= 0xD800 && v < 0xE000)) return 0;
    *cp = v;
    return l;
}

/* Bytes as UTF-8: well-formed UTF-8 as it is, any other byte taken as Latin-1. Writes at most 2n bytes. */
static size_t conv_bytes(char *o, const unsigned char *p, size_t n)
{
    size_t k = 0;
    for (size_t i = 0; i < n;) {
        uint32_t cp;
        size_t l = utf8_seq(p + i, n - i, &cp);
        if (!l) { cp = p[i]; l = 1; }
        k += put_cp(o + k, cp);
        i += l;
    }
    return k;
}

/* A Joliet identifier (UCS-2 big-endian, surrogate pairs joined) as UTF-8. Writes at most 1.5n + 3 bytes. */
static size_t conv_ucs2(char *o, const unsigned char *p, size_t n)
{
    size_t k = 0;
    for (size_t i = 0; i + 1 < n; i += 2) {
        uint32_t u = (uint32_t)p[i] << 8 | p[i + 1];
        if (u >= 0xD800 && u < 0xDC00 && i + 3 < n) {
            uint32_t v = (uint32_t)p[i + 2] << 8 | p[i + 3];
            if (v >= 0xDC00 && v < 0xE000) { u = 0x10000 + ((u - 0xD800) << 10) + (v - 0xDC00); i += 2; }
            else u = 0xFFFD;
        } else if (u >= 0xD800 && u < 0xE000) u = 0xFFFD;
        k += put_cp(o + k, u);
    }
    return k;
}

/* Where a name ends without its version (";" and 1 to 5 digits at its end); *has and *v say whether it had one, and
 * which. ECMA-119 versions run from 1 to 32767, so more digits are not a version but part of the name. */
static size_t cut_version(const char *p, size_t n, uint8_t *has, uint32_t *v)
{
    size_t i = n;
    while (i > 0 && p[i - 1] >= '0' && p[i - 1] <= '9') --i;
    *has = 0;
    *v = 0;
    if (n - i < 1 || n - i > 5 || i == 0 || p[i - 1] != ';') return n;
    for (size_t j = i; j < n; ++j) *v = *v * 10 + (uint32_t)(p[j] - '0');
    *has = 1;
    return i - 1;
}

/* ---- folders already entered ------------------------------------------------------------------------------------ */

/* 1 when a folder beginning at `at` was entered before, 0 when it is now recorded, VG_ERR when out of memory */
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

/* ---- Rock Ridge ------------------------------------------------------------------------------------------------- */

static void nm_add(st *s, const unsigned char *p, size_t n)
{
    if (s->nmlen + n > VG_MAX_PATH) { s->nm_long = 1; return; }
    memcpy(s->nm + s->nmlen, p, n);
    s->nmlen += n;
}

/* One component's text onto the link target, as UTF-8 with the bytes a path part may not hold made '_' (a '/' among
 * them too: it is one component). The buffer holds 2 * VG_MAX_PATH bytes, room for any target that can be kept. */
static void sl_add(st *s, const unsigned char *p, size_t n)
{
    if (s->sllen + 2 * n + 1 > 2 * VG_MAX_PATH) { s->sl_long = 1; return; }
    if (s->sl_sep) s->sl[s->sllen++] = '/';
    s->sllen += conv_bytes(s->sl + s->sllen, p, n);
}

/* One SL entry's components: joined by '/', except where a component says it continues in the next one. A component
 * of no text adds nothing, not even a separator, so a target never begins with '/' nor holds "//". */
static void sl_entry(st *s, const unsigned char *e, unsigned len)
{
    for (unsigned j = 5; j + 2 <= len;) {
        unsigned cf = e[j], cl = e[j + 1];
        if (j + 2 + cl > len) break;
        if (cf & 0x38) {
            /* the root (or the volume's or the host's root): an absolute target, read as relative to the image's root */
            if (s->sllen == 0) s->sl_abs = 1;
            s->sl_sep = 0;
        } else if (cf & 0x06 || cl) {
            sl_add(s, cf & 0x02 ? (const unsigned char *)"." : cf & 0x04 ? (const unsigned char *)".." : e + j + 2,
                   cf & 0x02 ? 1 : cf & 0x04 ? 2 : cl);
            s->sl_sep = !(cf & 0x01) || (cf & 0x06);
        }
        j += 2 + cl;
    }
}

/* The system use area of one record (and the continuation areas it leads to): its NM name, SL target, RE and CL
 * entries, and whether it shows Rock Ridge in use (ER naming RRIP, RR, PX). A damaged entry ends the area. */
static int parse_su(st *s, const unsigned char *p, size_t n)
{
    s->nmlen = s->sllen = 0;
    s->has_nm = s->nm_long = s->has_sl = s->sl_abs = s->sl_sep = s->sl_long = s->re = s->cl = 0;
    for (unsigned hops = 0;; ++hops) {
        int ce = 0;
        uint32_t ce_blk = 0, ce_off = 0, ce_len = 0;
        for (size_t i = 0; i + 4 <= n;) {
            const unsigned char *e = p + i;
            unsigned len = e[2];
            if (len < 4 || len > n - i) break;
            i += len;
            if (e[0] == 'S' && e[1] == 'T') return VG_OK;
            if (e[0] == 'N' && e[1] == 'M') {
                /* CURRENT and PARENT name the folder itself and its parent, which are not members */
                if (len >= 5 && !(e[4] & 0x06)) { nm_add(s, e + 5, len - 5); s->has_nm = 1; }
            } else if (e[0] == 'S' && e[1] == 'L') {
                if (len >= 5) { s->has_sl = 1; sl_entry(s, e, len); }
            } else if (e[0] == 'R' && e[1] == 'E') {
                s->re = 1;
            } else if (e[0] == 'C' && e[1] == 'L') {
                if (len >= 12) { s->cl = 1; s->cl_lba = le32(e + 4); }
            } else if (e[0] == 'C' && e[1] == 'E') {
                if (len >= 28) { ce = 1; ce_blk = le32(e + 4); ce_off = le32(e + 12); ce_len = le32(e + 20); }
            } else if ((e[0] == 'R' && e[1] == 'R') || (e[0] == 'P' && e[1] == 'X')) {
                s->rrip = 1;
            } else if (e[0] == 'E' && e[1] == 'R') {
                unsigned idl = len >= 8 ? e[4] : 0;
                if (idl && 8 + idl <= len &&
                    ((idl == 10 && (memcmp(e + 8, "RRIP_1991A", 10) == 0 || memcmp(e + 8, "IEEE_P1282", 10) == 0)) ||
                     (idl == 9 && memcmp(e + 8, "IEEE_1282", 9) == 0)))
                    s->rrip = 1;
            }
        }
        /* A continuation area lies within one logical block (as Linux also requires); one that does not, or that
         * lies past the image's end, ends the area like any other damaged entry. */
        if (!ce || hops >= MAX_CE_HOPS || ce_off >= SECTOR || ce_len > SECTOR - ce_off || ce_len == 0) return VG_OK;
        s->cebytes += ce_len;
        if (s->cebytes > s->size) return fail(s, "the Rock Ridge continuation areas add up to more than the image holds");
        if (rd(s->r, (uint64_t)ce_blk * SECTOR + ce_off, s->ce, ce_len)) return VG_OK;
        p = s->ce;
        n = ce_len;
    }
}

/* ---- the extents of a file -------------------------------------------------------------------------------------- */

/* The extents of one record part, cut at the image's end, into out (when not NULL); returns how many, adds the bytes. */
static uint64_t part_extents(const part *p, uint64_t size, vg_extent *out, uint64_t *bytes)
{
    uint64_t at = p->at, left = p->len, cnt = 0;
    uint64_t unit = p->fus && p->igs ? (uint64_t)p->fus * SECTOR : left;
    uint64_t step = unit + (uint64_t)(p->fus ? p->igs : 0) * SECTOR;
    while (left > 0 && at < size) {
        uint64_t n = unit < left ? unit : left;
        uint64_t m = n < size - at ? n : size - at;
        if (out) { out[cnt].at = at; out[cnt].n = m; }
        ++cnt;
        *bytes += m;
        if (m < n) break;
        left -= n;
        at += step;
    }
    return cnt;
}

/* A file's extents (into out, when not NULL; *cnt of them, *bytes in all): its parts' ranges of the image, or on a raw
 * track the same sectors as ranges of the raw track (the rule at the top of this file). */
static int file_extents(st *s, const node *nd, vg_extent *out, uint64_t *cnt, uint64_t *bytes)
{
    *cnt = *bytes = 0;
    if (!s->raw) {
        for (uint32_t k = 0; k < nd->nparts; ++k)
            *cnt += part_extents(&s->parts[nd->part + k], s->size, out ? out + *cnt : NULL, bytes);
        return VG_OK;
    }
    uint64_t nce = 0, cb = 0;
    for (uint32_t k = 0; k < nd->nparts; ++k) nce += part_extents(&s->parts[nd->part + k], s->size, NULL, &cb);
    if (grow(s, (void **)&s->cext, &s->capcext, (size_t)nce + 1, sizeof *s->cext)) return VG_ERR;
    nce = 0;
    for (uint32_t k = 0; k < nd->nparts; ++k) nce += part_extents(&s->parts[nd->part + k], s->size, s->cext + nce, &cb);

    /* whether the file lies on any sector that is not Mode 1 or Form 1: then every sector of it is taken whole */
    int whole = 0;
    for (uint64_t i = 0; i < nce; ++i)
        for (uint64_t sec = s->cext[i].at / SECTOR; sec <= (s->cext[i].at + s->cext[i].n - 1) / SECTOR; ++sec) {
            unsigned k = sector_kind(s->raw, sec);
            if (k == K_BAD) return fail(s, "a file lies on raw sector %llu, which has no sync pattern or no mode 1 or 2", (unsigned long long)sec);
            if (k != K_MODE1 && k != K_FORM1) whole = 1;
        }
    vg_extent cur = { 0, 0 };
    for (uint64_t i = 0; i < nce; ++i) {
        uint64_t at = s->cext[i].at, end = at + s->cext[i].n;
        for (uint64_t sec = at / SECTOR; sec * SECTOR < end; ++sec) {
            vg_extent x;
            if (whole) {
                x.at = sec * s->raw->stride + 16;
                x.n = RAW_SECTOR - 16;
            } else {
                uint64_t lo = sec * SECTOR > at ? sec * SECTOR : at, hi = (sec + 1) * SECTOR < end ? (sec + 1) * SECTOR : end;
                x.at = sec * s->raw->stride + (sector_kind(s->raw, sec) == K_MODE1 ? 16 : 24) + (lo - sec * SECTOR);
                x.n = hi - lo;
            }
            *bytes += x.n;
            if (cur.n && cur.at + cur.n == x.at) { cur.n += x.n; continue; }
            if (cur.n) { if (out) out[*cnt] = cur; ++*cnt; }
            cur = x;
        }
    }
    if (cur.n) { if (out) out[*cnt] = cur; ++*cnt; }
    return VG_OK;
}

/* Version 4: 1 when every block a file's records name lies within the image and, on a raw track, on a sector with
 * the sync pattern and a mode byte of 1 or 2; 0 when not (the file is left out); VG_ERR when the blocks looked at for
 * every file together pass VG_MAX_EXTENTS. Its walk is part_extents', without the cut at the image's end. */
static int file_whole(st *s, const node *nd)
{
    for (uint32_t k = 0; k < nd->nparts; ++k) {
        const part *p = &s->parts[nd->part + k];
        uint64_t at = p->at, left = p->len;
        uint64_t unit = p->fus && p->igs ? (uint64_t)p->fus * SECTOR : left;
        uint64_t step = unit + (uint64_t)(p->fus ? p->igs : 0) * SECTOR;
        while (left > 0) {
            uint64_t n = unit < left ? unit : left;
            if (at >= s->size || n > s->size - at) return 0;
            uint64_t first = at / SECTOR, last = (at + n - 1) / SECTOR;
            s->checked += s->raw ? last - first + 1 : 1;
            if (s->checked > VG_MAX_EXTENTS) return fail(s, "the files lie on more than %u blocks together", VG_MAX_EXTENTS);
            if (s->raw)
                for (uint64_t sec = first; sec <= last; ++sec)
                    if (sector_kind(s->raw, sec) == K_BAD) return 0;
            left -= n;
            at += step;
        }
    }
    return 1;
}

/* Version 4: the path of folder di's child i (a file left out) kept for the note a refusal gives. */
static int keep_left_out(st *s, uint32_t di, size_t i)
{
    const node *nd = &s->nodes[i];
    size_t pl = (size_t)s->nodes[di].pathlen + (di ? 1 : 0) + nd->namelen;   /* at most 2 * VG_MAX_PATH + 1 */
    size_t pos = pl - nd->namelen;
    memcpy(s->tmp + pos, s->names + nd->name, nd->namelen);
    for (uint32_t d = di; d != 0; d = s->nodes[d].parent) {
        s->tmp[--pos] = '/';
        pos -= s->nodes[d].namelen;
        memcpy(s->tmp + pos, s->names + s->nodes[d].name, s->nodes[d].namelen);
    }
    uint32_t off;
    if (arena_put(s, s->tmp, pl, &off)) return VG_ERR;
    if (grow(s, (void **)&s->left, &s->capleft, s->nleft + 1, sizeof *s->left)) return VG_ERR;
    s->left[s->nleft++] = off;
    return VG_OK;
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
    if (x->assoc != y->assoc) return !x->assoc;
    uint32_t vx = x->hasver ? x->version : 0, vy = y->hasver ? y->version : 0;
    if (vx != vy) return vx > vy;
    return x->ordinal < y->ordinal;
}

static int rename_node(st *s, uint32_t i, int round)
{
    node *nd = &s->nodes[i];
    size_t n = nd->namelen;
    memcpy(s->tmp, s->names + nd->name, n);
    if (round == 0) n += (size_t)snprintf(s->tmp + n, 16, ";%u", nd->hasver ? nd->version : nd->ordinal);
    else n += (size_t)snprintf(s->tmp + n, 16, "~%u", nd->ordinal);
    if (n > VG_MAX_PATH) return fail(s, "a renamed duplicate's name is longer than a path may be");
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
                if (round >= MAX_RENAME_ROUNDS) return fail(s, "records in one folder keep giving one name: \"%s\"", s->names + s->nodes[s->idx[i]].name);
                clash = 1;
                uint32_t w = s->idx[i];
                for (size_t k = i + 1; k < j; ++k)
                    if (keeps_name(s, s->idx[k], w)) w = s->idx[k];
                for (size_t k = i; k < j; ++k)
                    if (s->idx[k] != w && rename_node(s, s->idx[k], round)) return VG_ERR;
            }
            i = j;
        }
        if (!clash) return VG_OK;
    }
}

/* ---- reading the tree ------------------------------------------------------------------------------------------- */

static int add_part(st *s, const part *p)
{
    if (s->nparts >= VG_MAX_EXTENTS) return fail(s, "more than %u file records", VG_MAX_EXTENTS);
    if (grow(s, (void **)&s->parts, &s->capparts, s->nparts + 1, sizeof *s->parts)) return VG_ERR;
    s->parts[s->nparts++] = *p;
    return VG_OK;
}

/* A record's name into the arena: the Rock Ridge NM, the Joliet name or the ISO name (the rule at the top). */
static int record_name(st *s, node *nd, const unsigned char *id, unsigned nl, int isdir)
{
    size_t n;
    if (s->joliet) {
        n = conv_ucs2(s->tmp, id, nl);
        size_t cut = cut_version(s->tmp, n, &nd->hasver, &nd->version);
        if (!isdir) n = cut;
    } else {
        n = conv_bytes(s->tmp, id, nl);
        size_t cut = cut_version(s->tmp, n, &nd->hasver, &nd->version);
        if (!isdir) {
            n = cut;
            if (n > 0 && s->tmp[n - 1] == '.') --n;
        }
        if (s->rr && s->has_nm) {
            if (s->nm_long) return fail(s, "a Rock Ridge name is longer than a path may be");
            n = conv_bytes(s->tmp, (const unsigned char *)s->nm, s->nmlen);
        }
    }
    if (n == 0 || (n == 1 && s->tmp[0] == '.')) { s->tmp[0] = '_'; n = 1; }
    else if (n == 2 && s->tmp[0] == '.' && s->tmp[1] == '.') { s->tmp[0] = s->tmp[1] = '_'; }
    if (n > VG_MAX_PATH) return fail(s, "a name is longer than a path may be");
    if (arena_put(s, s->tmp, n, &nd->name)) return VG_ERR;
    nd->namelen = (uint32_t)n;
    return VG_OK;
}

/* A symbolic link's target into the arena, relative (an absolute one read from the image's root). */
static int link_target(st *s, node *nd, unsigned depth)
{
    if (s->sl_long) return fail(s, "a symbolic link's target is longer than a path may be");
    size_t n = 0;
    if (s->sl_abs) {
        if ((size_t)depth * 3 > VG_MAX_PATH) return fail(s, "a symbolic link's target is longer than a path may be");
        for (unsigned i = 0; i < depth; ++i) { memcpy(s->tmp + n, "../", 3); n += 3; }
    }
    if (s->sllen > VG_MAX_PATH) return fail(s, "a symbolic link's target is longer than a path may be");
    memcpy(s->tmp + n, s->sl, s->sllen);   /* already UTF-8, its components made safe as they were read */
    if (s->sllen == 0 && n > 0) --n;       /* the root itself: "../.." rather than "../../" */
    n += s->sllen;
    if (n == 0) s->tmp[n++] = '.';
    if (n > VG_MAX_PATH) return fail(s, "a symbolic link's target is longer than a path may be");
    if (arena_put(s, s->tmp, n, &nd->link)) return VG_ERR;
    nd->linklen = (uint32_t)n;
    return VG_OK;
}

/* Where a relocated folder's records are: its own "." record, at the block a CL entry names. */
static int relocated(st *s, uint64_t *at, uint32_t *len)
{
    const unsigned char *r = s->clsec;
    if (rd(s->r, (uint64_t)s->cl_lba * SECTOR, s->clsec, 34) || r[0] < 34 || r[32] != 1 || r[33] != 0 || !(r[25] & F_DIR))
        return fail(s, "a Rock Ridge CL entry names no folder");
    *at = ((uint64_t)le32(r + 2) + r[1]) * SECTOR;
    *len = le32(r + 10);
    return VG_OK;
}

/* Every record of the folder di, as its children (contiguous, at the end of the nodes). */
static int read_dir(st *s, uint32_t di)
{
    uint64_t at = s->nodes[di].dirat;
    uint32_t len = s->nodes[di].dirlen;
    unsigned depth = s->nodes[di].depth;
    if (at > s->size || len > s->size - at) return fail(s, "a folder's records run past the image's end");
    s->dirbytes += len;
    if (s->dirbytes > s->size) return fail(s, "the folders' records add up to more than the image holds (folders overlap)");

    size_t first = s->nnodes;
    uint32_t pend = NONE, ordinal = 0;
    unsigned char previd[256];
    unsigned prevnl = 0;
    for (uint32_t off = 0; off < len; off += SECTOR) {
        uint32_t n = len - off < SECTOR ? len - off : SECTOR;
        if (rd(s->r, at + off, s->sec, n)) return fail(s, "a folder's records do not read");
        for (uint32_t pos = 0; pos < n;) {
            unsigned L = s->sec[pos];
            if (L == 0) break;                        /* the rest of the sector is unused */
            if (L < 34 || pos + L > n) return fail(s, "a directory record runs past the end of its sector");
            const unsigned char *rec = s->sec + pos;
            pos += L;
            unsigned nl = rec[32];
            if (33 + nl > L) return fail(s, "a directory record's name runs past the record");
            const unsigned char *id = rec + 33;
            if (nl == 1 && id[0] <= 1) continue;      /* the folder itself and its parent */
            uint8_t flags = rec[25];
            part p = { ((uint64_t)le32(rec + 2) + rec[1]) * SECTOR, le32(rec + 10), rec[26], rec[27] };

            /* the next record of a multi-extent file: the same identifier, right after the one before */
            if (pend != NONE && !(flags & F_DIR) && nl == prevnl && memcmp(id, previd, nl) == 0) {
                if (add_part(s, &p)) return VG_ERR;
                s->nodes[pend].nparts++;
                if (!(flags & F_MULTI)) pend = NONE;
                continue;
            }
            pend = NONE;

            int isdir = (flags & F_DIR) != 0;
            if (s->rr) {
                /* the system use area follows the name (and its padding byte, after a name of even length) */
                unsigned su = 33 + nl + !(nl & 1) + s->skip;
                if (su > L) su = L;
                if (parse_su(s, rec + su, L - su)) return VG_ERR;
                if (s->re) continue;                  /* a relocated folder: listed where its CL entry stands */
            }
            if (s->nnodes - 1 >= VG_MAX_MEMBERS) return fail(s, "more than %u members", VG_MAX_MEMBERS);
            node nd;
            memset(&nd, 0, sizeof nd);
            nd.parent = di;
            nd.link = NONE;
            nd.ordinal = ++ordinal;
            nd.assoc = (flags & F_ASSOC) != 0;
            if (s->rr && s->cl) {
                if (relocated(s, &p.at, &p.len)) return VG_ERR;
                isdir = 1;
            }
            if (record_name(s, &nd, id, nl, isdir)) return VG_ERR;
            if (isdir) {
                nd.kind = VG_DIR;
                nd.dirat = p.at;
                nd.dirlen = p.len;
                nd.depth = (uint16_t)(depth + 1);
                if (depth + 1 > s->maxdepth) s->maxdepth = depth + 1;
                int r = seen_add(s, p.at);
                if (r < 0) return VG_ERR;
                if (r) return fail(s, "the folder \"%s\" points at records already listed (a directory loop)", s->names + nd.name);
            } else if (s->rr && s->has_sl) {
                nd.kind = VG_LINK;
                if (link_target(s, &nd, depth)) return VG_ERR;
            } else {
                nd.kind = VG_FILE;
                nd.part = (uint32_t)s->nparts;
                nd.nparts = 1;
                if (add_part(s, &p)) return VG_ERR;
                if (flags & F_MULTI) {
                    pend = (uint32_t)s->nnodes;
                    memcpy(previd, id, nl);
                    prevnl = nl;
                }
            }
            if (grow(s, (void **)&s->nodes, &s->capnodes, s->nnodes + 1, sizeof *s->nodes)) return VG_ERR;
            s->nodes[s->nnodes++] = nd;
        }
    }
    size_t last = s->nnodes;
    s->nodes[di].child = (uint32_t)first;
    s->nodes[di].nchild = (uint32_t)(last - first);

    for (size_t i = first; i < last; ++i) {
        node *nd = &s->nodes[i];
        if (nd->kind != VG_FILE) continue;
        if (s->v4) {
            int w = file_whole(s, nd);
            if (w < 0) return VG_ERR;
            if (!w) { nd->out = 1; continue; }
        }
        uint64_t cnt;
        if (file_extents(s, nd, NULL, &cnt, &nd->size)) return VG_ERR;
        s->extents += cnt;
        if (s->extents > VG_MAX_EXTENTS) return fail(s, "more than %u extents", VG_MAX_EXTENTS);
    }
    if (dedup(s, first, last)) return VG_ERR;
    for (size_t i = first; i < last; ++i) {
        size_t pl = (size_t)s->nodes[di].pathlen + (di ? 1 : 0) + s->nodes[i].namelen;
        if (s->nodes[i].out) continue;   /* version 4: not listed, so not bound by a listed path's length */
        if (pl > VG_MAX_PATH) return fail(s, "a path is longer than %u bytes", VG_MAX_PATH);
        s->nodes[i].pathlen = (uint16_t)pl;
    }
    if (s->v4) {
        /* the left-out files go, after their names took part in making the folder's names unique */
        size_t w = first;
        for (size_t i = first; i < last; ++i) {
            if (s->nodes[i].out) {
                if (keep_left_out(s, di, i)) return VG_ERR;
                continue;
            }
            s->nodes[w++] = s->nodes[i];
        }
        s->nnodes = w;
        s->nodes[di].nchild = (uint32_t)(w - first);
    }
    return VG_OK;
}

/* Whether the volume descriptor set from sector 16 holds a primary volume descriptor and ends with a terminator;
 * *pvd and *svd are the sectors of the primary and of the first Joliet supplementary descriptor (NONE: none). loose
 * (version 5): a set may also end at a sector of nothing but zeros where its terminator should be, once a primary
 * descriptor of 2048-byte logical blocks has been read (System Shock's CD, mastered with no terminator). */
static int scan_descriptors(const vg_reader *c, uint32_t *pvd, uint32_t *svd, int loose)
{
    *pvd = *svd = NONE;
    for (uint32_t i = 0; i < MAX_DESCRIPTORS; ++i) {
        uint32_t sector = FIRST_DESCRIPTOR + i;
        unsigned char b[SECTOR];
        if (rd(c, (uint64_t)sector * SECTOR, b, 91)) return 0;
        if (memcmp(b + 1, "CD001", 5) != 0) {
            if (!loose || *pvd == NONE || rd(c, (uint64_t)sector * SECTOR, b, SECTOR)) return 0;
            for (uint32_t k = 0; k < SECTOR; ++k)
                if (b[k]) return 0;
            unsigned char p[136];
            return rd(c, (uint64_t)*pvd * SECTOR, p, sizeof p) == VG_OK && le16(p + 128) == SECTOR;
        }
        if (b[0] == 1 && b[6] == 1 && *pvd == NONE) *pvd = sector;
        if (b[0] == 2 && *svd == NONE && b[88] == '%' && b[89] == '/' && (b[90] == '@' || b[90] == 'C' || b[90] == 'E'))
            *svd = sector;
        if (b[0] == 255) return *pvd != NONE;
    }
    return 0;
}

static int iso_recognise(const vg_reader *c)
{
    uint32_t pvd, svd;
    return scan_descriptors(c, &pvd, &svd, 0);
}

/* A volume descriptor's root folder: VG_ERR (and no message, the caller says what it means) when it does not read,
 * its logical blocks are not 2048 bytes, or its root record is damaged. */
static int root_of(st *s, uint32_t sector, uint64_t *at, uint32_t *len)
{
    if (rd(s->r, (uint64_t)sector * SECTOR, s->sec, SECTOR) || le16(s->sec + 128) != SECTOR) return VG_ERR;
    const unsigned char *r = s->sec + 156;
    if (r[0] < 34 || !(r[25] & F_DIR)) return VG_ERR;
    *at = ((uint64_t)le32(r + 2) + r[1]) * SECTOR;
    *len = le32(r + 10);
    return VG_OK;
}

/* Rock Ridge is in use when the root's "." record begins its system use area with SP and shows RRIP. */
static int detect_rr(st *s, uint64_t at, uint32_t len)
{
    uint32_t n = len < SECTOR ? len : SECTOR;
    if (n < 34 || rd(s->r, at, s->sec, n)) return VG_OK;
    const unsigned char *r = s->sec;
    unsigned L = r[0];
    if (L < 34 || L > n || r[32] != 1 || r[33] != 0) return VG_OK;
    const unsigned char *su = r + 34;
    unsigned sun = L - 34;
    if (sun < 7 || su[0] != 'S' || su[1] != 'P' || su[2] < 7 || su[4] != 0xBE || su[5] != 0xEF) return VG_OK;
    unsigned skip = su[6];
    s->rrip = 0;
    if (parse_su(s, su, sun)) return VG_ERR;
    if (s->rrip) { s->rr = 1; s->skip = skip; }
    return VG_OK;
}

static int load(st *s)
{
    uint32_t pvd, svd;
    if (!scan_descriptors(s->r, &pvd, &svd, s->loose)) return fail(s, "not an ISO 9660 image (no primary volume descriptor and terminator from sector 16)");
    uint64_t at;
    uint32_t len;
    if (root_of(s, pvd, &at, &len))
        return fail(s, "the primary volume descriptor does not read, is damaged, or has logical blocks of other than 2048 bytes");
    if (detect_rr(s, at, len)) return VG_ERR;
    if (!s->rr && svd != NONE) {
        /* a Joliet volume that does not read is passed over for the ISO names, which are there all the same */
        uint64_t jat;
        uint32_t jlen;
        if (root_of(s, svd, &jat, &jlen) == VG_OK) { s->joliet = 1; at = jat; len = jlen; }
    }
    node root;
    memset(&root, 0, sizeof root);
    root.parent = NONE;
    root.link = NONE;
    root.kind = VG_DIR;
    root.dirat = at;
    root.dirlen = len;
    if (arena_put(s, "", 0, &root.name)) return VG_ERR;
    if (grow(s, (void **)&s->nodes, &s->capnodes, 1, sizeof *s->nodes)) return VG_ERR;
    s->nodes[s->nnodes++] = root;
    if (seen_add(s, at) < 0) return VG_ERR;
    /* breadth first: each folder's children are appended together, after every folder already known */
    for (size_t q = 0; q < s->nnodes; ++q)
        if (s->nodes[q].kind == VG_DIR && read_dir(s, (uint32_t)q)) return VG_ERR;
    return VG_OK;
}

static int cmp_str(const void *a, const void *b) { return strcmp(*(const char *const *)a, *(const char *const *)b); }

/* Version 4, after the tree is read: refused, naming the left-out files, when files were left out and no file or link
 * remains to list (the rule at the top). */
static int nothing_left(st *s)
{
    if (!s->nleft) return VG_OK;
    for (size_t i = 0; i < s->nnodes; ++i)
        if (s->nodes[i].kind != VG_DIR) return VG_OK;
    const char **p = malloc(s->nleft * sizeof *p);
    if (!p) return fail(s, "out of memory");
    for (size_t i = 0; i < s->nleft; ++i) p[i] = s->names + s->left[i];
    qsort(p, s->nleft, sizeof *p, cmp_str);
    if (s->err && s->errlen) {
        int k = snprintf(s->err, s->errlen, "no file could be listed: %zu file%s lie%s on sectors that are not data sectors, or past the image's end:",
                         s->nleft, s->nleft == 1 ? "" : "s", s->nleft == 1 ? "s" : "");
        size_t at = k < 0 ? 0 : (size_t)k;
        for (size_t i = 0; i < s->nleft && at + 1 < s->errlen; ++i) {
            k = snprintf(s->err + at, s->errlen - at, "%s \"%s\"", i ? "," : "", p[i]);
            if (k < 0) break;
            at += (size_t)k;
        }
    }
    free(p);
    return VG_ERR;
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
        memset(&m, 0, sizeof m);
        m.path = path;
        m.kind = nd->kind;
        m.where = VG_IN_CONTAINER;
        if (nd->kind == VG_LINK) m.link = s->names + nd->link;
        if (nd->kind == VG_FILE) {
            uint64_t cnt, bytes;
            if (file_extents(s, nd, NULL, &cnt, &bytes) ||
                grow(s, (void **)&s->ext, &s->capext, (size_t)cnt + 1, sizeof *s->ext) ||
                file_extents(s, nd, s->ext, &cnt, &bytes)) { rc = VG_ERR; goto out; }
            m.size = bytes;
            m.nextents = (size_t)cnt;
            m.extents = cnt ? s->ext : NULL;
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

/* The listing of an image as cooked (c), or as the raw track behind it (raw, version 2); mode: V4 (version 4's rule)
 * and LOOSE (version 5's descriptor set). */
#define MODE_V4 1
#define MODE_LOOSE 2
static int list_image(const vg_reader *c, rawmap *raw, int mode, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    st *s = calloc(1, sizeof *s);
    if (!s) {
        if (err && errlen) snprintf(err, errlen, "out of memory");
        return VG_ERR;
    }
    s->r = c;
    s->size = c->size;
    s->raw = raw;
    s->v4 = (mode & MODE_V4) != 0;
    s->loose = (mode & MODE_LOOSE) != 0;
    s->err = err;
    s->errlen = errlen;
    s->nm = malloc(VG_MAX_PATH + 1);
    s->sl = malloc(2 * VG_MAX_PATH);
    s->tmp = malloc(TMP_BYTES);
    int rc = s->nm && s->sl && s->tmp ? load(s) : fail(s, "out of memory");
    if (rc == VG_OK && s->v4) rc = nothing_left(s);
    if (rc == VG_OK) rc = emit(s, fn, user);
    free(s->cext);
    free(s->nodes);
    free(s->parts);
    free(s->names);
    free(s->seen);
    free(s->nm);
    free(s->sl);
    free(s->tmp);
    free(s->idx);
    free(s->idx2);
    free(s->ext);
    free(s->left);
    free(s);
    return rc;
}

static int iso_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    return list_image(c, NULL, 0, fn, user, err, errlen);
}

/* versions 2 and 3: as cooked when the image is one, else as a raw track of the given stride (0: none) */
static int recognise_raw(const vg_reader *c, uint32_t stride, int loose)
{
    uint32_t pvd, svd;
    uint64_t nsec;
    if (scan_descriptors(c, &pvd, &svd, loose)) return 1;
    if (!stride || !raw_track(c, stride, &nsec)) return 0;
    rawmap m = { c, stride, nsec, NULL };
    vg_reader cooked = { &m, nsec * SECTOR, cooked_read };
    return scan_descriptors(&cooked, &pvd, &svd, loose);
}

static int list_raw(const vg_reader *c, uint32_t stride, int mode, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint32_t pvd, svd;
    uint64_t nsec;
    if (scan_descriptors(c, &pvd, &svd, (mode & MODE_LOOSE) != 0) || !stride || !raw_track(c, stride, &nsec))
        return list_image(c, NULL, mode, fn, user, err, errlen);
    rawmap m = { c, stride, nsec, calloc((size_t)nsec, 1) };
    if (!m.kinds) {
        if (err && errlen) snprintf(err, errlen, "out of memory");
        return VG_ERR;
    }
    vg_reader cooked = { &m, nsec * SECTOR, cooked_read };
    int rc = list_image(&cooked, &m, mode, fn, user, err, errlen);
    free(m.kinds);
    return rc;
}

static int iso_recognise2(const vg_reader *c) { return recognise_raw(c, RAW_SECTOR, 0); }

static int iso_list2(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    return list_raw(c, RAW_SECTOR, 0, fn, user, err, errlen);
}

/* Version 3's stride: 2352 or 2448, by where the sync pattern comes again after byte 0; 0 when it says neither or both. */
static uint32_t raw_stride(const vg_reader *c)
{
    unsigned char h[12];
    int at0 = rd(c, 0, h, 12) == VG_OK && memcmp(h, sync_pattern, 12) == 0;
    int at2352 = rd(c, RAW_SECTOR, h, 12) == VG_OK && memcmp(h, sync_pattern, 12) == 0;
    int at2448 = rd(c, RAW_SECTOR_SUB, h, 12) == VG_OK && memcmp(h, sync_pattern, 12) == 0;
    if (!at0 || at2352 == at2448) return 0;
    return at2352 ? RAW_SECTOR : RAW_SECTOR_SUB;
}

static int iso_recognise3(const vg_reader *c) { return recognise_raw(c, raw_stride(c), 0); }

static int iso_list3(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    return list_raw(c, raw_stride(c), 0, fn, user, err, errlen);
}

static int iso_list4(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    return list_raw(c, raw_stride(c), MODE_V4, fn, user, err, errlen);
}

/* ---- version 5 ---------------------------------------------------------------------------------------------------- */
static int iso_recognise5(const vg_reader *c) { return recognise_raw(c, raw_stride(c), 1); }

static int iso_list5(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    return list_raw(c, raw_stride(c), MODE_V4 | MODE_LOOSE, fn, user, err, errlen);
}

const vg_plugin vg_plugin_iso9660 = {
    VG_PLUGIN_ABI,
    "ISO9660",
    1,
    "ISO 9660 file system (levels 1 to 3, multi-extent and interleaved files), with Rock Ridge and Joliet names",
    iso_recognise,
    iso_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

const vg_plugin vg_plugin_iso9660v2 = {
    VG_PLUGIN_ABI,
    "ISO9660",
    2,
    "ISO 9660 file system (levels 1 to 3, multi-extent and interleaved files), with Rock Ridge and Joliet names, in a "
    "cooked image or a raw CD track (Mode 1, Mode 2 Form 1, and Form 2 files as 2336-byte sectors)",
    iso_recognise2,
    iso_list2,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

const vg_plugin vg_plugin_iso9660v3 = {
    VG_PLUGIN_ABI,
    "ISO9660",
    3,
    "ISO 9660 file system (levels 1 to 3, multi-extent and interleaved files), with Rock Ridge and Joliet names, in a "
    "cooked image or a raw CD track of 2352-byte sectors or 2448 with subchannel (Mode 1, Mode 2 Form 1, and Form 2 "
    "files as 2336-byte sectors)",
    iso_recognise3,
    iso_list3,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

const vg_plugin vg_plugin_iso9660v4 = {
    VG_PLUGIN_ABI,
    "ISO9660",
    4,
    "ISO 9660 file system (levels 1 to 3, multi-extent and interleaved files), with Rock Ridge and Joliet names, in a "
    "cooked image or a raw CD track of 2352-byte sectors or 2448 with subchannel (Mode 1, Mode 2 Form 1, and Form 2 "
    "files as 2336-byte sectors); a file on sectors that are not data sectors, or past the image's end, left out",
    iso_recognise3,
    iso_list4,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

const vg_plugin vg_plugin_iso9660v5 = {
    VG_PLUGIN_ABI,
    "ISO9660",
    5,
    "ISO 9660 file system as version 4, and a volume descriptor set that ends at a zeroed sector instead of a terminator "
    "(System Shock's CD)",
    iso_recognise5,
    iso_list5,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
