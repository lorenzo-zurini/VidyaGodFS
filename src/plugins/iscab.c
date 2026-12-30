/* iscab.c - the ISCAB format plugin, version 1: InstallShield data volumes (data1.cab, data2.cab, ...) with their header
 * file data1.hdr as SIDE INPUT 1 (vgplugin.h).
 *
 * An InstallShield cabinet set is a header file (data1.hdr: the file table, the directories, the file groups) and one or
 * more data volumes. Each volume starts with a 20-byte common header (the signature "ISc(", the version word) and a
 * volume header (40 bytes in version 5, 64 bytes from version 6 on: the first and last file it holds, and where the
 * pieces of a file split across two volumes are), then the files' data. A file's data is stored, or compressed as CHUNKS:
 * a 2-byte length, then that many bytes of raw deflate, each chunk its own stream (it ends with a final block, and its
 * distances never reach into the chunk before it: unshield inflates every chunk on its own). A file may be OBFUSCATED:
 * every byte of its data as stored (chunk lengths included) is ror8(b ^ 0xD5, 2) - (seed % 0x47) once deobfuscated,
 * the seed being the byte's place in the file's data counted in 32 bits (unshield's scheme, the same in every version).
 *
 * THE CONTAINER is one volume, or several volumes of a set JOINED in their order (data2.cab then data3.cab, as the host
 * joins them). Volume boundaries in the joined bytes: the first volume starts at byte 0; a volume ends at the furthest of
 * the end of its volume header, its data offset, and the end of every piece of file data its header and the file table
 * put in it; the next volume must start exactly there, with the same signature and version word. Bytes after the last
 * volume found that way belong to it as bytes that are not file data.
 *
 * Which file is in which volume follows unshield: a file is in volume k when its index is in the volume's first..last
 * range and (from version 6 on) its descriptor names that volume's number; the container's first volume number is the
 * one its first file that is not a continuation names, the later ones count on from it. In version 5, where descriptors
 * name no volume, a file is in the first volume whose range holds it. A SPLIT file (flag 1 from version 6; in version 5
 * a first or last file whose size there is not its own) has a piece in each volume it crosses, where the volume header
 * says (its last-file fields, else its first-file fields). A file that shares another's data (version 6 "link previous")
 * is listed with that file's bytes.
 *
 * NAMES: the file table's strings are Windows-1252 below version 17 and UTF-16LE from version 17 on, as unshield reads
 * them; a path is the file's directory, then its name, '\' and '/' both separating. Empty and "." parts are dropped, a
 * ".." part becomes "%2E%2E", a control character, a byte Windows-1252 leaves undefined (81 8D 8F 90 9D) and an unpaired
 * surrogate become %XX (a surrogate: %EF%BF%BD, U+FFFD); a file whose path is empty is "%2E". Folders are implied by the
 * paths. Duplicates: in file table order, a file whose path is already taken (by a folder or an earlier file) gets "~2"
 * after it, or "~3", the first one free.
 *
 * Not listed (their bytes stay in the content as they are): invalid files (flag 8, or no name or data offset, as
 * unshield), files of volumes the container does not hold, a split file whose other pieces are not in the container or
 * do not add up to its size, a "link previous" file whose target is not listed, and a file with no stored bytes but a
 * size. REFUSED (the whole container): a header file whose tables do not fit it, a version word whose top byte is not 1,
 * 2 or 4, a listed file whose bytes run past the container, over its volume's header or over another file's bytes (the
 * very same bytes may be shared), a directory index or name the header does not hold, a compressed file that its chunks
 * do not inflate to exactly its size, encryption beyond the obfuscation (a file whose chunks do not inflate is refused
 * like any other), and anything encode does not give back bit for bit.
 *
 * CONTENT: every byte of the container that is not a listed file's data (the volume headers, the bytes between files,
 * the files not listed), in the container's order; then each listed file's decoded bytes (deobfuscated, inflated), in
 * the order of their first byte in the container. A file split across volumes is one run of the content.
 *
 * RECORD: for each compressed file, in content order, each chunk as a deflate UNIT of deflate.h (the zlib family's
 * setting when zlib makes the chunk again from its content, searched with zlib 1.0's engines too, VGZ_OLD_ZLIB, since
 * old InstallShield volumes were made by that zlib; its tokens otherwise; then the bytes the chunk's length
 * holds after its stream), then the bytes of the file's data after its last chunk (almost always none); then the INDEX,
 * all varints: the number of volumes and each one's start in the container and in the content (as differences); the
 * number of compressed files, and for each its number of chunks, its usual chunk size (the first chunk's inflated size)
 * and the bytes after its chunks; per chunk its length (the 2-byte header), the bytes its length holds after its stream,
 * its inflated size (0 when it is the usual size, else the size plus one), its unit's record bytes and its checkpoints
 * (none for a family unit or a token unit read from its start, else as ZIP 2 keeps them); then a 40-byte trailer:
 * "VGISCAB1", the container's size, the content's size, where the index begins and how long it is. The obfuscation is
 * never recorded: the encoder computes it from what the header says, and every stored and stored-file byte comes from
 * the content.
 *
 * The encoder lays the container out again from the side input and the volume headers in the content (where the
 * record's index says they are) by the same code decode used, so a record is only read with the header it was made with.
 *
 * Decode checks itself: every unit is checked by deflate.h as it is made, every deobfuscated byte is obfuscated again
 * and compared, the index is read back the way the encoder reads it and must give the same layout, and while content and
 * record fit ISC_TEE bytes the whole container is encoded again and compared.
 *
 * Bounds: the header file at most ISC_MAX_HDR bytes, at most VG_MAX_MEMBERS files and ISC_MAX_VOLUMES volumes, a file's
 * declared size at most 1118 times its stored bytes plus 258 (more than deflate can make), paths at most VG_MAX_PATH
 * bytes; every chunk consumes at least three bytes, every count in a record is checked against the bytes it takes.
 *
 * VERSION 2 takes a volume that carries its own header (no side input): InstallShield 5's single-disc data1.cab, _sys1.cab
 * and _user1.cab of 1997 (Shadow Warrior's CD), whose common header names a cabinet descriptor inside the volume itself
 * (unshield reads such a set's data1.cab as its header when there is no data1.hdr). Its header is the volume's first
 * bytes up to the end of its descriptor and of the file table the descriptor points at, read from the container on decode and from the content by the encoder: decode
 * refuses a volume where a listed file's data starts before the descriptor's end (the content would not begin with
 * those bytes). Such volumes also use InstallShield 5's OLD compression (unshield -O): a compressed file's data has no
 * 2-byte chunk lengths; it is raw deflate chunks (10240 bytes of the file each), every one ended by a flush (an empty
 * stored block: its LEN and NLEN 00 00 FF FF) and none finished, each inflating on its own (unshield splits them at the
 * marker, skipping one whose next byte is odd). Version 2 takes a file whose data does not walk as 2-byte-length chunks
 * as such: each chunk, its marker included, a unit of deflate.h over the chunk followed by 03 00 (as gzip.c reads an open
 * member: the empty last block zlib adds when Z_FINISH follows a flush; the encoder never gives those two bytes), searched
 * with the END_FLUSH settings too. In the index such a chunk's length is its unit's range (the chunk and the two bytes).
 * A record with any such file ends "VGISCAB2" and keeps one more varint per compressed file (1: old compression, 0:
 * 2-byte-length chunks); otherwise it is version 1's record exactly. Version 1 is unchanged (it refuses those files).
 *
 * VERSION 3 takes what version 1 takes (data volumes with data1.hdr as side input 1) and also: InstallShield 5's old
 * compression in such volumes, as version 2 reads it; and a compressed file whose descriptor says it is obfuscated (flag
 * 2) but whose data is NOT: Ted Nugent Wild Hunting Adventure's data1.cab (InstallShield 5, version word 01005201) flags
 * its 143 compressed files 6 (obfuscated and compressed), and every one of them is plain 2-byte-length chunks of raw
 * deflate as it stands; deobfuscated, their first chunk does not inflate (unshield fails on all 143 the same way). Decode
 * takes such a file as plain only when its data, deobfuscated, does not walk as 2-byte-length chunks whose first one
 * inflates, and as it stands does walk as such chunks, every one inflating, to exactly its expanded size. A record with
 * any such file ends "VGISCAB3" and keeps, per compressed file, one varint: bit 0 old compression, bit 1 taken as plain
 * (the flag ignored); otherwise it is version 2's or version 1's record exactly. The encoder reads all three.
 *
 * VERSIONS 4 AND 5 (arc-iscab, 30 December; USER 12-28: no fallbacks): EXACT ONLY. Version 4 reads what versions 1 and
 * 3 read (data1.hdr as side input 1), version 5 what version 2 reads (the volume's own header; no side input): a plugin
 * version has a fixed number of side inputs, so one version cannot do both. Every chunk is a zlib family unit (the exact
 * path of versions 1 to 3: zfamily.h, with zlib 1.0's engines and, for old compression, its END_FLUSH settings), never
 * tokens, a model or 7-Zip's emulation; and every compressed file is first tried as what InstallShield 5 really made
 * with zlib 0.93 (z093.c says how it was found): an old-compression file as ONE stream over the whole file, every 10240
 * bytes deflated with Z_FULL_FLUSH, never finished; a file of 2-byte-length chunks as one deflate state run over the
 * file, each chunk deflated with Z_FINISH and the state reset (its window kept) before the next. Such a file's record
 * is its setting (level, windowBits, memLevel, strategy, flush, the bytes of a piece): decode runs zlib 0.93 over the
 * file's inflated bytes and compares every byte; the encoder runs it again from the file's start or from one of its
 * copies of the deflate state. A file no exact encoder makes refuses the container
 * (the message names the file and its chunk). Records end VGISCAB4 (laid out further down, by the versions' code), and
 * record_kept reads them: 0 for every record they write.
 */
#include "deflate.h"
#include "vgplugin.h"
#include "z093.h"
#include "zfamily.h"

#include <zlib.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ISC_SIG 0x28635349u              /* "ISc(" */
#define ISC_MAX_HDR (64u << 20)          /* the header file, read whole */
#define ISC_MAX_VOLUMES 4096u
#define ISC_MAX_STR 8192u                /* a name or directory in the header, in bytes */
#define ISC_TEE (32u << 20)              /* content + record decode keeps for its whole-container check */
#define ISC_POOL_MAX (256u << 20)        /* the paths of the members together */
#define ISC_TRAILER 40
#define NONE UINT32_MAX
#define EMPTYF (UINT32_MAX - 1)          /* a file of no bytes: listed, with no stream */

enum { F_SPLIT = 1, F_OBFUSCATED = 2, F_COMPRESSED = 4, F_INVALID = 8 };
enum { LINK_PREV = 1 };

static const unsigned char MAGIC[8] = { 'V', 'G', 'I', 'S', 'C', 'A', 'B', '1' };
static const unsigned char MAGIC2[8] = { 'V', 'G', 'I', 'S', 'C', 'A', 'B', '2' };   /* (version 2) with one-stream files */
static const unsigned char MAGIC3[8] = { 'V', 'G', 'I', 'S', 'C', 'A', 'B', '3' };   /* (version 3) with plain "obfuscated" files */
static const unsigned char MAGIC4[8] = { 'V', 'G', 'I', 'S', 'C', 'A', 'B', '4' };   /* (versions 4 and 5) exact only */
#define ISC_Z93_MAX_EVERY (4u << 20)     /* (versions 4 and 5) a zlib 0.93 stream's pieces, at most */

static int seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (err && errlen) {
        va_list ap;
        va_start(ap, fmt);
        int n = snprintf(err, errlen, "iscab: ");
        if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
        va_end(ap);
    }
    return VG_ERR;
}

static uint32_t rd16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t rd32(const unsigned char *p) { return rd16(p) | rd16(p + 2) << 16; }
static uint64_t rd64(const unsigned char *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static uint64_t max64(uint64_t a, uint64_t b) { return a > b ? a : b; }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* ---- obfuscation -------------------------------------------------------------------------------------------------- */

/* A stored byte u at place `seed` of its file's data, deobfuscated, and the other way. The seed counts in 32 bits, as
 * unshield's does. */
static unsigned char deob(unsigned char u, uint64_t seed)
{
    unsigned x = (unsigned)(u ^ 0xD5);
    x = ((x >> 2) | (x << 6)) & 0xFF;
    return (unsigned char)(x - (uint32_t)seed % 0x47u);
}
static unsigned char ob(unsigned char p, uint64_t seed)
{
    unsigned x = (p + (uint32_t)seed % 0x47u) & 0xFF;
    x = ((x << 2) | (x >> 6)) & 0xFF;
    return (unsigned char)(x ^ 0xD5);
}

/* ---- the header file (side input 1) ------------------------------------------------------------------------------- */

typedef struct isfile {
    uint64_t es, cs, off;         /* expanded size, compressed size, data offset in its volume */
    uint32_t name, dir, link_prev;
    uint16_t flags, vol;
    uint8_t link_flags, valid;
} isfile;

typedef struct ishdr {
    unsigned char *p;
    size_t n;
    uint32_t version, major, ndir, nf;
    uint64_t ft;                  /* the file table's place in the header file */
    isfile *f;
} ishdr;

static void hdr_free(ishdr *H) { free(H->p); free(H->f); memset(H, 0, sizeof *H); }

/* the major version from the version word, as unshield computes it; 0 when it is not one this plugin reads */
static uint32_t major_of(uint32_t v)
{
    uint32_t top = v >> 24, m;
    if (top == 1) m = (v >> 12) & 0xF;
    else if (top == 2 || top == 4) m = (v & 0xFFFF) / 100;
    else return 0;
    return m < 5 ? 5 : m;
}

static uint32_t vh_size(uint32_t major) { return 20u + (major <= 5 ? 40u : 64u); }

static int hdr_parse(const vg_reader *side, ishdr *H, char *err, size_t errlen)
{
    memset(H, 0, sizeof *H);
    if (side->size < 20 || side->size > ISC_MAX_HDR) return seterr(err, errlen, "the header file (side 1) is not %s", side->size < 20 ? "one" : "of a size this plugin reads");
    H->n = (size_t)side->size;
    H->p = malloc(H->n);
    if (!H->p) return seterr(err, errlen, "out of memory");
    if (rd(side, 0, H->p, H->n) != VG_OK) { hdr_free(H); return seterr(err, errlen, "the header file does not read"); }
    const unsigned char *p = H->p;
    if (rd32(p) != ISC_SIG) { hdr_free(H); return seterr(err, errlen, "the header file has no InstallShield signature"); }
    H->version = rd32(p + 4);
    H->major = major_of(H->version);
    if (!H->major) { hdr_free(H); return seterr(err, errlen, "version word %08X is not one this plugin reads", H->version); }
    uint64_t cdo = rd32(p + 12);
    if (cdo > H->n || H->n - cdo < 0x30) { hdr_free(H); return seterr(err, errlen, "the cabinet descriptor is not in the header file"); }
    H->ft = cdo + rd32(p + cdo + 0x0C);
    H->ndir = rd32(p + cdo + 0x1C);
    H->nf = rd32(p + cdo + 0x28);
    uint64_t ft2 = rd32(p + cdo + 0x2C);
    if (H->ft > H->n || H->ndir > (H->n - H->ft) / 4) { hdr_free(H); return seterr(err, errlen, "the file table is not in the header file"); }
    if (H->nf > VG_MAX_MEMBERS) { hdr_free(H); return seterr(err, errlen, "more than %u files", VG_MAX_MEMBERS); }
    if (H->major <= 5 ? (uint64_t)H->nf > (H->n - H->ft) / 4 - H->ndir : (H->ft + ft2 > H->n || (uint64_t)H->nf > (H->n - H->ft - ft2) / 0x57)) {
        hdr_free(H); return seterr(err, errlen, "the file descriptors are not in the header file");
    }
    H->f = calloc(H->nf ? H->nf : 1, sizeof *H->f);
    if (!H->f) { hdr_free(H); return seterr(err, errlen, "out of memory"); }
    for (uint32_t i = 0; i < H->nf; ++i) {
        isfile *f = &H->f[i];
        if (H->major <= 5) {
            uint64_t e = H->ft + rd32(p + H->ft + 4ull * (H->ndir + i));
            if (e > H->n || H->n - e < 42) { hdr_free(H); return seterr(err, errlen, "file %u's descriptor is not in the header file", i); }
            f->name = rd32(p + e); f->dir = rd32(p + e + 4); f->flags = (uint16_t)rd16(p + e + 8);
            f->es = rd32(p + e + 10); f->cs = rd32(p + e + 14); f->off = rd32(p + e + 38);
        } else {
            uint64_t e = H->ft + ft2 + 0x57ull * i;
            f->flags = (uint16_t)rd16(p + e); f->es = rd64(p + e + 2); f->cs = rd64(p + e + 10); f->off = rd64(p + e + 18);
            f->name = rd32(p + e + 58); f->dir = rd16(p + e + 62);
            f->link_prev = rd32(p + e + 76); f->link_flags = p[e + 84]; f->vol = (uint16_t)rd16(p + e + 85);
        }
        f->valid = !(f->flags & F_INVALID) && f->name != 0 && f->off != 0;
    }
    return VG_OK;
}

/* ---- the layout: which bytes of the container are which file's ---------------------------------------------------- */

typedef struct isvol {
    uint64_t B, C, end;           /* its start in the container and in the content; its end (the next one's start) */
    uint64_t data_off, f_off, f_exp, f_comp, l_off, l_exp, l_comp;
    uint32_t first, last;
} isvol;

typedef struct ispiece { uint64_t at, n, loff; uint32_t file, stream; } ispiece;   /* loff: its place in its file's data */

typedef struct isstream {
    uint32_t file;                /* the file whose descriptor it is (the first of those that share it) */
    uint16_t flags;
    uint64_t es, size, content_at;   /* size: its data's bytes in the container */
    size_t pc0, npc;              /* its pieces in spc, in order */
} isstream;

typedef struct islay {
    ishdr H;
    uint64_t Z, gap, content_size;
    isvol *v;
    uint32_t nv;
    ispiece *pc;                  /* the listed files' pieces in container order (one copy of shared ones) */
    uint64_t *pcb;                /* per piece: the bytes of the pieces before it */
    size_t npc;
    ispiece *spc;                 /* the same, stream by stream */
    isstream *s;
    uint32_t ns;
    uint32_t *fs;                 /* per file: its stream, EMPTYF, or NONE (not listed) */
} islay;

static void lay_free(islay *L)
{
    hdr_free(&L->H);
    free(L->v); free(L->pc); free(L->pcb); free(L->spc); free(L->s); free(L->fs);
    memset(L, 0, sizeof *L);
}

/* Where the walk finds volume k, which the layout says starts at container byte B: 1 and its first vh_size bytes in hb,
 * 0 when there is no volume there, VG_ERR when that cannot be told. */
typedef int (*vol_fn)(void *ctx, uint32_t k, uint64_t B, unsigned char *hb, uint32_t hs, char *err, size_t errlen);

enum { ST_NONE = 0, ST_KEPT, ST_OPEN, ST_DROPPED, ST_SKIPPED, ST_EMPTY };

typedef struct wlist { ispiece *p; size_t n, cap; } wlist;
static int wl_add(wlist *w, uint32_t file, uint64_t at, uint64_t n, uint64_t loff)
{
    if (w->n == w->cap) {
        size_t c = w->cap ? w->cap * 2 : 256;
        ispiece *q = realloc(w->p, c * sizeof *q);
        if (!q) return VG_ERR;
        w->p = q; w->cap = c;
    }
    ispiece x = { at, n, loff, file, NONE };
    w->p[w->n++] = x;
    return VG_OK;
}

/* the piece of split file i in volume v: the last-file fields when it is the volume's last file, else the first-file
 * fields when it is its first (unshield's order); 0 when the volume has none for it */
static int split_piece(const isvol *v, uint32_t i, int compressed, uint64_t *off, uint64_t *n)
{
    if (i == v->last && v->l_off) { *off = v->l_off; *n = compressed ? v->l_comp : v->l_exp; return 1; }
    if (i == v->first && v->f_off) { *off = v->f_off; *n = compressed ? v->f_comp : v->f_exp; return 1; }
    return 0;
}

static int cmp_piece_at(const void *a, const void *b)
{
    const ispiece *x = a, *y = b;
    if (x->at != y->at) return x->at < y->at ? -1 : 1;
    return x->file < y->file ? -1 : x->file > y->file;
}

typedef struct kfile { uint64_t at; uint32_t file; size_t w0, nw; } kfile;   /* a kept file: its first byte, its pieces */
static int cmp_kfile(const void *a, const void *b)
{
    const kfile *x = a, *y = b;
    if (x->at != y->at) return x->at < y->at ? -1 : 1;
    return x->file < y->file ? -1 : x->file > y->file;
}

/* Lays the container out (the rules at the top of this file). H is parsed already; Z is the container's size. */
static int lay_out(islay *L, vol_fn get, void *ctx, char *err, size_t errlen)
{
    ishdr *H = &L->H;
    const uint32_t hs = vh_size(H->major), nf = H->nf;
    const uint64_t Z = L->Z;
    unsigned char *st = calloc(nf ? nf : 1, 1);
    wlist w = { 0 };
    kfile *kf = NULL;
    int rc = VG_ERR;
    size_t vcap = 0;
    if (!st) { seterr(err, errlen, "out of memory"); goto done; }
    uint64_t B = 0;
    uint32_t prev_last = 0, V = 0;
    int have_prev = 0, vknown = 0;
    uint32_t chain = NONE;
    uint64_t chain_got = 0, chain_total = 0;
    for (uint32_t k = 0;; ++k) {
        unsigned char hb[84];
        int r = B <= Z && Z - B >= hs ? get(ctx, k, B, hb, hs, err, errlen) : 0;
        if (r < 0) goto done;
        if (r == 0) {
            if (k == 0) { seterr(err, errlen, "the container is not an InstallShield data volume of its header's version"); goto done; }
            break;
        }
        if (k >= ISC_MAX_VOLUMES) { seterr(err, errlen, "more than %u volumes", ISC_MAX_VOLUMES); goto done; }
        if (L->nv == vcap) {
            vcap = vcap ? vcap * 2 : 8;
            isvol *q = realloc(L->v, vcap * sizeof *q);
            if (!q) { seterr(err, errlen, "out of memory"); goto done; }
            L->v = q;
        }
        isvol *v = &L->v[L->nv++];
        memset(v, 0, sizeof *v);
        v->B = B;
        if (H->major <= 5) {
            v->data_off = rd32(hb + 20); v->first = rd32(hb + 28); v->last = rd32(hb + 32);
            v->f_off = rd32(hb + 36); v->f_exp = rd32(hb + 40); v->f_comp = rd32(hb + 44);
            v->l_off = rd32(hb + 48); v->l_exp = rd32(hb + 52); v->l_comp = rd32(hb + 56);
        } else {
            v->data_off = rd64(hb + 20); v->first = rd32(hb + 28); v->last = rd32(hb + 32);
            v->f_off = rd64(hb + 36); v->f_exp = rd64(hb + 44); v->f_comp = rd64(hb + 52);
            v->l_off = rd64(hb + 60); v->l_exp = rd64(hb + 68); v->l_comp = rd64(hb + 76);
        }
        uint64_t end = B + hs;
        if (v->data_off <= Z - B) end = max64(end, B + v->data_off);
        size_t w_from = w.n;
        /* the split file carried over from the volume before */
        if (chain != NONE) {
            uint64_t off, n;
            int comp = (H->f[chain].flags & F_COMPRESSED) != 0;
            if (chain == v->first && split_piece(v, chain, comp, &off, &n) && n) {
                if (wl_add(&w, chain, B + off, n, chain_got)) { seterr(err, errlen, "out of memory"); goto done; }
                chain_got += n;
                if (chain_got == chain_total) { st[chain] = ST_KEPT; chain = NONE; }
                else if (chain_got > chain_total || chain != v->last) { st[chain] = ST_DROPPED; chain = NONE; }
            } else {
                st[chain] = ST_DROPPED;
                chain = NONE;
            }
        }
        /* the files that start in this volume: its range, never back before the volume before's last file (so the
         * ranges a header gives cost the walk at most one pass over the file table) */
        uint64_t lo = max64(v->first, have_prev ? prev_last : 0), hi = v->last;
        if (hi >= nf) hi = (uint64_t)nf - 1;
        if (nf == 0 || v->first > v->last) hi = 0, lo = 1;
        if (H->major >= 6) {
            if (vknown) V = (V + 1) & 0xFFFF;
            else
                for (uint64_t i = lo; i <= hi; ++i) {
                    const isfile *f = &H->f[i];
                    if (!f->valid || st[i] || (f->link_flags & LINK_PREV) || ((f->flags & F_SPLIT) && i == v->first && v->f_off)) continue;
                    V = f->vol; vknown = 1;
                    break;
                }
        }
        for (uint64_t i = lo; i <= hi; ++i) {
            const isfile *f = &H->f[i];
            if (!f->valid || st[i]) continue;
            int comp = (f->flags & F_COMPRESSED) != 0, split;
            uint64_t total = comp ? f->cs : f->es;
            if (H->major >= 6) {
                if ((f->link_flags & LINK_PREV) || !vknown || f->vol != V) continue;
                split = (f->flags & F_SPLIT) != 0;
            } else {
                /* unshield's test, where the volume header has the fields at all */
                if (i == v->first && i > 0 && v->f_off && v->f_comp != f->cs) { st[i] = ST_SKIPPED; continue; }   /* a continuation */
                split = i == v->last && i + 1 < nf && v->l_off && v->l_comp != f->cs;
            }
            st[i] = ST_SKIPPED;
            if (!split) {
                if (total == 0) { if (f->es == 0) st[i] = ST_EMPTY; continue; }
                if (f->off > Z - B || total > Z - B - f->off) {
                    seterr(err, errlen, "file %llu's data runs past the container", (unsigned long long)i); goto done;
                }
                if (wl_add(&w, (uint32_t)i, B + f->off, total, 0)) { seterr(err, errlen, "out of memory"); goto done; }
                st[i] = ST_KEPT;
            } else {
                uint64_t off, n;
                if (!split_piece(v, (uint32_t)i, comp, &off, &n) || n == 0 || n > total) continue;
                if (wl_add(&w, (uint32_t)i, B + off, n, 0)) { seterr(err, errlen, "out of memory"); goto done; }
                if (n == total) st[i] = ST_KEPT;
                else if (i == v->last) { st[i] = ST_OPEN; chain = (uint32_t)i; chain_got = n; chain_total = total; }
                else st[i] = ST_DROPPED;
            }
        }
        /* every piece this volume holds lies after its header and inside the container */
        for (size_t j = w_from; j < w.n; ++j) {
            const ispiece *q = &w.p[j];
            if (q->at < B + hs || q->at > Z || q->n > Z - q->at) {
                seterr(err, errlen, "file %u's data is not inside its volume", q->file); goto done;
            }
            end = max64(end, q->at + q->n);
        }
        v->end = end;
        prev_last = v->last;
        have_prev = 1;
        B = end;
    }
    if (chain != NONE) st[chain] = ST_DROPPED;
    for (uint32_t k = 0; k + 1 < L->nv; ++k) L->v[k].end = L->v[k + 1].B;
    L->v[L->nv - 1].end = Z;

    /* the kept files and their pieces (a file's pieces are in w in their order) */
    size_t nk = 0;
    kf = calloc(nf ? nf : 1, sizeof *kf);
    L->fs = malloc((nf ? nf : 1) * sizeof *L->fs);
    if (!kf || !L->fs) { seterr(err, errlen, "out of memory"); goto done; }
    for (uint32_t i = 0; i < nf; ++i) L->fs[i] = st[i] == ST_EMPTY ? EMPTYF : NONE;
    {
        /* pieces by file: w is in walk order, so each file's pieces are in order, but files interleave only across a
         * chain; a stable pass per file through a sorted copy keeps it simple */
        size_t *first = malloc((nf ? nf : 1) * sizeof *first), *count = calloc(nf ? nf : 1, sizeof *count);
        if (!first || !count) { free(first); free(count); seterr(err, errlen, "out of memory"); goto done; }
        for (size_t j = 0; j < w.n; ++j) if (st[w.p[j].file] == ST_KEPT) count[w.p[j].file]++;
        size_t acc = 0;
        for (uint32_t i = 0; i < nf; ++i) { first[i] = acc; acc += count[i]; }
        L->spc = malloc((acc ? acc : 1) * sizeof *L->spc);
        if (!L->spc) { free(first); free(count); seterr(err, errlen, "out of memory"); goto done; }
        size_t *fill = count;   /* reused as the fill position */
        for (uint32_t i = 0; i < nf; ++i) fill[i] = first[i];
        for (size_t j = 0; j < w.n; ++j) if (st[w.p[j].file] == ST_KEPT) L->spc[fill[w.p[j].file]++] = w.p[j];
        for (uint32_t i = 0; i < nf; ++i)
            if (st[i] == ST_KEPT) { kf[nk].file = i; kf[nk].w0 = first[i]; kf[nk].nw = fill[i] - first[i]; kf[nk].at = L->spc[first[i]].at; ++nk; }
        free(first);
        free(count);
    }
    qsort(kf, nk, sizeof *kf, cmp_kfile);
    /* the streams: files whose pieces are the very same share one, any other overlap is refused below */
    L->s = calloc(nk ? nk : 1, sizeof *L->s);
    ispiece *spc2 = malloc((w.n ? w.n : 1) * sizeof *spc2);
    if (!L->s || !spc2) { free(spc2); seterr(err, errlen, "out of memory"); goto done; }
    size_t np = 0;
    for (size_t j = 0; j < nk; ++j) {
        const isfile *f = &H->f[kf[j].file];
        if (L->ns) {
            isstream *p = &L->s[L->ns - 1];
            const isfile *g = &H->f[p->file];
            if (kf[j].at == spc2[p->pc0].at) {
                int same = kf[j].nw == p->npc && f->es == g->es && (f->flags & (F_COMPRESSED | F_OBFUSCATED)) == (g->flags & (F_COMPRESSED | F_OBFUSCATED));
                for (size_t q = 0; same && q < p->npc; ++q)
                    same = L->spc[kf[j].w0 + q].at == spc2[p->pc0 + q].at && L->spc[kf[j].w0 + q].n == spc2[p->pc0 + q].n;
                if (!same) { free(spc2); seterr(err, errlen, "files %u and %u share data but not all of it", p->file, kf[j].file); goto done; }
                L->fs[kf[j].file] = L->ns - 1;
                continue;
            }
        }
        isstream *s = &L->s[L->ns];
        s->file = kf[j].file;
        s->flags = f->flags;
        s->es = f->es;
        s->size = (f->flags & F_COMPRESSED) ? f->cs : f->es;
        s->pc0 = np;
        s->npc = kf[j].nw;
        for (size_t q = 0; q < kf[j].nw; ++q) { spc2[np] = L->spc[kf[j].w0 + q]; spc2[np].stream = L->ns; ++np; }
        if ((f->flags & F_COMPRESSED) && s->size < UINT64_MAX / 2048 && s->es > s->size * 1118 + 258) {
            free(spc2); seterr(err, errlen, "file %u declares more bytes than deflate can make from its data", kf[j].file); goto done;
        }
        L->fs[kf[j].file] = L->ns++;
    }
    free(L->spc);
    L->spc = spc2;
    L->pc = malloc((np ? np : 1) * sizeof *L->pc);
    if (!L->pc) { seterr(err, errlen, "out of memory"); goto done; }
    memcpy(L->pc, L->spc, np * sizeof *L->pc);
    L->npc = np;
    qsort(L->pc, np, sizeof *L->pc, cmp_piece_at);
    L->pcb = malloc((np + 1) * sizeof *L->pcb);
    if (!L->pcb) { seterr(err, errlen, "out of memory"); goto done; }
    uint64_t data = 0;
    for (size_t j = 0; j < np; ++j) {
        if (j && L->pc[j].at < L->pc[j - 1].at + L->pc[j - 1].n) {
            seterr(err, errlen, "files %u and %u overlap", L->pc[j - 1].file, L->pc[j].file); goto done;
        }
        L->pcb[j] = data;
        data += L->pc[j].n;
    }
    L->pcb[np] = data;
    /* "link previous" files list their target's bytes */
    if (H->major >= 6)
        for (uint32_t i = 0; i < nf; ++i) {
            const isfile *f = &H->f[i];
            if (!f->valid || !(f->link_flags & LINK_PREV) || L->fs[i] != NONE) continue;
            uint32_t t = f->link_prev;
            for (int hop = 0; hop < 64 && t < nf && (H->f[t].link_flags & LINK_PREV) && L->fs[t] == NONE; ++hop) t = H->f[t].link_prev;
            if (t < nf && t != i) L->fs[i] = L->fs[t];
        }
    L->gap = Z - data;
    uint64_t c = L->gap;
    for (uint32_t j = 0; j < L->ns; ++j) {
        L->s[j].content_at = c;
        if (L->s[j].es > UINT64_MAX / 4 - c) { seterr(err, errlen, "the content would be too large"); goto done; }
        c += L->s[j].es;
    }
    L->content_size = c;
    /* each volume's start in the content: its start less the listed files' bytes before it */
    {
        size_t j = 0;
        uint64_t before = 0;
        for (uint32_t k = 0; k < L->nv; ++k) {
            while (j < np && L->pc[j].at < L->v[k].B) before += L->pc[j++].n;
            L->v[k].C = L->v[k].B - before;
        }
    }
    rc = VG_OK;
done:
    free(st);
    free(w.p);
    free(kf);
    return rc;
}

/* the volume reader of list and decode: the container itself */
typedef struct cvol { const vg_reader *r; uint32_t version; } cvol;
static int cvol_get(void *ctx, uint32_t k, uint64_t B, unsigned char *hb, uint32_t hs, char *err, size_t errlen)
{
    (void)k;
    const cvol *c = ctx;
    if (rd(c->r, B, hb, hs) != VG_OK) { seterr(err, errlen, "the container does not read"); return VG_ERR; }
    return rd32(hb) == ISC_SIG && rd32(hb + 4) == c->version;
}

static int lay_container(islay *L, const vg_reader *container, const vg_reader *side, char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    if (hdr_parse(side, &L->H, err, errlen) != VG_OK) return VG_ERR;
    L->Z = container->size;
    cvol cv = { container, L->H.version };
    if (lay_out(L, cvol_get, &cv, err, errlen) != VG_OK) { lay_free(L); return VG_ERR; }
    return VG_OK;
}

/* ---- names -------------------------------------------------------------------------------------------------------- */

static const uint16_t CP1252_80[32] = {
    0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0,
    0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178
};

static size_t put_hex(char *o, unsigned c)
{
    static const char X[] = "0123456789ABCDEF";
    o[0] = '%'; o[1] = X[(c >> 4) & 15]; o[2] = X[c & 15];
    return 3;
}

static size_t put_utf8(char *o, uint32_t u)
{
    if (u < 0x80) { o[0] = (char)u; return 1; }
    if (u < 0x800) { o[0] = (char)(0xC0 | u >> 6); o[1] = (char)(0x80 | (u & 63)); return 2; }
    if (u < 0x10000) { o[0] = (char)(0xE0 | u >> 12); o[1] = (char)(0x80 | ((u >> 6) & 63)); o[2] = (char)(0x80 | (u & 63)); return 3; }
    o[0] = (char)(0xF0 | u >> 18); o[1] = (char)(0x80 | ((u >> 12) & 63)); o[2] = (char)(0x80 | ((u >> 6) & 63)); o[3] = (char)(0x80 | (u & 63));
    return 4;
}

/* One character of a name as UTF-8 into o (at most 9 bytes): a separator as '/', a character that may not be in a path
 * as %XX. */
static size_t put_char(char *o, uint32_t u, int undefined)
{
    if (u == '\\' || u == '/') { o[0] = '/'; return 1; }
    if (undefined || u < 0x20 || u == 0x7F) return put_hex(o, u & 0xFF);
    return put_utf8(o, u);
}

/* The header's string at header byte `at` as UTF-8 (separators as '/') appended to out at *on (room: 4 * ISC_MAX_STR);
 * VG_ERR when it is not a string the header holds. */
static int hstr(const ishdr *H, uint64_t at, char *out, size_t *on)
{
    if (at >= H->n) return VG_ERR;
    const unsigned char *p = H->p + at;
    size_t left = H->n - (size_t)at, o = *on;
    if (H->major >= 17) {
        for (size_t i = 0;; i += 2) {
            if (i >= ISC_MAX_STR || i + 2 > left) return VG_ERR;
            uint32_t u = rd16(p + i);
            if (!u) break;
            if (u >= 0xD800 && u < 0xDC00 && i + 4 <= left && rd16(p + i + 2) >= 0xDC00 && rd16(p + i + 2) < 0xE000) {
                u = 0x10000 + ((u - 0xD800) << 10) + (rd16(p + i + 2) - 0xDC00);
                i += 2;
            } else if (u >= 0xD800 && u < 0xE000) {
                u = 0xFFFD;
            }
            o += put_char(out + o, u, 0);
        }
    } else {
        for (size_t i = 0;; ++i) {
            if (i >= ISC_MAX_STR || i >= left) return VG_ERR;
            unsigned c = p[i];
            if (!c) break;
            uint32_t u = c;
            int undefined = 0;
            if (c >= 0x80 && c < 0xA0) { u = CP1252_80[c - 0x80]; if (!u) { u = c; undefined = 1; } }
            o += put_char(out + o, u, undefined);
        }
    }
    *on = o;
    return VG_OK;
}

/* a string's UTF-8 takes at most 4 bytes per byte it has in the header; a path's two strings and a separator take at most
 * TMP_N, and once cleaned (".." becomes "%2E%2E") at most three times that */
#define TMP_N (8u * ISC_MAX_STR + 16u)
#define OUT_N (3u * TMP_N)

/* File i's path into out (room: OUT_N; tmp: TMP_N), its parts cleaned; returns its length, or -1 when the header does
 * not hold its directory or name. */
static long file_path(const ishdr *H, uint32_t i, char *out, char *tmp)
{
    const isfile *f = &H->f[i];
    size_t t = 0;
    if (f->dir >= H->ndir) return -1;
    if (hstr(H, H->ft + rd32(H->p + H->ft + 4ull * f->dir), tmp, &t) != VG_OK) return -1;
    tmp[t++] = '/';
    if (hstr(H, H->ft + (uint64_t)f->name, tmp, &t) != VG_OK) return -1;
    size_t o = 0;
    for (size_t a = 0; a < t;) {
        size_t b = a;
        while (b < t && tmp[b] != '/') ++b;
        size_t len = b - a;
        if (len == 0 || (len == 1 && tmp[a] == '.')) { a = b + 1; continue; }
        if (o) out[o++] = '/';
        if (len == 2 && tmp[a] == '.' && tmp[a + 1] == '.') { memcpy(out + o, "%2E%2E", 6); o += 6; }
        else { memcpy(out + o, tmp + a, len); o += len; }
        a = b + 1;
    }
    if (!o) { memcpy(out, "%2E", 3); o = 3; }
    return (long)o;
}

typedef struct achunk { struct achunk *next; size_t n, cap; char data[]; } achunk;
typedef struct pool { achunk *c; size_t total; } pool;
static char *pool_alloc(pool *P, size_t n)
{
    if (!P->c || P->c->cap - P->c->n < n) {
        size_t cap = n > (1u << 20) ? n : (1u << 20);
        if (P->total + cap > ISC_POOL_MAX) return NULL;
        achunk *c = malloc(sizeof *c + cap);
        if (!c) return NULL;
        c->next = P->c; c->n = 0; c->cap = cap;
        P->c = c;
        P->total += cap;
    }
    char *p = P->c->data + P->c->n;
    P->c->n += n;
    return p;
}
static void pool_free(pool *P) { while (P->c) { achunk *n = P->c->next; free(P->c); P->c = n; } P->total = 0; }

/* a set of strings (open addressing; slots point at strings that outlive it) */
typedef struct hslot { const char *p; uint32_t n, v; uint64_t h; } hslot;
typedef struct htab { hslot *t; size_t cap, count; } htab;

static uint64_t fnv_step(uint64_t h, unsigned char c) { return (h ^ c) * 0x100000001b3ull; }
static uint64_t fnv(const char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) h = fnv_step(h, (unsigned char)p[i]); return h; }
static uint64_t mix(uint64_t h) { h ^= h >> 31; h *= 0x9e3779b97f4a7c15ull; h ^= h >> 29; return h; }

static hslot *ht_find(htab *ht, const char *p, uint32_t n, uint64_t h)
{
    size_t i = (size_t)mix(h) & (ht->cap - 1);
    while (ht->t[i].p && !(ht->t[i].h == h && ht->t[i].n == n && memcmp(ht->t[i].p, p, n) == 0)) i = (i + 1) & (ht->cap - 1);
    return &ht->t[i];
}
static int ht_init(htab *ht) { ht->cap = 1024; ht->count = 0; ht->t = calloc(ht->cap, sizeof *ht->t); return ht->t ? 0 : -1; }
static hslot *ht_add(htab *ht, const char *p, uint32_t n, uint64_t h, uint32_t v, int *added)
{
    if ((ht->count + 1) * 2 > ht->cap) {
        htab g = { calloc(ht->cap * 2, sizeof *ht->t), ht->cap * 2, ht->count };
        if (!g.t) return NULL;
        for (size_t i = 0; i < ht->cap; ++i) if (ht->t[i].p) *ht_find(&g, ht->t[i].p, ht->t[i].n, ht->t[i].h) = ht->t[i];
        free(ht->t);
        *ht = g;
    }
    hslot *s = ht_find(ht, p, n, h);
    *added = !s->p;
    if (!s->p) { s->p = p; s->n = n; s->v = v; s->h = h; ht->count++; }
    return s;
}

typedef struct names {
    pool pool;
    htab taken;               /* every folder (value NONE) and every listed file (value: its index) */
    char **path;              /* per file: its path (NULL: not listed) */
    uint32_t *plen;
    uint64_t nfolders, nfiles;
} names;

static void names_free(names *N) { pool_free(&N->pool); free(N->taken.t); free(N->path); free(N->plen); memset(N, 0, sizeof *N); }

/* every listed file's path, the folders they imply, duplicates renamed (the rules at the top of this file) */
static int name_all(const islay *L, names *N, char *err, size_t errlen)
{
    const ishdr *H = &L->H;
    memset(N, 0, sizeof *N);
    char *tmp = malloc(TMP_N), *out = malloc(OUT_N);
    htab dups = { 0 };
    int rc = VG_ERR;
    uint64_t prefix_h[VG_MAX_PATH / 2 + 2];
    uint32_t prefix_n[VG_MAX_PATH / 2 + 2];
    N->path = calloc(H->nf ? H->nf : 1, sizeof *N->path);
    N->plen = calloc(H->nf ? H->nf : 1, sizeof *N->plen);
    if (!tmp || !out || !N->path || !N->plen || ht_init(&N->taken) || ht_init(&dups)) { seterr(err, errlen, "out of memory"); goto done; }
    for (uint32_t i = 0; i < H->nf; ++i) {
        if (L->fs[i] == NONE) continue;
        long n = file_path(H, i, out, tmp);
        if (n < 0) { seterr(err, errlen, "file %u's directory or name is not in the header file", i); goto done; }
        if (n > (long)VG_MAX_PATH) { seterr(err, errlen, "file %u's path is longer than %u bytes", i, VG_MAX_PATH); goto done; }
        char *p = pool_alloc(&N->pool, (size_t)n + 1);
        if (!p) { seterr(err, errlen, "the paths take too much memory"); goto done; }
        memcpy(p, out, (size_t)n);
        p[n] = 0;
        N->path[i] = p;
        N->plen[i] = (uint32_t)n;
        /* its folders, the longest first (once one is there, all of its own are too) */
        int np = 0;
        uint64_t h = 0xcbf29ce484222325ull;
        for (long k = 0; k < n; ++k) {
            if (p[k] == '/') { prefix_h[np] = h; prefix_n[np++] = (uint32_t)k; }
            h = fnv_step(h, (unsigned char)p[k]);
        }
        while (np-- > 0) {
            int added;
            if (!ht_add(&N->taken, p, prefix_n[np], prefix_h[np], NONE, &added)) { seterr(err, errlen, "out of memory"); goto done; }
            if (!added) break;
            if (++N->nfolders > VG_MAX_MEMBERS) { seterr(err, errlen, "more than %u folders", VG_MAX_MEMBERS); goto done; }
        }
    }
    for (uint32_t i = 0; i < H->nf; ++i) {
        if (!N->path[i]) continue;
        int added;
        uint64_t h = fnv(N->path[i], N->plen[i]);
        if (!ht_add(&N->taken, N->path[i], N->plen[i], h, i, &added)) { seterr(err, errlen, "out of memory"); goto done; }
        N->nfiles++;
        if (added) continue;
        hslot *d = ht_add(&dups, N->path[i], N->plen[i], h, 2, &added);
        if (!d) { seterr(err, errlen, "out of memory"); goto done; }
        for (;;) {
            char suffix[16];
            int sl = snprintf(suffix, sizeof suffix, "~%u", d->v++);
            if (N->plen[i] + (size_t)sl > VG_MAX_PATH) { seterr(err, errlen, "a renamed duplicate's path is too long"); goto done; }
            char *p = pool_alloc(&N->pool, N->plen[i] + (size_t)sl + 1);
            if (!p) { seterr(err, errlen, "the paths take too much memory"); goto done; }
            memcpy(p, N->path[i], N->plen[i]);
            memcpy(p + N->plen[i], suffix, (size_t)sl + 1);
            uint32_t pn = N->plen[i] + (uint32_t)sl;
            if (!ht_add(&N->taken, p, pn, fnv(p, pn), i, &added)) { seterr(err, errlen, "out of memory"); goto done; }
            if (added) { N->path[i] = p; N->plen[i] = pn; break; }
        }
    }
    if (N->nfolders + N->nfiles > VG_MAX_MEMBERS) { seterr(err, errlen, "more than %u members", VG_MAX_MEMBERS); goto done; }
    rc = VG_OK;
done:
    free(tmp);
    free(out);
    free(dups.t);
    if (rc != VG_OK) names_free(N);
    return rc;
}

/* ---- recognise and list ------------------------------------------------------------------------------------------- */

static int iscab_recognise(const vg_reader *c)
{
    unsigned char h[8];
    if (c->size < 60 || rd(c, 0, h, 8) != VG_OK || rd32(h) != ISC_SIG) return 0;
    return major_of(rd32(h + 4)) != 0;
}

typedef struct item { const char *p; uint32_t n, file; } item;   /* file: NONE for a folder */
static int cmp_item(const void *a, const void *b)
{
    const item *x = a, *y = b;
    uint32_t n = x->n < y->n ? x->n : y->n;
    int c = memcmp(x->p, y->p, n);
    if (c) return c;
    return x->n < y->n ? -1 : x->n > y->n;
}

static int iscab_list(const vg_reader *container, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    islay L;
    names N;
    if (lay_container(&L, container, &sides[0], err, errlen) != VG_OK) return VG_ERR;
    if (name_all(&L, &N, err, errlen) != VG_OK) { lay_free(&L); return VG_ERR; }
    int rc = VG_ERR;
    char *pbuf = malloc(VG_MAX_PATH + 1);
    uint64_t ni = 0, cap = N.nfolders + N.nfiles;
    item *it = calloc(cap ? cap : 1, sizeof *it);
    if (!pbuf || !it) { seterr(err, errlen, "out of memory"); goto done; }
    for (size_t i = 0; i < N.taken.cap; ++i)
        if (N.taken.t[i].p && N.taken.t[i].v == NONE) { it[ni].p = N.taken.t[i].p; it[ni].n = N.taken.t[i].n; it[ni++].file = NONE; }
    for (uint32_t i = 0; i < L.H.nf; ++i)
        if (N.path[i]) { it[ni].p = N.path[i]; it[ni].n = N.plen[i]; it[ni++].file = i; }
    qsort(it, ni, sizeof *it, cmp_item);
    for (uint64_t i = 0; i < ni; ++i) {
        vg_member m;
        vg_extent x;
        memset(&m, 0, sizeof m);
        memcpy(pbuf, it[i].p, it[i].n);
        pbuf[it[i].n] = 0;
        m.path = pbuf;
        if (it[i].file == NONE) {
            m.kind = VG_DIR;
        } else {
            m.kind = VG_FILE;
            m.where = VG_IN_CONTENT;
            uint32_t s = L.fs[it[i].file];
            if (s != EMPTYF && L.s[s].es) {
                m.size = L.s[s].es;
                x.at = L.s[s].content_at;
                x.n = L.s[s].es;
                m.nextents = 1;
                m.extents = &x;
            }
        }
        int r = fn(user, &m);
        if (r == VG_STOP) break;
        if (r != VG_OK) { seterr(err, errlen, "listing stopped by its caller"); goto done; }
    }
    rc = VG_OK;
done:
    free(pbuf);
    free(it);
    names_free(&N);
    lay_free(&L);
    return rc;
}

/* ---- the index ---------------------------------------------------------------------------------------------------- */

typedef struct vbuf { unsigned char *p; size_t n, cap; int oom; } vbuf;
static void vb_put(vbuf *b, const void *d, size_t n)
{
    if (b->oom || !n) return;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap : 4096;
        while (c < b->n + n) c *= 2;
        unsigned char *q = realloc(b->p, c);
        if (!q) { b->oom = 1; return; }
        b->p = q;
        b->cap = c;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void vb_u8(vbuf *b, unsigned v) { unsigned char c = (unsigned char)v; vb_put(b, &c, 1); }
static void vb_v(vbuf *b, uint64_t v)
{
    unsigned char t[10];
    size_t n = 0;
    do { t[n] = (unsigned char)(v & 0x7f); v >>= 7; if (v) t[n] |= 0x80; n++; } while (v);
    vb_put(b, t, n);
}
static int iv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*i >= n) return -1;
        unsigned b = p[(*i)++];
        if (s == 63 && (b & 0x7e)) return -1;
        *v |= (uint64_t)(b & 0x7f) << s;
        if (!(b & 0x80)) return 0;
    }
    return -1;
}
/* v + d, when it stays at or below lim */
static int addto(uint64_t *v, uint64_t d, uint64_t lim) { if (*v > lim || d > lim - *v) return -1; *v += d; return 0; }

/* A chunk as the index keeps it. lat: where its 2-byte length is in its file's data; L: that length (its unit's range);
 * used: its stream's bytes; cat: its inflated bytes' place in the content; rat, rn: its unit in the record. */
typedef struct ichunk { uint64_t lat, cat, rat, rn, produced; uint32_t L, used; size_t cp0, ncp; } ichunk;
/* a compressed file's chunks and what follows them */
typedef struct z93set { uint8_t level, wbits, memlevel, strategy, flush; uint64_t every; } z93set;   /* (versions 4, 5) */
typedef struct ifc { size_t c0, nc; uint64_t base, tail_lat, tail_rat, tail_n; int old, plain, z93, z93c; z93set zs; } ifc;   /* (versions
     4, 5) z93: an old-compression file that is one zlib 0.93 stream (z093.h); z93c: a file of 2-byte-length chunks that are
     zlib 0.93 streams, finished, the state reset between them; zs: the setting */   /* plain: (version 3)
                                                                                         flagged obfuscated, stored plain */   /* old: (version 2) one stream,
                                                                                         no chunk lengths */

typedef struct iindex {
    uint64_t Z, content_size, index_at, index_n;
    int v2;                       /* (version 2) the record ends VGISCAB2: each compressed file says whether it is one stream */
    int v3;                       /* (version 3) the record ends VGISCAB3: each compressed file's varint, old | plain << 1 */
    int v4;                       /* (versions 4, 5) the record ends VGISCAB4: each compressed file's varint, old | plain << 1 |
                                     z93 << 2, then a zlib 0.93 stream's setting */
    uint32_t nv;
    uint64_t *vB, *vC;
    ifc *fc;                      /* per compressed stream, in content order */
    uint32_t nfc;
    ichunk *ch;
    size_t nch;
    vgd_checkpoint *cp;
    size_t ncp;
} iindex;

static void index_free(iindex *x) { free(x->vB); free(x->vC); free(x->fc); free(x->ch); free(x->cp); memset(x, 0, sizeof *x); }

static void put_index(vbuf *b, const iindex *x)
{
    size_t start = b->n;
    vb_v(b, x->nv);
    for (uint32_t k = 0; k < x->nv; ++k) { vb_v(b, x->vB[k] - (k ? x->vB[k - 1] : 0)); vb_v(b, x->vC[k] - (k ? x->vC[k - 1] : 0)); }
    vb_v(b, x->nfc);
    for (uint32_t j = 0; j < x->nfc; ++j) {
        const ifc *f = &x->fc[j];
        vb_v(b, f->nc); vb_v(b, f->base); vb_v(b, f->tail_n);
        if (x->v4) {
            vb_v(b, (uint64_t)f->old | (uint64_t)f->plain << 1 | (uint64_t)f->z93 << 2 | (uint64_t)f->z93c << 3);
            if (f->z93 || f->z93c) {
                vb_u8(b, f->zs.level); vb_u8(b, f->zs.wbits); vb_u8(b, f->zs.memlevel); vb_u8(b, f->zs.strategy); vb_u8(b, f->zs.flush);
                vb_v(b, f->zs.every);
            }
        } else if (x->v3) vb_v(b, (uint64_t)f->old | (uint64_t)f->plain << 1);
        else if (x->v2) vb_v(b, (uint64_t)f->old);
        for (size_t q = 0; q < f->nc; ++q) {
            const ichunk *c = &x->ch[f->c0 + q];
            vb_v(b, c->L); vb_v(b, c->L - c->used); vb_v(b, c->produced == f->base ? 0 : c->produced + 1); vb_v(b, c->rn); vb_v(b, c->ncp);
            vgd_checkpoint prev = { 0, 0, (c->rat + 1) * 8, 0, 0, 0, 0 };
            for (size_t k = 0; k < c->ncp; ++k) {
                const vgd_checkpoint *p = &x->cp[c->cp0 + k];
                vb_v(b, p->obit - prev.obit); vb_v(b, p->cpos - prev.cpos); vb_v(b, p->rbit - prev.rbit);
                vb_v(b, p->mode == VGD_IN_DYNAMIC ? p->rbit - p->hbit : 0);
                vb_u8(b, (unsigned)(p->mode | p->final << 2)); vb_u8(b, p->partial);
                prev = *p;
            }
        }
    }
    unsigned char t[ISC_TRAILER];
    memcpy(t, x->v4 ? MAGIC4 : x->v3 ? MAGIC3 : x->v2 ? MAGIC2 : MAGIC, 8);
    wr64(t + 8, x->Z); wr64(t + 16, x->content_size); wr64(t + 24, x->index_at); wr64(t + 32, b->n - start);
    vb_put(b, t, ISC_TRAILER);
}

/* v4: the encoder of versions 4 and 5, which reads VGISCAB4 records only; the others read versions 1 to 3's */
static int read_trailer(const vg_reader *record, iindex *x, int v4, char *err, size_t errlen)
{
    unsigned char t[ISC_TRAILER];
    memset(x, 0, sizeof *x);
    if (record->size < ISC_TRAILER || rd(record, record->size - ISC_TRAILER, t, ISC_TRAILER) != VG_OK ||
        (v4 ? memcmp(t, MAGIC4, 8) != 0 : (memcmp(t, MAGIC, 8) != 0 && memcmp(t, MAGIC2, 8) != 0 && memcmp(t, MAGIC3, 8) != 0)))
        return seterr(err, errlen, v4 ? "the record is not an ISCAB 4 record" : "the record is not an ISCAB 1 record");
    x->v2 = t[7] == '2';
    x->v3 = t[7] == '3';
    x->v4 = t[7] == '4';
    x->Z = rd64(t + 8); x->content_size = rd64(t + 16); x->index_at = rd64(t + 24); x->index_n = rd64(t + 32);
    if (x->index_at > record->size - ISC_TRAILER || x->index_n != record->size - ISC_TRAILER - x->index_at)
        return seterr(err, errlen, "the record's index does not fit it");
    return VG_OK;
}

/* The index's volumes (all of it but the files' chunks, which need the layout): read from b, i advanced past them. */
static int index_volumes(iindex *x, const unsigned char *b, size_t n, size_t *i)
{
    uint64_t nv;
    if (iv(b, n, i, &nv) || nv == 0 || nv > ISC_MAX_VOLUMES || nv > n / 2) return -1;
    x->vB = calloc((size_t)nv, sizeof *x->vB);
    x->vC = calloc((size_t)nv, sizeof *x->vC);
    if (!x->vB || !x->vC) return -2;
    x->nv = (uint32_t)nv;
    uint64_t B = 0, C = 0;
    for (uint32_t k = 0; k < nv; ++k) {
        uint64_t dB, dC;
        if (iv(b, n, i, &dB) || iv(b, n, i, &dC) || addto(&B, dB, x->Z) || addto(&C, dC, x->content_size)) return -1;
        if (k ? (dB == 0 || dC > dB) : (dB != 0 || dC != 0)) return -1;
        x->vB[k] = B;
        x->vC[k] = C;
    }
    return 0;
}

/* The files' chunks, after the volumes, checked against the layout: every compressed stream's chunks and tail take
 * exactly its data, inflate to exactly its size, and their units lie one after the other before the index. */
static int index_chunks(iindex *x, const islay *L, const unsigned char *b, size_t n, size_t *i)
{
    uint64_t nfc;
    uint32_t want = 0;
    for (uint32_t j = 0; j < L->ns; ++j) want += (L->s[j].flags & F_COMPRESSED) != 0;
    if (iv(b, n, i, &nfc) || nfc != want) return -1;
    x->fc = calloc(want ? want : 1, sizeof *x->fc);
    /* a chunk takes at least 5 index bytes, a checkpoint 6 */
    x->ch = calloc(n / 5 + 1, sizeof *x->ch);
    x->cp = calloc(n / 6 + 1, sizeof *x->cp);
    if (!x->fc || !x->ch || !x->cp) return -2;
    x->nfc = want;
    uint64_t rat = 0;
    size_t nch = 0, ncp = 0;
    uint32_t j = 0;
    for (uint32_t s = 0; s < L->ns; ++s) {
        const isstream *S = &L->s[s];
        if (!(S->flags & F_COMPRESSED)) continue;
        ifc *f = &x->fc[j++];
        uint64_t nc, lat = 0, cat = S->content_at, made = 0;
        if (iv(b, n, i, &nc) || iv(b, n, i, &f->base) || iv(b, n, i, &f->tail_n) || nc > n / 5 + 1 - nch) return -1;
        if (x->v4) {
            /* (versions 4, 5) as version 3's, and zlib 0.93's: one stream (an old-compression file) or finished chunks
             * (2-byte-length chunks), with no chunks of their own in the index */
            uint64_t o, ev;
            if (iv(b, n, i, &o) || o > 15 || ((o & 2) && ((o & 1) || !(S->flags & F_OBFUSCATED))) || ((o & 4) && !(o & 1)) || ((o & 8) && (o & 1)) ||
                ((o & 12) && (nc || f->base)))
                return -1;
            f->old = (int)(o & 1);
            f->plain = (int)((o >> 1) & 1);
            f->z93 = (int)((o >> 2) & 1);
            f->z93c = (int)((o >> 3) & 1);
            if (f->z93 || f->z93c) {
                if (*i + 5 > n) return -1;
                f->zs.level = b[*i]; f->zs.wbits = b[*i + 1]; f->zs.memlevel = b[*i + 2]; f->zs.strategy = b[*i + 3]; f->zs.flush = b[*i + 4];
                *i += 5;
                if (iv(b, n, i, &ev) || f->zs.level < 1 || f->zs.level > 9 || f->zs.wbits < 9 || f->zs.wbits > 15 || f->zs.memlevel < 1 ||
                    f->zs.memlevel > 9 || f->zs.strategy > 2 || f->zs.flush != (f->z93 ? Z093_FULL : Z093_FINISH) || ev < 1 || ev > ISC_Z93_MAX_EVERY ||
                    f->tail_n > S->size)
                    return -1;
                f->zs.every = ev;
                /* the stream (or chunks) take the file's data up to its tail and make all of its expanded bytes */
                lat = S->size - f->tail_n;
                made = S->es;
            }
        } else if (x->v3) {
            /* (version 3) a plain file must be one its descriptor says is obfuscated, read as 2-byte-length chunks */
            uint64_t o;
            if (iv(b, n, i, &o) || o > 3 || ((o & 2) && ((o & 1) || !(S->flags & F_OBFUSCATED)))) return -1;
            f->old = (int)(o & 1);
            f->plain = (int)(o >> 1);
        } else if (x->v2) { uint64_t o; if (iv(b, n, i, &o) || o > 1) return -1; f->old = (int)o; }
        f->c0 = nch;
        f->nc = (size_t)nc;
        for (uint64_t q = 0; q < nc; ++q) {
            ichunk *c = &x->ch[nch++];
            uint64_t L16, tail, pcode, rn, cps;
            if (iv(b, n, i, &L16) || iv(b, n, i, &tail) || iv(b, n, i, &pcode) || iv(b, n, i, &rn) || iv(b, n, i, &cps)) return -1;
            if (L16 < (f->old ? 3u : 1u) || L16 > (f->old ? UINT32_MAX : 0xFFFF) || tail >= L16 || cps == 1 || cps > n / 6 + 1 - ncp) return -1;
            c->L = (uint32_t)L16;
            c->used = (uint32_t)(L16 - tail);
            c->produced = pcode ? pcode - 1 : f->base;
            c->lat = lat;
            c->cat = cat;
            c->rat = rat;
            c->rn = rn;
            if (addto(&lat, f->old ? L16 - 2 : 2 + L16, S->size) || addto(&made, c->produced, S->es) || rn < 1 + tail || addto(&rat, rn, x->index_at)) return -1;
            cat += c->produced;
            c->cp0 = ncp;
            c->ncp = (size_t)cps;
            uint64_t body_end = c->rat + rn - tail;
            vgd_checkpoint prev = { 0, 0, (c->rat + 1) * 8, 0, 0, 0, 0 };
            for (uint64_t k = 0; k < cps; ++k) {
                vgd_checkpoint *p = &x->cp[ncp++];
                uint64_t dob, dcp, drb, hback;
                if (iv(b, n, i, &dob) || iv(b, n, i, &dcp) || iv(b, n, i, &drb) || iv(b, n, i, &hback) || *i + 2 > n) return -1;
                p->obit = prev.obit; p->cpos = prev.cpos; p->rbit = prev.rbit;
                if (addto(&p->obit, dob, (uint64_t)c->used * 8) || addto(&p->cpos, dcp, c->produced) || addto(&p->rbit, drb, body_end * 8)) return -1;
                p->mode = b[*i] & 3; p->final = (b[*i] >> 2) & 1; p->partial = b[*i + 1];
                int extra = b[*i] >> 3;
                *i += 2;
                p->hbit = p->mode == VGD_IN_DYNAMIC ? p->rbit - hback : 0;
                if (extra || p->mode > VGD_IN_DYNAMIC || (p->partial >> (p->obit & 7)) != 0 || p->obit / 8 >= c->used || p->rbit / 8 >= body_end ||
                    (p->mode == VGD_IN_DYNAMIC && (hback == 0 || hback > p->rbit - (c->rat + 1) * 8)) || (p->mode != VGD_IN_DYNAMIC && hback) ||
                    (k == 0 && (dob || dcp || drb || p->mode != VGD_AT_BLOCK)) || (k > 0 && (dob == 0 || drb == 0)))
                    return -1;
                prev = *p;
            }
        }
        f->tail_lat = lat;
        f->tail_rat = rat;
        if (made != S->es || f->tail_n != S->size - lat || addto(&rat, f->tail_n, x->index_at)) return -1;
    }
    x->nch = nch;
    x->ncp = ncp;
    if (*i != n || rat != x->index_at) return -1;
    return 0;
}

/* ---- the encoder -------------------------------------------------------------------------------------------------- */

typedef struct iseg { uint64_t at, n, x; uint32_t stream; } iseg;   /* x: a gap's content byte, or a piece's place in its data */

/* (versions 4, 5) the encoder of a zlib 0.93 stream: its deflate state run forward over the file's content one piece at
 * a time, the latest piece's output, and copies of the state at most every `spacing` bytes of output (Z93_MAX_CP of
 * them, twice as far apart each time they fill up), to go back to. */
#define Z93_MAX_CP 16
#define Z93_CP_SPACING (1u << 20)
typedef struct z93cp { z093 *st; uint64_t pos, made; } z93cp;
typedef struct z93cur {
    uint32_t s;                   /* the stream it runs, or NONE */
    z093 *st;                     /* the state after the piece in buf */
    uint64_t made;                /* the content bytes deflated so far */
    uint64_t bpos;                /* buf holds the stream's bytes [bpos, bpos + blen) */
    size_t blen;
    unsigned char *buf, *in;
    size_t bcap, icap;
    z93cp cp[Z93_MAX_CP];
    size_t ncp;
    uint64_t spacing;
} z93cur;

static void z93cur_reset(z93cur *z)
{
    z093_free(z->st);
    for (size_t k = 0; k < z->ncp; ++k) z093_free(z->cp[k].st);
    z->st = NULL;
    z->ncp = 0;
    z->s = NONE;
    z->made = z->bpos = 0;
    z->blen = 0;
}

typedef struct ienc {
    islay L;
    iindex x;
    const vg_reader *content, *record;
    uint32_t *sfc;                /* per stream: its entry in x.fc, or NONE (stored) */
    iseg *seg;
    size_t nseg;
    vgu_cursor *cur;
    size_t cur_chunk;             /* the chunk the cursor is open on, or SIZE_MAX */
    z93cur z;                     /* (versions 4, 5) */
} ienc;

static void enc_free(ienc *E)
{
    z93cur_reset(&E->z);
    free(E->z.buf);
    free(E->z.in);
    lay_free(&E->L);
    index_free(&E->x);
    free(E->sfc);
    free(E->seg);
    vgu_cursor_free(E->cur);
    memset(E, 0, sizeof *E);
}

static void iscab_encoder_close(void *h)
{
    if (!h) return;
    enc_free(h);
    free(h);
}

/* the volume reader of the encoder: each volume's header where the record's index says it is in the content */
typedef struct evol { const vg_reader *content; const iindex *x; uint32_t version; } evol;
static int evol_get(void *ctx, uint32_t k, uint64_t B, unsigned char *hb, uint32_t hs, char *err, size_t errlen)
{
    const evol *e = ctx;
    if (k >= e->x->nv) return 0;
    if (B != e->x->vB[k]) { seterr(err, errlen, "the record's volumes are not where the header puts them"); return VG_ERR; }
    if (rd(e->content, e->x->vC[k], hb, hs) != VG_OK) { seterr(err, errlen, "a volume's header is not in the content"); return VG_ERR; }
    if (rd32(hb) != ISC_SIG || rd32(hb + 4) != e->version) { seterr(err, errlen, "the content holds no volume header where the record says"); return VG_ERR; }
    return 1;
}

/* Builds an encoder's state: the layout again from the side input and the content, the index, the segments. With
 * check_units, every unit is checked as an encoder needs (vgu_check). */
static int enc_build(ienc *E, const vg_reader *content, const vg_reader *record, const vg_reader *side, int check_units,
                     int v4, char *err, size_t errlen)
{
    memset(E, 0, sizeof *E);
    E->content = content;
    E->record = record;
    E->cur_chunk = SIZE_MAX;
    E->z.s = NONE;
    iindex *x = &E->x;
    if (read_trailer(record, x, v4, err, errlen) != VG_OK) return VG_ERR;
    if (x->content_size != content->size) return seterr(err, errlen, "the content is not the size its record says");
    unsigned char *b = malloc(x->index_n ? (size_t)x->index_n : 1);
    if (!b || rd(record, x->index_at, b, (size_t)x->index_n) != VG_OK) { free(b); return seterr(err, errlen, "the record's index does not read"); }
    size_t i = 0, n = (size_t)x->index_n;
    int r = index_volumes(x, b, n, &i);
    if (r) { free(b); return seterr(err, errlen, r == -2 ? "out of memory" : "the record's index is not consistent"); }
    if (hdr_parse(side, &E->L.H, err, errlen) != VG_OK) { free(b); return VG_ERR; }
    E->L.Z = x->Z;
    evol ev = { content, x, E->L.H.version };
    if (lay_out(&E->L, evol_get, &ev, err, errlen) != VG_OK) { free(b); return VG_ERR; }
    const islay *L = &E->L;
    int same = L->nv == x->nv && L->content_size == x->content_size;
    for (uint32_t k = 0; same && k < L->nv; ++k) same = L->v[k].B == x->vB[k] && L->v[k].C == x->vC[k];
    if (!same) { free(b); return seterr(err, errlen, "the record was not made from this container's layout (or with another header file)"); }
    r = index_chunks(x, L, b, n, &i);
    free(b);
    if (r) return seterr(err, errlen, r == -2 ? "out of memory" : "the record's index is not consistent");
    E->sfc = malloc((L->ns ? L->ns : 1) * sizeof *E->sfc);
    E->seg = malloc((2 * L->npc + 1) * sizeof *E->seg);
    if (!E->sfc || !E->seg) return seterr(err, errlen, "out of memory");
    for (uint32_t s = 0, j = 0; s < L->ns; ++s) E->sfc[s] = (L->s[s].flags & F_COMPRESSED) ? j++ : NONE;
    /* (version 3) a file taken as plain: its data is not obfuscated, whatever its descriptor says */
    for (uint32_t s = 0; s < L->ns; ++s)
        if (E->sfc[s] != NONE && x->fc[E->sfc[s]].plain) E->L.s[s].flags &= (uint16_t)~F_OBFUSCATED;
    uint64_t at = 0, cat = 0;
    for (size_t j = 0; j < L->npc; ++j) {
        const ispiece *p = &L->pc[j];
        if (p->at > at) { iseg g = { at, p->at - at, cat, NONE }; E->seg[E->nseg++] = g; cat += p->at - at; }
        iseg q = { p->at, p->n, p->loff, p->stream };
        E->seg[E->nseg++] = q;
        at = p->at + p->n;
    }
    if (L->Z > at) { iseg g = { at, L->Z - at, cat, NONE }; E->seg[E->nseg++] = g; }
    E->cur = vgu_cursor_new();
    if (!E->cur) return seterr(err, errlen, "out of memory");
    if (check_units)
        for (size_t c = 0; c < x->nch; ++c) {
            char why[512];
            if (vgu_check(E->cur, record, x->ch[c].rat, x->ch[c].rat + x->ch[c].rn, why, sizeof why) != VG_OK)
                return seterr(err, errlen, "chunk %zu: %s", c, why);
        }
    return VG_OK;
}

static void *encoder_open_v(const vg_reader *content, const vg_reader *record, const vg_reader *sides, int v4, char *err, size_t errlen)
{
    ienc *E = calloc(1, sizeof *E);
    if (!E) { seterr(err, errlen, "out of memory"); return NULL; }
    if (enc_build(E, content, record, &sides[0], 1, v4, err, errlen) != VG_OK) { iscab_encoder_close(E); return NULL; }
    return E;
}
static void *iscab_encoder_open_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    return encoder_open_v(content, record, sides, 0, err, errlen);
}

static uint64_t encoded_size_v(const vg_reader *content, const vg_reader *record, int v4, char *err, size_t errlen)
{
    iindex x;
    if (read_trailer(record, &x, v4, err, errlen) != VG_OK) return UINT64_MAX;
    if (x.content_size != content->size) { seterr(err, errlen, "the content is not the size its record says"); return UINT64_MAX; }
    return x.Z;
}
static uint64_t iscab_encoded_size_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return encoded_size_v(content, record, 0, err, errlen);
}

/* (versions 4, 5) bytes [loff, loff + n) of a zlib 0.93 stream (file s, its entry f), made from its content from the
 * stream's start or from the latest copy of the state at or before loff */
static int z93_read(ienc *E, uint32_t s, const ifc *f, uint64_t loff, unsigned char *o, size_t n, char *err, size_t errlen)
{
    z93cur *z = &E->z;
    const isstream *S = &E->L.s[s];
    const size_t every = (size_t)f->zs.every;
    if (!z->buf || z->icap < every) {
        free(z->buf); free(z->in);
        z->icap = every; z->bcap = z093_bound(every) + 2;
        z->buf = malloc(z->bcap); z->in = malloc(z->icap);
        if (!z->buf || !z->in) { z->icap = 0; return seterr(err, errlen, "out of memory"); }
        z93cur_reset(z);
    }
    while (n) {
        if (z->s != s || loff < z->bpos) {
            /* start again: from the latest copy at or before loff, else from the stream's start */
            size_t best = SIZE_MAX;
            if (z->s == s)
                for (size_t k = 0; k < z->ncp; ++k) if (z->cp[k].pos <= loff && (best == SIZE_MAX || z->cp[k].pos > z->cp[best].pos)) best = k;
            if (z->s != s) { z93cur_reset(z); z->s = s; z->spacing = Z93_CP_SPACING; }
            z093_free(z->st);
            z->st = best != SIZE_MAX ? z093_dup(z->cp[best].st) : z093_new(f->zs.level, f->zs.wbits, f->zs.memlevel, f->zs.strategy);
            if (!z->st) { z->s = NONE; return seterr(err, errlen, "out of memory"); }
            z->bpos = best != SIZE_MAX ? z->cp[best].pos : 0;
            z->made = best != SIZE_MAX ? z->cp[best].made : 0;
            z->blen = 0;
        }
        while (loff >= z->bpos + z->blen) {
            if (z->made >= S->es) { z->s = NONE; return seterr(err, errlen, "file %u's stream ends before byte %llu", S->file, (unsigned long long)loff); }
            const uint64_t at = z->bpos + z->blen;
            /* a copy of the state before this piece, every `spacing` bytes of output */
            if (at && at / z->spacing > (z->ncp ? z->cp[z->ncp - 1].pos / z->spacing : 0)) {
                if (z->ncp == Z93_MAX_CP) {
                    /* full: every other copy goes, and the next ones are twice as far apart */
                    for (size_t k = 0; k < Z93_MAX_CP; k += 2) z093_free(z->cp[k].st);
                    for (size_t k = 0; k < Z93_MAX_CP / 2; ++k) z->cp[k] = z->cp[2 * k + 1];
                    z->ncp = Z93_MAX_CP / 2;
                    z->spacing *= 2;
                }
                z093 *c = z093_dup(z->st);
                if (!c) { z->s = NONE; return seterr(err, errlen, "out of memory"); }
                z93cp q = { c, at, z->made };
                z->cp[z->ncp++] = q;
            }
            const size_t k = S->es - z->made < every ? (size_t)(S->es - z->made) : every;
            if (rd(E->content, S->content_at + z->made, z->in, k) != VG_OK) { z->s = NONE; return seterr(err, errlen, "the content does not read"); }
            /* (a finished chunk: its 2-byte length first, then the state reset for the next one) */
            const size_t h = f->z93c ? 2 : 0;
            const long r = z093_put(z->st, z->in, k, f->zs.flush, z->buf + h, z->bcap - h);
            if (r < 0 || (h && (r > 0xFFFF || z093_reset(z->st) != 0))) { z->s = NONE; return seterr(err, errlen, "zlib 0.93's deflate failed"); }
            if (h) { z->buf[0] = (unsigned char)r; z->buf[1] = (unsigned char)(r >> 8); }
            z->bpos = at;
            z->blen = (size_t)r + h;
            z->made += k;
        }
        const size_t off = (size_t)(loff - z->bpos);
        const size_t k = z->blen - off < n ? z->blen - off : n;
        memcpy(o, z->buf + off, k);
        o += k; loff += k; n -= k;
    }
    return VG_OK;
}

/* bytes [loff, loff + n) of stream s's data as the container has them before obfuscation */
static int stream_plain(ienc *E, uint32_t s, uint64_t loff, unsigned char *o, size_t n, char *err, size_t errlen)
{
    const isstream *S = &E->L.s[s];
    if (E->sfc[s] == NONE) {
        if (rd(E->content, S->content_at + loff, o, n) != VG_OK) return seterr(err, errlen, "the content does not read");
        return VG_OK;
    }
    const ifc *f = &E->x.fc[E->sfc[s]];
    while (n) {
        size_t k;
        if (loff >= f->tail_lat) {
            /* the bytes after the last chunk, as the record keeps them */
            k = n;
            if (rd(E->record, f->tail_rat + (loff - f->tail_lat), o, k) != VG_OK) return seterr(err, errlen, "the record does not read");
        } else if (f->z93 || f->z93c) {
            /* (versions 4, 5) one zlib 0.93 stream, or its finished chunks, up to the tail */
            k = f->tail_lat - loff < n ? (size_t)(f->tail_lat - loff) : n;
            if (z93_read(E, s, f, loff, o, k, err, errlen) != VG_OK) return VG_ERR;
        } else {
            /* the last chunk that starts at or before loff */
            size_t lo = 0, hi = f->nc;
            while (hi - lo > 1) { size_t m = (lo + hi) / 2; if (E->x.ch[f->c0 + m].lat <= loff) lo = m; else hi = m; }
            const size_t ci = f->c0 + lo;
            const ichunk *c = &E->x.ch[ci];
            uint64_t rel = loff - c->lat + (f->old ? 2 : 0);   /* (version 2: a stream with no length before it) */
            if (rel < 2) {
                /* the chunk's length, little-endian */
                unsigned char h[2] = { (unsigned char)c->L, (unsigned char)(c->L >> 8) };
                k = (size_t)(2 - rel) < n ? (size_t)(2 - rel) : n;
                memcpy(o, h + rel, k);
            } else {
                if (E->cur_chunk != ci) {
                    vgu_unit u = { c->rat, c->rat + c->rn, c->cat, c->produced, 0, c->L, c->used, c->ncp ? E->x.cp + c->cp0 : NULL, c->ncp };
                    E->cur_chunk = SIZE_MAX;
                    if (vgu_cursor_open(E->cur, E->content, E->record, &u, err, errlen) != VG_OK) return VG_ERR;
                    E->cur_chunk = ci;
                }
                uint64_t off = rel - 2, lim = f->old ? c->L - 2 : c->L;   /* (a one-stream chunk: never the 03 00 after it) */
                k = lim - off < n ? (size_t)(lim - off) : n;
                if (vgu_cursor_read(E->cur, off, o, k, err, errlen) != VG_OK) { E->cur_chunk = SIZE_MAX; return VG_ERR; }
            }
        }
        o += k;
        loff += k;
        n -= k;
    }
    return VG_OK;
}

static int iscab_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    ienc *E = h;
    unsigned char *o = buf;
    if (at > E->L.Z || n > E->L.Z - at) return seterr(err, errlen, "read past the container's end");
    while (n) {
        /* the segment that holds `at` */
        size_t lo = 0, hi = E->nseg;
        while (hi - lo > 1) { size_t m = (lo + hi) / 2; if (E->seg[m].at <= at) lo = m; else hi = m; }
        const iseg *g = &E->seg[lo];
        uint64_t off = at - g->at;
        size_t k = g->n - off < n ? (size_t)(g->n - off) : n;
        if (g->stream == NONE) {
            if (rd(E->content, g->x + off, o, k) != VG_OK) return seterr(err, errlen, "the content does not read");
        } else {
            uint64_t loff = g->x + off;
            if (stream_plain(E, g->stream, loff, o, k, err, errlen) != VG_OK) return VG_ERR;
            if (E->L.s[g->stream].flags & F_OBFUSCATED)
                for (size_t j = 0; j < k; ++j) o[j] = ob(o[j], loff + j);
        }
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}

/* ---- decode ------------------------------------------------------------------------------------------------------- */

typedef struct tee { unsigned char *p; size_t n, cap; } tee;
typedef struct dec {
    const vg_reader *r, *side;
    vg_writer *content, *record;
    uint64_t conn, recn;
    tee tc, tr;
    int teeing;
    char *err;
    size_t errlen;
    int v4;                       /* (versions 4, 5) the record is VGISCAB4 */
} dec;

static void tee_drop(dec *D) { free(D->tc.p); free(D->tr.p); memset(&D->tc, 0, sizeof D->tc); memset(&D->tr, 0, sizeof D->tr); D->teeing = 0; }
static void tee_put(dec *D, tee *t, const void *p, size_t n)
{
    if (!D->teeing) return;
    if (D->tc.n + D->tr.n + n > ISC_TEE) { tee_drop(D); return; }
    if (t->n + n > t->cap) {
        size_t c = t->cap ? t->cap : 65536;
        while (c < t->n + n) c *= 2;
        unsigned char *q = realloc(t->p, c);
        if (!q) { tee_drop(D); return; }
        t->p = q;
        t->cap = c;
    }
    memcpy(t->p + t->n, p, n);
    t->n += n;
}
static int dw_content(void *ctx, const void *p, size_t n)
{
    dec *D = ctx;
    if (!n) return VG_OK;
    if (D->content->write(D->content->ctx, p, n) != VG_OK) return VG_ERR;
    D->conn += n;
    tee_put(D, &D->tc, p, n);
    return VG_OK;
}
static int dw_record(void *ctx, const void *p, size_t n)
{
    dec *D = ctx;
    if (!n) return VG_OK;
    if (D->record->write(D->record->ctx, p, n) != VG_OK) return VG_ERR;
    D->recn += n;
    tee_put(D, &D->tr, p, n);
    return VG_OK;
}

typedef struct memr { const unsigned char *p; } memr;
static int memr_read(void *ctx, uint64_t at, void *b, size_t n) { memcpy(b, ((const memr *)ctx)->p + at, n); return VG_OK; }

/* Bytes [loff, loff + n) of stream S's data from the container, deobfuscated when it is obfuscated (and each byte
 * obfuscated again and compared, as the encoder will make it). raw: room for n bytes. */
static int read_data(const dec *D, const islay *L, const isstream *S, uint64_t loff, unsigned char *o, unsigned char *raw, size_t n)
{
    const ispiece *pc = L->spc + S->pc0;
    size_t j = 0;
    while (j < S->npc && pc[j].loff + pc[j].n <= loff) ++j;
    unsigned char *w = (S->flags & F_OBFUSCATED) ? raw : o;
    for (size_t done = 0; done < n; ++j) {
        if (j >= S->npc) return VG_ERR;
        uint64_t off = loff + done - pc[j].loff;
        size_t k = pc[j].n - off < n - done ? (size_t)(pc[j].n - off) : n - done;
        if (rd(D->r, pc[j].at + off, w + done, k) != VG_OK) return VG_ERR;
        done += k;
    }
    if (S->flags & F_OBFUSCATED)
        for (size_t i = 0; i < n; ++i) {
            o[i] = deob(raw[i], loff + i);
            if (ob(o[i], loff + i) != raw[i]) return VG_ERR;
        }
    return VG_OK;
}

typedef struct cplist { vgd_checkpoint *p; size_t n, cap; } cplist;
static int cp_push(void *user, const vgd_checkpoint *cp)
{
    cplist *l = user;
    if (l->n == l->cap) {
        size_t cap = l->cap ? l->cap * 2 : 256;
        vgd_checkpoint *q = realloc(l->p, cap * sizeof *q);
        if (!q) return VG_ERR;
        l->p = q;
        l->cap = cap;
    }
    l->p[l->n++] = *cp;
    return VG_OK;
}

typedef struct chlist { ichunk *p; size_t n, cap; } chlist;
static ichunk *ch_push(chlist *l)
{
    if (l->n == l->cap) {
        size_t cap = l->cap ? l->cap * 2 : 1024;
        ichunk *q = realloc(l->p, cap * sizeof *q);
        if (!q) return NULL;
        l->p = q;
        l->cap = cap;
    }
    memset(&l->p[l->n], 0, sizeof *l->p);
    return &l->p[l->n++];
}

/* the content as the structural check reads it: only its gaps, from the container */
typedef struct gapview { const vg_reader *r; const islay *L; } gapview;
static int gapview_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const gapview *g = ctx;
    const islay *L = g->L;
    /* gap j is the bytes before piece j (or, j = npc, after the last one); in the content it ends where piece j starts
     * less the pieces before it. The first gap that ends after `at` holds it. */
    size_t lo = 0, hi = L->npc;
    while (lo < hi) {
        size_t m = (lo + hi) / 2;
        if (L->pc[m].at - L->pcb[m] > at) hi = m; else lo = m + 1;
    }
    uint64_t start = lo ? L->pc[lo - 1].at + L->pc[lo - 1].n : 0, end = lo < L->npc ? L->pc[lo].at : L->Z;
    uint64_t cstart = start - L->pcb[lo];
    if (at < cstart || n > end - start - (at - cstart)) return VG_ERR;
    return rd(g->r, start + (at - cstart), buf, n);
}
/* the record as the structural check reads it: only its index (bytes before it read as zero) */
typedef struct memspan { const unsigned char *p; uint64_t at; size_t n; } memspan;
static int memspan_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const memspan *m = ctx;
    memset(buf, 0, n);
    if (at + n <= m->at || at >= m->at + m->n) return VG_OK;
    uint64_t lo = at > m->at ? at : m->at, hi = at + n < m->at + m->n ? at + n : m->at + m->n;
    memcpy((unsigned char *)buf + (lo - at), m->p + (lo - m->at), (size_t)(hi - lo));
    return VG_OK;
}

/* the whole container encoded again from decode's copies of content and record, and compared with it */
static int check_whole(dec *D)
{
    memr mc = { D->tc.p }, mr = { D->tr.p };
    vg_reader rc = { &mc, D->tc.n, memr_read }, rr = { &mr, D->tr.n, memr_read };
    char why[512];
    unsigned char *a = malloc(1u << 16), *b = malloc(1u << 16);
    ienc *E = NULL;
    int ok = VG_ERR;
    if (!a || !b) { seterr(D->err, D->errlen, "out of memory"); goto out; }
    if (encoded_size_v(&rc, &rr, D->v4, why, sizeof why) != D->r->size) { seterr(D->err, D->errlen, "the encoded size differs"); goto out; }
    E = encoder_open_v(&rc, &rr, D->side, D->v4, why, sizeof why);
    if (!E) { seterr(D->err, D->errlen, "the record does not open: %s", why); goto out; }
    for (uint64_t at = 0; at < D->r->size;) {
        size_t n = D->r->size - at < (1u << 16) ? (size_t)(D->r->size - at) : (1u << 16);
        if (iscab_encode(E, at, a, n, why, sizeof why) != VG_OK) { seterr(D->err, D->errlen, "the container does not encode: %s", why); goto out; }
        if (rd(D->r, at, b, n) != VG_OK || memcmp(a, b, n) != 0) {
            seterr(D->err, D->errlen, "the container encodes other than it is near byte %llu", (unsigned long long)at); goto out;
        }
        at += n;
    }
    ok = VG_OK;
out:
    iscab_encoder_close(E);
    free(a);
    free(b);
    return ok;
}

/* (version 2) the bytes of a stream's data as a reader (deobfuscated), for a one-stream file's unit */
typedef struct sdr { const dec *D; const islay *L; const isstream *S; uint64_t at, n; unsigned char *raw; size_t cap; } sdr;
static const unsigned char FINAL_BLOCK[2] = { 0x03, 0x00 };   /* an empty last block with the fixed codes */
/* chunk [at, at + n) of the stream's data, then 03 00: the open stream as a whole one (as gzip.c reads an open member) */
static int sdr_read(void *ctx, uint64_t at, void *b, size_t n)
{
    sdr *r = ctx;
    unsigned char *o = b;
    if (at < r->n) {
        size_t k = r->n - at < n ? (size_t)(r->n - at) : n;
        if (k > r->cap) {
            unsigned char *q = realloc(r->raw, k);
            if (!q) return VG_ERR;
            r->raw = q; r->cap = k;
        }
        if (read_data(r->D, r->L, r->S, r->at + at, o, r->raw, k) != VG_OK) return VG_ERR;
        o += k; at += k; n -= k;
    }
    if (n) {
        if (at - r->n + n > 2) return VG_ERR;
        memcpy(o, FINAL_BLOCK + (at - r->n), n);
    }
    return VG_OK;
}

/* (version 2) the next chunk of InstallShield 5's old compression from pos: up to and with the next 00 00 FF FF (a flush's
 * empty stored block), skipping one whose next byte is odd (a marker inside a block: unshield's rule). Its length, or 0
 * when there is no marker. */
static uint64_t old_chunk(const dec *D, const islay *L, const isstream *S, uint64_t pos, unsigned char *buf, unsigned char *raw, size_t bufn)
{
    uint32_t w = 0;
    int have = 0;
    for (uint64_t at = pos; at < S->size;) {
        size_t k = S->size - at < bufn ? (size_t)(S->size - at) : bufn;
        if (read_data(D, L, S, at, buf, raw, k) != VG_OK) return 0;
        for (size_t i = 0; i < k; ++i) {
            w = w << 8 | buf[i];
            if (++have >= 4 && w == 0x0000FFFFu) {
                const uint64_t end = at + i + 1;
                unsigned char nx;
                if (end < S->size && (read_data(D, L, S, end, &nx, raw, 1) != VG_OK || (nx & 1))) continue;
                return end - pos;
            }
        }
        at += k;
    }
    return 0;
}

/* (version 2) whether a compressed file's data walks as chunks: its 2-byte lengths, from its start, lead exactly to its
 * end (or leave fewer than 3 bytes, as the chunk loop stops). -1: the data does not read */
static int walks_as_chunks(const dec *D, const islay *L, const isstream *S, unsigned char *raw)
{
    uint64_t pos = 0;
    int n = 0;
    while (S->size - pos >= 3) {
        unsigned char h2[2];
        if (read_data(D, L, S, pos, h2, raw, 2) != VG_OK) return -1;
        uint32_t len = rd16(h2);
        if (len == 0 || len > S->size - pos - 2) return 0;
        pos += 2 + (uint64_t)len;
        n++;
    }
    return n > 0;
}

/* (version 3) whether a compressed file's data, read as it is now flagged (obfuscated or not), walks as 2-byte-length
 * chunks of raw deflate from its start, each inflating on its own: first_only, its first chunk; else every chunk, to
 * exactly its expanded size with nothing left over. -1: out of memory or a read error. */
static int chunks_inflate(const dec *D, const islay *L, const isstream *S, unsigned char *buf, unsigned char *raw, int first_only)
{
    uint64_t pos = 0, made = 0;
    unsigned char *out = malloc(1u << 16);
    if (!out) return -1;
    int ok = 1;
    while (ok && S->size - pos >= 3) {
        unsigned char h2[2];
        if (read_data(D, L, S, pos, h2, raw, 2) != VG_OK) { free(out); return -1; }
        uint32_t len = rd16(h2);
        if (len == 0 || len > S->size - pos - 2) break;   /* (bytes after the last chunk, as decode reads them) */
        if (read_data(D, L, S, pos + 2, buf, raw, len) != VG_OK) { free(out); return -1; }
        z_stream z;
        memset(&z, 0, sizeof z);
        if (inflateInit2(&z, -15) != Z_OK) { free(out); return -1; }
        z.next_in = buf; z.avail_in = len;
        int r;
        do {
            z.next_out = out; z.avail_out = 1u << 16;
            r = inflate(&z, Z_NO_FLUSH);
            made += (1u << 16) - z.avail_out;
        } while (r == Z_OK && z.avail_in);
        if (r == Z_OK) { z.next_out = out; z.avail_out = 1u << 16; r = inflate(&z, Z_FINISH); made += (1u << 16) - z.avail_out; }
        inflateEnd(&z);
        if (r != Z_STREAM_END || made > S->es) ok = 0;
        pos += 2 + (uint64_t)len;
        if (first_only) break;
    }
    free(out);
    if (!ok) return 0;
    return first_only ? pos > 0 : (pos > 0 && made == S->es);
}

/* (versions 4, 5) One pass over a compressed file's data as ONE zlib 0.93 stream of setting zs: the data inflated as one
 * raw deflate stream (full flushes join InstallShield 5's chunks into one), and with verify every zs->every bytes it makes
 * (the last piece shorter) deflated again by zlib 0.93 (z093.h) with the setting's flush and compared with the data.
 * 1: they agree, all of the file's expanded bytes made (*end: where the stream ends in the data, with verify; with cw,
 * the expanded bytes written to it); 0: they do not; -1: out of memory, a read error or a writer's error. */
static int z93_pass(const dec *D, const islay *L, const isstream *S, const z93set *zs, vg_writer *cw, int verify, uint64_t *end)
{
    const size_t every = (size_t)zs->every, IN = 1u << 16, OB = z093_bound(every);
    unsigned char *pb = malloc(every), *ib = malloc(IN), *raw = malloc(OB > IN ? OB : IN);
    unsigned char *ob = verify ? malloc(OB) : NULL, *db = verify ? malloc(OB) : NULL;
    z093 *c = verify ? z093_new(zs->level, zs->wbits, zs->memlevel, zs->strategy) : NULL;
    z_stream z;
    memset(&z, 0, sizeof z);
    const int zinit = inflateInit2(&z, -15) == Z_OK;
    int rc = -1;
    uint64_t inpos = 0, made = 0, pos = 0;
    if (!pb || !ib || !raw || (verify && (!ob || !db || !c)) || !zinit) goto out;
    rc = 0;
    while (made < S->es) {
        const size_t k = S->es - made < every ? (size_t)(S->es - made) : every;
        size_t got = 0;
        while (got < k) {
            if (z.avail_in == 0) {
                if (inpos >= S->size) goto out;   /* the data ends first: not such a stream */
                const size_t m = S->size - inpos < IN ? (size_t)(S->size - inpos) : IN;
                if (read_data(D, L, S, inpos, ib, raw, m) != VG_OK) { rc = -1; goto out; }
                inpos += m;
                z.next_in = ib;
                z.avail_in = (uInt)m;
            }
            const uInt before = z.avail_in;
            z.next_out = pb + got;
            z.avail_out = (uInt)(k - got);
            const int r = inflate(&z, Z_SYNC_FLUSH);
            const size_t was = got;
            got = k - z.avail_out;
            if (r == Z_STREAM_END ? got < k : (r != Z_OK && r != Z_BUF_ERROR)) goto out;   /* (a last block: never in one) */
            if (got == was && z.avail_in == before && z.avail_in) goto out;
        }
        if (verify) {
            const long r = z093_put(c, pb, k, zs->flush, ob, OB);
            if (r < 0) { rc = -1; goto out; }
            if ((uint64_t)r > S->size - pos) goto out;
            if (read_data(D, L, S, pos, db, raw, (size_t)r) != VG_OK) { rc = -1; goto out; }
            if (memcmp(ob, db, (size_t)r) != 0) goto out;
            pos += (uint64_t)r;
        }
        if (cw && cw->write(cw->ctx, pb, k) != VG_OK) { rc = -1; goto out; }
        made += k;
    }
    if (verify) *end = pos;
    rc = 1;
out:
    if (zinit) inflateEnd(&z);
    z093_free(c);
    free(pb); free(ib); free(raw); free(ob); free(db);
    return rc;
}

/* (versions 4, 5) One pass over a file of 2-byte-length chunks as zlib 0.93's finished chunks of setting zs: each chunk
 * inflated on its own (it must end its stream exactly at its length and make zs->every bytes, the last one the rest),
 * and with verify the same bytes deflated by zlib 0.93 with Z_FINISH, the state reset after each chunk (its window kept),
 * and compared with the chunk. As z93_pass returns; *end: where the last chunk ends in the data. */
static int z93c_pass(const dec *D, const islay *L, const isstream *S, const z93set *zs, vg_writer *cw, int verify, uint64_t *end)
{
    const size_t every = (size_t)zs->every, OB = z093_bound(every);
    unsigned char *pb = malloc(every), *cb = malloc(0x10000), *raw = malloc(OB > 0x10000 ? OB : 0x10000), *ob = verify ? malloc(OB) : NULL;
    z093 *c = verify ? z093_new(zs->level, zs->wbits, zs->memlevel, zs->strategy) : NULL;
    int rc = -1;
    uint64_t made = 0, pos = 0;
    if (!pb || !cb || !raw || (verify && (!ob || !c))) goto out;
    rc = 0;
    while (made < S->es) {
        const size_t k = S->es - made < every ? (size_t)(S->es - made) : every;
        unsigned char h2[2];
        if (S->size - pos < 3) goto out;
        if (read_data(D, L, S, pos, h2, raw, 2) != VG_OK) { rc = -1; goto out; }
        const uint32_t len = rd16(h2);
        if (len == 0 || len > S->size - pos - 2) goto out;
        if (read_data(D, L, S, pos + 2, cb, raw, len) != VG_OK) { rc = -1; goto out; }
        z_stream z;
        memset(&z, 0, sizeof z);
        if (inflateInit2(&z, -15) != Z_OK) { rc = -1; goto out; }
        z.next_in = cb; z.avail_in = len; z.next_out = pb; z.avail_out = (uInt)k;
        int r = inflate(&z, Z_FINISH);
        const int whole = r == Z_STREAM_END && z.avail_in == 0 && z.avail_out == 0;
        inflateEnd(&z);
        if (!whole) goto out;
        if (verify) {
            const long m = z093_put(c, pb, k, Z093_FINISH, ob, OB);
            if (m < 0 || z093_reset(c) != 0) { rc = -1; goto out; }
            if ((uint64_t)m != len || memcmp(ob, cb, len) != 0) goto out;
        }
        if (cw && cw->write(cw->ctx, pb, k) != VG_OK) { rc = -1; goto out; }
        made += k;
        pos += 2 + (uint64_t)len;
    }
    *end = pos;
    rc = 1;
out:
    z093_free(c);
    free(pb); free(cb); free(raw); free(ob);
    return rc;
}

/* (versions 4, 5) the settings found so far in one decode (the latest first) */
#define Z93_FOUND 8
typedef struct z93search { z93set found[Z93_FOUND], cfound[Z93_FOUND]; int nfound, ncfound, cfails; } z93search;

/* the bytes a raw deflate chunk inflates to on its own (it may end unfinished), or -1 */
static int64_t inflated_size(const unsigned char *p, size_t n)
{
    unsigned char out[16384];
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, -15) != Z_OK) return -1;
    z.next_in = (Bytef *)(uintptr_t)p;
    z.avail_in = (uInt)n;
    int64_t made = 0;
    int r;
    do {
        z.next_out = out;
        z.avail_out = sizeof out;
        r = inflate(&z, Z_SYNC_FLUSH);
        made += (int64_t)(sizeof out - z.avail_out);
    } while (r == Z_OK && (z.avail_in || z.avail_out == 0));
    inflateEnd(&z);
    return r == Z_OK || r == Z_STREAM_END || (r == Z_BUF_ERROR && !z.avail_in) ? made : -1;
}

/* (versions 4, 5) whether an old-compression file is one zlib 0.93 stream (z093.c says how InstallShield 5 made them),
 * and with which setting. Its pieces: the first chunk's inflated size when the file has more (else 10240, or the file's
 * size when that is larger). The settings: those found earlier in this decode, then every level (6, 9, 1 to 5, 7, 8) at
 * memLevel 8 and then 9, with a 32 KiB window and the default strategy (InstallShield 5 offers no other: its volumes
 * show level 6 and memLevel 8, zlib's defaults; the record keeps all four, so another setting found later is only a
 * longer search); each until its first byte that is not the file's. 1: found
 * (*out, *end), 0: not, -1: an error. */
static int z93_find(const dec *D, const islay *L, const isstream *S, z93search *q, unsigned char *buf, unsigned char *raw, size_t bufn,
                    z93set *out, uint64_t *end)
{
    static const uint8_t LV[9] = { 6, 9, 1, 2, 3, 4, 5, 7, 8 }, ML[2] = { 8, 9 };
    const uint64_t len = old_chunk(D, L, S, 0, buf, raw, bufn);
    if (!len || len > bufn) return 0;
    if (read_data(D, L, S, 0, buf, raw, (size_t)len) != VG_OK) return -1;
    const int64_t k1 = inflated_size(buf, (size_t)len);
    if (k1 <= 0) return 0;
    const uint64_t every = (uint64_t)k1 < S->es ? (uint64_t)k1 : S->es <= 10240 ? 10240 : S->es;
    if (every > ISC_Z93_MAX_EVERY) return 0;
    for (int j = 0; j < q->nfound; ++j) {
        z93set t = q->found[j];
        t.every = every;
        const int r = z93_pass(D, L, S, &t, NULL, 1, end);
        if (r) {
            if (r > 0) { *out = t; memmove(q->found + 1, q->found, (size_t)j * sizeof *q->found); q->found[0] = t; }
            return r;
        }
    }
    for (int m = 0; m < 2; ++m)
        for (int l = 0; l < 9; ++l) {
            z93set t = { LV[l], 15, ML[m], 0, Z093_FULL, every };
            int seen = 0;
            for (int j = 0; j < q->nfound && !seen; ++j)
                seen = q->found[j].level == t.level && q->found[j].wbits == t.wbits && q->found[j].memlevel == t.memlevel && q->found[j].strategy == t.strategy;
            if (seen) continue;
            const int r = z93_pass(D, L, S, &t, NULL, 1, end);
            if (r < 0) return -1;
            if (r > 0) {
                *out = t;
                if (q->nfound < Z93_FOUND) q->nfound++;
                memmove(q->found + 1, q->found, (size_t)(q->nfound - 1) * sizeof *q->found);
                q->found[0] = t;
                return 1;
            }
        }
    return 0;
}

/* (versions 4, 5) whether a file of 2-byte-length chunks is zlib 0.93's finished chunks (z093.c), and with which setting:
 * the chunks' size the first one's inflated size when the file has more (else the file's size); the settings those
 * found earlier in this decode, then every level (6, 9, 1 to 5, 7, 8) at memLevel 8 and 9 with a 32 KiB window and the
 * default strategy, until three files of a decode have tried them all in vain (later zlibs made the volume: its
 * chunks are zlib family units). 1: found (*out, *end), 0: not, -1: an error. */
static int z93c_find(const dec *D, const islay *L, const isstream *S, z93search *q, unsigned char *buf, unsigned char *raw, z93set *out, uint64_t *end)
{
    static const uint8_t LV[9] = { 6, 9, 1, 2, 3, 4, 5, 7, 8 }, ML[2] = { 8, 9 };
    unsigned char h2[2];
    if (S->size < 3 || read_data(D, L, S, 0, h2, raw, 2) != VG_OK) return S->size < 3 ? 0 : -1;
    const uint32_t len = rd16(h2);
    if (len == 0 || len > S->size - 2) return 0;
    if (read_data(D, L, S, 2, buf, raw, len) != VG_OK) return -1;
    const int64_t k1 = inflated_size(buf, len);
    if (k1 <= 0) return 0;
    const uint64_t every = (uint64_t)k1 < S->es ? (uint64_t)k1 : S->es;
    if (every > ISC_Z93_MAX_EVERY) return 0;
    for (int j = 0; j < q->ncfound; ++j) {
        z93set t = q->cfound[j];
        t.every = every;
        const int r = z93c_pass(D, L, S, &t, NULL, 1, end);
        if (r) {
            if (r > 0) { *out = t; memmove(q->cfound + 1, q->cfound, (size_t)j * sizeof *q->cfound); q->cfound[0] = t; }
            return r;
        }
    }
    if (q->cfails >= 3) return 0;
    for (int m = 0; m < 2; ++m)
        for (int l = 0; l < 9; ++l) {
            z93set t = { LV[l], 15, ML[m], 0, Z093_FINISH, every };
            int seen = 0;
            for (int j = 0; j < q->ncfound && !seen; ++j) seen = q->cfound[j].level == t.level && q->cfound[j].memlevel == t.memlevel;
            if (seen) continue;
            const int r = z93c_pass(D, L, S, &t, NULL, 1, end);
            if (r < 0) return -1;
            if (r > 0) {
                *out = t;
                if (q->ncfound < Z93_FOUND) q->ncfound++;
                memmove(q->cfound + 1, q->cfound, (size_t)(q->ncfound - 1) * sizeof *q->cfound);
                q->cfound[0] = t;
                return 1;
            }
        }
    q->cfails++;
    return 0;
}

static int iscab_decode_v(const vg_reader *container, const vg_reader *sides, vg_writer *content, vg_writer *record,
                          char *err, size_t errlen, int v)
{
    /* versions 4 and 5 read as versions 3 and 2 do (with and without the side input), exact only: every chunk a zlib family
     * unit, every old-compression file one zlib 0.93 stream or chunks of family units, else the container is refused */
    const int exact = v >= 4;
    const int base = v == 4 ? 3 : v == 5 ? 2 : v;
    const int v2 = base >= 2;   /* versions 2 and 3: old compression too; version 3: files flagged obfuscated that are not */
    islay L;
    names N;
    if (lay_container(&L, container, &sides[0], err, errlen) != VG_OK) return VG_ERR;
    /* the names too, so that decode refuses whatever list refuses */
    if (name_all(&L, &N, err, errlen) != VG_OK) { lay_free(&L); return VG_ERR; }
    names_free(&N);
    dec D = { container, &sides[0], content, record, 0, 0, { 0 }, { 0 }, 1, err, errlen, exact };
    z93search zq;
    memset(&zq, 0, sizeof zq);
    vg_writer cw = { &D, dw_content }, rw = { &D, dw_record };
    int rc = VG_ERR;
    const size_t BUFN = 1u << 20;
    unsigned char *buf = malloc(BUFN), *raw = malloc(BUFN);
    /* (InstallShield's compressor was zlib 1.0's: its block truncation and its end of input, zfamily.h's engines 1 and 2) */
    vgz_search *zs = vgz_search_new_flags(VGZ_OLD_ZLIB);
    /* (version 2) old compression's chunks, each an open stream ended by its flush: the END_FLUSH settings too (a search of
     * its own, so that the chunked files' records stay version 1's) */
    vgz_search *zs2 = v2 ? vgz_search_new_flags(VGZ_OLD_ZLIB | VGZ_END_FLUSH) : NULL;
    cplist cps = { 0 };
    chlist chs = { 0 };
    iindex x = { 0 };
    vbuf ix = { 0 };
    ienc back;
    int have_back = 0;
    if (!buf || !raw || !zs || (v2 && !zs2)) { seterr(err, errlen, "out of memory"); goto done; }
    x.fc = calloc(L.ns ? L.ns : 1, sizeof *x.fc);
    if (!x.fc) { seterr(err, errlen, "out of memory"); goto done; }
    /* the gaps: every byte that is not a listed file's data, in order */
    {
        uint64_t pos = 0;
        for (size_t j = 0; j <= L.npc; ++j) {
            uint64_t end = j < L.npc ? L.pc[j].at : L.Z;
            while (pos < end) {
                size_t k = end - pos < BUFN ? (size_t)(end - pos) : BUFN;
                if (rd(container, pos, buf, k) != VG_OK || cw.write(cw.ctx, buf, k) != VG_OK) { seterr(err, errlen, "the container does not read, or the content cannot be written"); goto done; }
                pos += k;
            }
            if (j < L.npc) pos = L.pc[j].at + L.pc[j].n;
        }
    }
    if (D.conn != L.gap) { seterr(err, errlen, "the gaps are not the size the layout says"); goto done; }
    /* the files */
    for (uint32_t s = 0; s < L.ns; ++s) {
        const isstream *S = &L.s[s];
        if (!(S->flags & F_COMPRESSED)) {
            for (uint64_t at = 0; at < S->size;) {
                size_t k = S->size - at < BUFN ? (size_t)(S->size - at) : BUFN;
                if (read_data(&D, &L, S, at, buf, raw, k) != VG_OK) { seterr(err, errlen, "file %u's data does not read, or does not obfuscate back", S->file); goto done; }
                if (cw.write(cw.ctx, buf, k) != VG_OK) { seterr(err, errlen, "the content cannot be written"); goto done; }
                at += k;
            }
            continue;
        }
        ifc *f = &x.fc[x.nfc++];
        f->c0 = chs.n;
        uint64_t pos = 0, made = 0;
        int old = 0;
        if (base == 2 && S->es && S->size) {
            const int w = walks_as_chunks(&D, &L, S, raw);
            if (w < 0) { seterr(err, errlen, "file %u's data does not read, or does not obfuscate back", S->file); goto done; }
            old = !w;
        }
        if (base == 3 && S->es && S->size) {
            /* (version 3) 2-byte-length chunks when its first chunk inflates; else, flagged obfuscated, taken as plain when
             * its data as it stands reads as such chunks, every one inflating; else old compression */
            int a = chunks_inflate(&D, &L, S, buf, raw, 1);
            if (a < 0) { seterr(err, errlen, "file %u's data does not read (or out of memory)", S->file); goto done; }
            if (!a && (S->flags & F_OBFUSCATED)) {
                L.s[s].flags &= (uint16_t)~F_OBFUSCATED;
                int b = chunks_inflate(&D, &L, S, buf, raw, 0);
                if (b < 0) { seterr(err, errlen, "file %u's data does not read (or out of memory)", S->file); goto done; }
                if (b) { f->plain = 1; x.v3 = 1; a = 1; }
                else L.s[s].flags |= F_OBFUSCATED;
            }
            old = !a;
        }
        {
            if (old) {
                /* (version 2) InstallShield 5's old compression: chunks each ended by a flush (00 00 FF FF), never finished;
                 * each chunk one unit, given 03 00 after it (vgz END_FLUSH: what zlib makes when Z_FINISH follows a flush) */
                f->old = 1;
                x.v2 = 1;
                if (exact) {
                    /* (versions 4, 5) one zlib 0.93 stream, its expanded bytes written once it is found */
                    uint64_t end = 0;
                    int r = z93_find(&D, &L, S, &zq, buf, raw, BUFN, &f->zs, &end);
                    if (r < 0) { seterr(err, errlen, "file %u's data does not read (or out of memory)", S->file); goto done; }
                    if (r > 0) {
                        uint64_t e2 = 0;
                        if (z93_pass(&D, &L, S, &f->zs, &cw, 0, &e2) != 1) { seterr(err, errlen, "file %u: its expanded bytes cannot be written", S->file); goto done; }
                        f->z93 = 1;
                        pos = end;
                        made = S->es;
                    }
                }
                while (made < S->es && pos < S->size) {
                    const uint64_t len = old_chunk(&D, &L, S, pos, buf, raw, BUFN);
                    if (!len || len > UINT32_MAX - 2) { seterr(err, errlen, "file %u: no flush marker ends its data's chunk at byte %llu (old compression)", S->file, (unsigned long long)pos); goto done; }
                    sdr sr = { &D, &L, S, pos, len, NULL, 0 };
                    vg_reader cr = { &sr, len + 2, sdr_read };
                    ichunk *c = ch_push(&chs);
                    if (!c) { free(sr.raw); seterr(err, errlen, "out of memory"); goto done; }
                    c->L = (uint32_t)(len + 2); c->lat = pos; c->cat = S->content_at + made; c->rat = D.recn; c->cp0 = cps.n;
                    vgu_decode_args a = { &cr, 0, len + 2, S->es - made, NULL, 0, &cw, &rw, D.recn, cp_push, &cps, zs2, NULL, NULL };
                    vgu_decode_result res;
                    char why[512];
                    int r = exact ? vgu_decode_exact(&a, &res, why, sizeof why) : vgu_decode(&a, &res, why, sizeof why);
                    free(sr.raw);
                    if (r != VG_OK) { seterr(err, errlen, "file %u, its chunk at byte %llu (old compression): %s", S->file, (unsigned long long)pos, why); goto done; }
                    c->used = (uint32_t)res.used;
                    c->produced = res.produced;
                    c->rn = res.record_end - c->rat;
                    c->ncp = cps.n - c->cp0;
                    if (c->ncp == 1) { cps.n = c->cp0; c->ncp = 0; }
                    if (res.record_end != D.recn) { seterr(err, errlen, "a unit's record is not the size it says"); goto done; }
                    made += res.produced;
                    pos += len;
                }
            }
        }
        if (exact && !f->old && made < S->es) {
            /* (versions 4, 5) zlib 0.93's finished chunks, the expanded bytes written once they are found */
            uint64_t end = 0;
            int r = z93c_find(&D, &L, S, &zq, buf, raw, &f->zs, &end);
            if (r < 0) { seterr(err, errlen, "file %u's data does not read (or out of memory)", S->file); goto done; }
            if (r > 0) {
                uint64_t e2 = 0;
                if (z93c_pass(&D, &L, S, &f->zs, &cw, 0, &e2) != 1 || e2 != end) { seterr(err, errlen, "file %u: its expanded bytes cannot be written", S->file); goto done; }
                f->z93c = 1;
                pos = end;
                made = S->es;
            }
        }
        while (!f->old && made < S->es && S->size - pos >= 3) {
            unsigned char h2[2];
            if (read_data(&D, &L, S, pos, h2, raw, 2) != VG_OK) { seterr(err, errlen, "file %u's data does not read, or does not obfuscate back", S->file); goto done; }
            uint32_t len = rd16(h2);
            if (len == 0 || len > S->size - pos - 2) break;
            if (read_data(&D, &L, S, pos + 2, buf, raw, len) != VG_OK) { seterr(err, errlen, "file %u's data does not read, or does not obfuscate back", S->file); goto done; }
            memr m = { buf };
            vg_reader cr = { &m, len, memr_read };
            ichunk *c = ch_push(&chs);
            if (!c) { seterr(err, errlen, "out of memory"); goto done; }
            c->L = len;
            c->lat = pos;
            c->cat = S->content_at + made;
            c->rat = D.recn;
            c->cp0 = cps.n;
            vgu_decode_args a = { &cr, 0, len, S->es - made, NULL, 0, &cw, &rw, D.recn, cp_push, &cps, zs, NULL, NULL };
            vgu_decode_result res;
            char why[512];
            if ((exact ? vgu_decode_exact(&a, &res, why, sizeof why) : vgu_decode(&a, &res, why, sizeof why)) != VG_OK) {
                seterr(err, errlen, "file %u, the chunk at byte %llu of its data: %s", S->file, (unsigned long long)pos, why); goto done;
            }
            c->used = (uint32_t)res.used;
            c->produced = res.produced;
            c->rn = res.record_end - c->rat;
            c->ncp = cps.n - c->cp0;
            /* a token unit read from its start needs no checkpoint kept: the encoder starts there by itself */
            if (c->ncp == 1) { cps.n = c->cp0; c->ncp = 0; }
            if (res.record_end != D.recn) { seterr(err, errlen, "a unit's record is not the size it says"); goto done; }
            made += res.produced;
            pos += 2 + (uint64_t)len;
        }
        if (made != S->es) {
            seterr(err, errlen, "file %u's chunks inflate to %llu bytes, its descriptor says %llu", S->file, (unsigned long long)made, (unsigned long long)S->es);
            goto done;
        }
        f->nc = chs.n - f->c0;
        f->base = f->nc ? chs.p[f->c0].produced : 0;
        f->tail_lat = pos;   /* (a one-stream file: its data's end, the bytes after its stream kept by its unit) */
        f->tail_rat = D.recn;
        f->tail_n = S->size - pos;
        /* the bytes after the last chunk, as they are (deobfuscated: the encoder obfuscates them with the rest) */
        for (uint64_t at = pos; at < S->size;) {
            size_t k = S->size - at < BUFN ? (size_t)(S->size - at) : BUFN;
            if (read_data(&D, &L, S, at, buf, raw, k) != VG_OK || rw.write(rw.ctx, buf, k) != VG_OK) { seterr(err, errlen, "file %u's data does not read, or the record cannot be written", S->file); goto done; }
            at += k;
        }
    }
    if (D.conn != L.content_size) { seterr(err, errlen, "the content is not the size the layout says"); goto done; }
    /* the index and the trailer */
    x.Z = L.Z;
    x.v4 = exact;
    x.content_size = L.content_size;
    x.index_at = D.recn;
    x.nv = L.nv;
    x.vB = malloc(L.nv * sizeof *x.vB);
    x.vC = malloc(L.nv * sizeof *x.vC);
    if (!x.vB || !x.vC) { seterr(err, errlen, "out of memory"); goto done; }
    for (uint32_t k = 0; k < L.nv; ++k) { x.vB[k] = L.v[k].B; x.vC[k] = L.v[k].C; }
    x.ch = chs.p; x.nch = chs.n;
    x.cp = cps.p; x.ncp = cps.n;
    put_index(&ix, &x);
    x.ch = NULL; x.cp = NULL;
    if (ix.oom) { seterr(err, errlen, "out of memory"); goto done; }
    if (rw.write(rw.ctx, ix.p, ix.n) != VG_OK) { seterr(err, errlen, "the record cannot be written"); goto done; }
    /* The index read back the way the encoder reads it, over the content's gaps (all an encoder reads of the content to
     * lay the container out) and the index alone: the same volumes and layout, the same chunks. */
    {
        gapview gv = { container, &L };
        vg_reader gr = { &gv, L.content_size, gapview_read };
        memspan ms = { ix.p, x.index_at, ix.n };
        vg_reader mr = { &ms, x.index_at + ix.n, memspan_read };
        char why[512];
        if (enc_build(&back, &gr, &mr, &sides[0], 0, exact, why, sizeof why) != VG_OK) { have_back = 1; seterr(err, errlen, "the record's index does not read back: %s", why); goto done; }
        have_back = 1;
        int same = back.L.ns == L.ns && back.L.npc == L.npc && back.x.nch == chs.n && back.x.ncp == cps.n;
        for (size_t j = 0; same && j < L.npc; ++j)
            same = back.L.pc[j].at == L.pc[j].at && back.L.pc[j].n == L.pc[j].n && back.L.pc[j].loff == L.pc[j].loff && back.L.pc[j].stream == L.pc[j].stream;
        for (size_t c = 0; same && c < chs.n; ++c) {
            const ichunk *p = &chs.p[c], *q = &back.x.ch[c];
            same = p->lat == q->lat && p->cat == q->cat && p->rat == q->rat && p->rn == q->rn && p->produced == q->produced &&
                   p->L == q->L && p->used == q->used && p->cp0 == q->cp0 && p->ncp == q->ncp;
        }
        for (uint32_t j = 0; same && j < x.nfc; ++j) {
            const ifc *p = &x.fc[j], *q = &back.x.fc[j];
            same = p->old == q->old && p->plain == q->plain && p->z93 == q->z93 && p->z93c == q->z93c && p->nc == q->nc && p->tail_n == q->tail_n &&
                   p->tail_lat == q->tail_lat && p->tail_rat == q->tail_rat &&
                   (!(p->z93 || p->z93c) || (p->zs.level == q->zs.level && p->zs.wbits == q->zs.wbits && p->zs.memlevel == q->zs.memlevel &&
                                p->zs.strategy == q->zs.strategy && p->zs.flush == q->zs.flush && p->zs.every == q->zs.every));
        }
        for (size_t c = 0; same && c < cps.n; ++c) {
            const vgd_checkpoint *p = &cps.p[c], *q = &back.x.cp[c];
            same = p->obit == q->obit && p->cpos == q->cpos && p->rbit == q->rbit && p->hbit == q->hbit && p->mode == q->mode &&
                   p->final == q->final && p->partial == q->partial;
        }
        if (!same) { seterr(err, errlen, "the record's index does not read back as written"); goto done; }
    }
    if (D.teeing && check_whole(&D) != VG_OK) goto done;
    rc = VG_OK;
done:
    if (have_back) enc_free(&back);
    free(buf);
    free(raw);
    vgz_search_free(zs);
    vgz_search_free(zs2);
    free(cps.p);
    free(chs.p);
    free(ix.p);
    index_free(&x);
    tee_drop(&D);
    lay_free(&L);
    return rc;
}

static int iscab_decode_sides(const vg_reader *container, const vg_reader *sides, vg_writer *content, vg_writer *record,
                              char *err, size_t errlen)
{
    return iscab_decode_v(container, sides, content, record, err, errlen, 1);
}

const vg_plugin vg_plugin_iscab = {
    VG_PLUGIN_ABI, "ISCAB", 1,
    "InstallShield data volume(s) (versions 5 and 6+; side 1: data1.hdr): zlib chunks made again by zlib where they can be, else kept as tokens; obfuscated files deobfuscated",
    iscab_recognise, NULL, NULL, NULL, NULL, iscab_encode, iscab_encoder_close,
    1, iscab_list, iscab_decode_sides, iscab_encoded_size_sides, iscab_encoder_open_sides,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};

/* ---- version 2: a volume with its own header ------------------------------------------------------------------------ */

/* where the volume's own cabinet descriptor ends (the header version 2 reads), or 0 when it names none inside itself */
static uint64_t own_header_end(const vg_reader *r)
{
    unsigned char h[20], d[0x18];
    if (r->size < 60 || rd(r, 0, h, 20) != VG_OK || rd32(h) != ISC_SIG || !major_of(rd32(h + 4))) return 0;
    const uint64_t cdo = rd32(h + 12), cds = rd32(h + 16);
    if (cdo < 20 || cds < 0x30 || cdo + cds > r->size || rd(r, cdo, d, sizeof d) != VG_OK) return 0;
    /* the descriptor, and the file table it points at (its two sizes: the directories and descriptors, as written) */
    const uint64_t ft = cdo + rd32(d + 0x0C), fts = rd32(d + 0x10) > rd32(d + 0x14) ? rd32(d + 0x10) : rd32(d + 0x14);
    const uint64_t end = max64(cdo + cds, ft + fts);
    return end <= r->size && end <= ISC_MAX_HDR ? end : 0;
}

/* the first n bytes of a reader, as a reader of its own (the header file version 2 hands version 1's code) */
typedef struct pfx { const vg_reader *r; } pfx;
static int pfx_read(void *ctx, uint64_t at, void *b, size_t n) { const vg_reader *r = ((const pfx *)ctx)->r; return r->read(r->ctx, at, b, n); }

static int iscab2_recognise(const vg_reader *c) { return iscab_recognise(c) && own_header_end(c) != 0; }

static int iscab2_list(const vg_reader *container, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    const uint64_t he = own_header_end(container);
    if (!he) return seterr(err, errlen, "the volume names no cabinet descriptor inside itself");
    pfx px = { container };
    vg_reader side = { &px, he, pfx_read };
    return iscab_list(container, &side, fn, user, err, errlen);
}

static int own_decode_v(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen, int v)
{
    const uint64_t he = own_header_end(container);
    if (!he) return seterr(err, errlen, "the volume names no cabinet descriptor inside itself");
    pfx px = { container };
    vg_reader side = { &px, he, pfx_read };
    islay L;
    if (lay_container(&L, container, &side, err, errlen) != VG_OK) return VG_ERR;
    const int before = L.npc && L.pc[0].at < he;   /* (the pieces in container order) */
    lay_free(&L);
    if (before) return seterr(err, errlen, "a file's data starts inside the volume's own header: not read in version %d", v);
    return iscab_decode_v(container, &side, content, record, err, errlen, v);
}
static int iscab2_decode(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return own_decode_v(container, content, record, err, errlen, 2);
}

typedef struct own { pfx px; vg_reader side; void *inner; } own;

static void iscab2_encoder_close(void *h)
{
    own *o = h;
    if (!o) return;
    iscab_encoder_close(o->inner);
    free(o);
}

static void *own_encoder_open_v(const vg_reader *content, const vg_reader *record, int v4, char *err, size_t errlen)
{
    const uint64_t he = own_header_end(content);
    if (!he) { seterr(err, errlen, "the content does not begin with a volume naming its own cabinet descriptor"); return NULL; }
    own *o = calloc(1, sizeof *o);
    if (!o) { seterr(err, errlen, "out of memory"); return NULL; }
    o->px.r = content;
    o->side.ctx = &o->px; o->side.size = he; o->side.read = pfx_read;
    o->inner = encoder_open_v(content, record, &o->side, v4, err, errlen);
    if (!o->inner) { free(o); return NULL; }
    return o;
}
static void *iscab2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return own_encoder_open_v(content, record, 0, err, errlen);
}

static int iscab2_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    return iscab_encode(((own *)h)->inner, at, buf, n, err, errlen);
}

static uint64_t iscab2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return iscab_encoded_size_sides(content, record, NULL, err, errlen);
}

const vg_plugin vg_plugin_iscab2 = {
    VG_PLUGIN_ABI, "ISCAB", 2,
    "InstallShield 5 data volume carrying its own header (single-disc data1.cab/_sys1.cab/_user1.cab, no data1.hdr): as version 1, the header read from the volume itself",
    iscab2_recognise, iscab2_list, iscab2_decode, iscab2_encoded_size, iscab2_encoder_open, iscab2_encode, iscab2_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs: the volume holds its header */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};

/* ---- version 3: version 1 with old compression, and files flagged obfuscated whose data is not ----------------------- */

static int iscab3_decode_sides(const vg_reader *container, const vg_reader *sides, vg_writer *content, vg_writer *record,
                               char *err, size_t errlen)
{
    return iscab_decode_v(container, sides, content, record, err, errlen, 3);
}

const vg_plugin vg_plugin_iscab3 = {
    VG_PLUGIN_ABI, "ISCAB", 3,
    "InstallShield data volume(s) with data1.hdr (side 1): as version 1, also InstallShield 5's old compression and files flagged obfuscated whose data is plain (record VGISCAB3)",
    iscab_recognise, NULL, NULL, NULL, NULL, iscab_encode, iscab_encoder_close,
    1, iscab_list, iscab3_decode_sides, iscab_encoded_size_sides, iscab_encoder_open_sides,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};

/* ---- versions 4 and 5: exact only ----------------------------------------------------------------------------------- */

/* Version 4 reads what versions 1 and 3 read (data volumes with data1.hdr as side input 1), version 5 what version 2
 * reads (a volume carrying its own header, no side input); the host gives a plugin version a fixed number of side
 * inputs, so one version cannot take both. Each keeps every exact path of the versions before it: a chunk is a zlib
 * family unit (zfamily.h, its engines 1 and 2 for zlib 1.0's decisions and, for old compression, END_FLUSH), never
 * tokens, a model or 7-Zip's emulation. An old-compression file (InstallShield 5's chunks ended by full flushes) is first
 * tried as ONE zlib 0.93 stream, and a file of 2-byte-length chunks as zlib 0.93's finished chunks with the state reset
 * between them (z093.c: how InstallShield 5 compressed, found on Shadow Warrior's, Oni's, Rollercoaster Tycoon's and
 * London 1969's volumes): its record is its setting, five bytes and a varint. A file no exact encoder makes refuses the
 * whole container. The record ends VGISCAB4; its index is version 3's with, per compressed file, the varint
 * old | plain << 1 | z93 << 2 | z93c << 3 (z93: one zlib 0.93 stream; z93c: zlib 0.93's finished chunks; either has no
 * chunks of its own in the index) and, for such a file, its setting: level, windowBits, memLevel, strategy and flush
 * (zlib 0.93's Z_FULL_FLUSH, 2, for one stream; Z_FINISH, 4, for finished chunks), one byte each, then the bytes of a
 * piece as a varint. */

/* RECORD_KEPT of a VGISCAB4 record, read alone: the bytes of its units that are not exact (vgu_record_kept), which a
 * record versions 4 and 5 write never has (0), or UINT64_MAX when it does not read as one. */
static uint64_t iscab4_record_kept(const vg_reader *record)
{
    iindex x;
    if (read_trailer(record, &x, 1, NULL, 0) != VG_OK || x.index_n > (64u << 20)) return UINT64_MAX;
    unsigned char *b = malloc(x.index_n ? (size_t)x.index_n : 1);
    if (!b || rd(record, x.index_at, b, (size_t)x.index_n) != VG_OK) { free(b); return UINT64_MAX; }
    const size_t n = (size_t)x.index_n;
    size_t i = 0;
    uint64_t kept = 0, rat = 0, v, nv, nfc;
    int ok = !iv(b, n, &i, &nv) && nv >= 1 && nv <= ISC_MAX_VOLUMES;
    for (uint64_t k = 0; ok && k < 2 * nv; ++k) ok = !iv(b, n, &i, &v);
    ok = ok && !iv(b, n, &i, &nfc) && nfc <= n;
    for (uint64_t j = 0; ok && j < nfc; ++j) {
        uint64_t nc, base, tail_n, mode;
        ok = !iv(b, n, &i, &nc) && !iv(b, n, &i, &base) && !iv(b, n, &i, &tail_n) && !iv(b, n, &i, &mode) && mode <= 15 && nc <= n;
        if (ok && (mode & 12)) {
            /* zlib 0.93's setting, as index_chunks takes it: one stream (an old-compression file) or finished chunks */
            ok = !nc && !base && (mode & 12) != 12 && ((mode & 4) ? (mode & 1) && !(mode & 2) : !(mode & 1)) && i + 5 <= n;
            if (ok) ok = b[i] >= 1 && b[i] <= 9 && b[i + 1] >= 9 && b[i + 1] <= 15 && b[i + 2] >= 1 && b[i + 2] <= 9 && b[i + 3] <= 2 &&
                         b[i + 4] == ((mode & 4) ? Z093_FULL : Z093_FINISH);
            i += 5;
            ok = ok && !iv(b, n, &i, &v) && v >= 1 && v <= ISC_Z93_MAX_EVERY;
        }
        for (uint64_t c = 0; ok && c < nc; ++c) {
            uint64_t L16, tail, pcode, rn, cps;
            ok = !iv(b, n, &i, &L16) && !iv(b, n, &i, &tail) && !iv(b, n, &i, &pcode) && !iv(b, n, &i, &rn) && !iv(b, n, &i, &cps) &&
                 rn >= 1 && rn <= x.index_at - rat && cps <= n;
            for (uint64_t k = 0; ok && k < cps; ++k) {
                for (int e = 0; ok && e < 4; ++e) ok = !iv(b, n, &i, &v);
                ok = ok && i + 2 <= n;
                i += 2;
            }
            if (!ok) break;
            const uint64_t u = vgu_record_kept(record, rat, rn);
            if (u == UINT64_MAX) ok = 0; else kept += u;
            rat += rn;
        }
        ok = ok && tail_n <= x.index_at - rat;
        if (ok) rat += tail_n;   /* (bytes of a file's data after its streams: layout) */
    }
    ok = ok && i == n && rat == x.index_at;
    free(b);
    return ok ? kept : UINT64_MAX;
}

static int iscab4_decode_sides(const vg_reader *container, const vg_reader *sides, vg_writer *content, vg_writer *record,
                               char *err, size_t errlen)
{
    return iscab_decode_v(container, sides, content, record, err, errlen, 4);
}
static void *iscab4_encoder_open_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    return encoder_open_v(content, record, sides, 1, err, errlen);
}
static uint64_t iscab4_encoded_size_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return encoded_size_v(content, record, 1, err, errlen);
}

const vg_plugin vg_plugin_iscab4 = {
    VG_PLUGIN_ABI, "ISCAB", 4,
    "InstallShield data volume(s) with data1.hdr (side 1), exact only: versions 1 and 3's zlib family chunks, and InstallShield 5's files as zlib 0.93 made them (one stream, or finished chunks); anything else refused (record VGISCAB4)",
    iscab_recognise, NULL, NULL, NULL, NULL, iscab_encode, iscab_encoder_close,
    1, iscab_list, iscab4_decode_sides, iscab4_encoded_size_sides, iscab4_encoder_open_sides,
    .record_kept = iscab4_record_kept
};

static int iscab5_decode(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return own_decode_v(container, content, record, err, errlen, 5);
}
static void *iscab5_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return own_encoder_open_v(content, record, 1, err, errlen);
}
static uint64_t iscab5_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return encoded_size_v(content, record, 1, err, errlen);
}

const vg_plugin vg_plugin_iscab5 = {
    VG_PLUGIN_ABI, "ISCAB", 5,
    "InstallShield 5 data volume carrying its own header (_sys1.cab, _user1.cab, single-disc data1.cab), exact only: as version 2, and its files as zlib 0.93 made them (one stream, or finished chunks); anything else refused (record VGISCAB4)",
    iscab2_recognise, iscab2_list, iscab5_decode, iscab5_encoded_size, iscab5_encoder_open, iscab2_encode, iscab2_encoder_close,
    0, NULL, NULL, NULL, NULL,
    .record_kept = iscab4_record_kept
};
