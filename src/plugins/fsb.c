/* fsb.c - the FSB format plugin, version 1: FMOD sound banks. FSB3 (FMOD 3: BioShock), FSB4 (FMOD Ex: BioShock 2,
 * Bloodborne), FSB5 (FMOD Studio: Bloodborne, SOMA), several FSB5 banks back to back (a Unity .resource file: Kerbal
 * Space Program, Subnautica, …), and an FMOD Studio bank (RIFF "FEV ", a .bank) whose "SND " chunk holds its FSB5.
 * Every sample's data is a member, kept exactly as the bank holds it: nothing is decoded or encoded, so a sound that is
 * the same in two builds is the same member (the same CID) in both.
 *
 * THE FORMATS. An FSB3 is a 24-byte header ("FSB3", the sample count, the sample headers' size, the data's size, the
 * version 0x0003xxxx, flags), the sample headers, then the data. An FSB4 is the same with a 48-byte header (then 8 zero
 * bytes and a 16-byte hash) and version 0x0004xxxx. A sample header is its own size (2 bytes, at least 40 here: FMOD
 * writes 64 or 80), its name (30 bytes, NUL-padded, not always NUL-terminated), the length in samples, the length of its
 * data, loop points, mode, frequency, volume, pan, priority, channels and so on; when flag 0x2 ("basic headers") is set,
 * every sample after the first has only 8 bytes: its length in samples and the length of its data. The samples' data is
 * back to back in header order from the data's start. An FSB5 is a header ("FSB5", version 0 or 1, the sample count,
 * the sample headers', name table's and data's sizes, the codec, then zeros, a hash and more: 0x40 bytes in version 0,
 * 0x3C in version 1), the sample headers, the name table, then the data. A sample header is 64 packed bits (bit 0:
 * chunks follow; bits 1-4 the frequency; 5-6 the channels; 7-33 where its data begins in the data, in 32-byte units;
 * 34-63 its length in samples), then, while chunks follow, chunks: 32 packed bits (bit 0: another chunk follows; bits
 * 1-24 its size; 25-31 its kind: channels, frequency, loop, Vorbis setup, ATRAC9 or XMA configuration, …) and that many
 * bytes. A sample's data runs from its offset to the next sample's offset (in offset order; the last one to the data's
 * end), its padding included. The name table is one 4-byte offset per sample (from the table's start), then the
 * NUL-terminated names. An FMOD Studio bank is a RIFF file of form "FEV " whose top-level "SND " chunk holds zero bytes
 * up to an alignment, then the FSB5 (FMOD Studio's bank encryption, when used, encrypts that FSB5 whole: such a bank is
 * refused with "encrypted" in the message, and no key is ever tried).
 *
 * BANKS. A file that begins with "FSB3", "FSB4" or "FSB5" holds a bank at 0; after a bank's end, zero bytes are skipped
 * (at most FSB_ZERO_SKIP of them) and another bank is read when one begins there, and so on (Unity's .resource is FSB5
 * banks back to back). What follows the last bank (anything that is not a whole bank) is kept as it is. A RIFF "FEV "
 * file's banks are those in each top-level "SND " chunk, read the same way from the chunk's first byte (the zeros
 * before its first bank skipped too); a bank file with no "SND " chunk (events or strings only) is not this format's.
 * A bank must lie wholly inside its file (or chunk), its sample headers must fit their stated size, and every sample's
 * data must fit the bank's data: otherwise the file is refused (but a bank after the first that does not read ends the
 * banks there: the rest is kept as it is).
 *
 * PIECES: the samples' data, as ranges of the file, in file order. In an FSB3 or FSB4 a sample's piece is its data's
 * stated length, from where the one before ended; the data's bytes after the last piece stay with the bank. When the
 * samples' data so read runs past the bank's, the bank is read again with SHARED samples: a sample with a full header,
 * no name, and the same length in samples and length of data as the sample before it has no data of its own but that
 * sample's (its piece; Crysis Warhead's weapons_exp1_bank00.fsb keeps a sound's 2D and 3D variants so). In an FSB5
 * the samples are taken in offset order, and samples with the same offset share one piece. A sample of no bytes has no
 * piece. Every other byte of the file (headers, sample headers, names, the RIFF chunks around a bank, bytes between and
 * after banks) is the SKELETON.
 *
 * CONTENT: the pieces' bytes, in file order, back to back.
 * MEMBERS: every sample, VG_IN_CONTENT at its piece (none for a sample of no bytes). Its path: its name, when it has one
 * (an FSB3 or FSB4 full header's name, an FSB5 name table's), else its number in the bank (decimal, zero-padded to the
 * width of the bank's highest number). When a file holds more than one bank, the path is the bank's number (zero-padded
 * likewise), '/', then the sample's. Names are taken as UTF-8 when they are valid UTF-8, else as Windows-1252 (an
 * undefined byte becomes %XX); '\' and '/' separate, empty and "." parts are dropped, ".." becomes "%2E%2E" and a control
 * byte %XX; a name that leaves nothing, or a path longer than VG_MAX_PATH bytes, takes the sample's number. Folders are implied by the paths. Duplicates: in file
 * order, a sample whose path is already taken (by a sample or a folder) gets "~2" after it, or "~3", the first one free.
 *
 * RECORD: the skeleton (zlib-compressed when it is at most FSB_SKEL_ZMAX bytes, else as it is), then the INDEX (varints:
 * flags (bit 0: the skeleton is compressed), the number of pieces, then per piece the skeleton bytes before it and its
 * length), then a 64-byte trailer: "VGFSBRC1", the file's size, the content's size, the skeleton's size, its stored
 * size, where the index begins and its length, and 8 zero bytes. The file is the skeleton's bytes and the pieces
 * interleaved as the index says. Decode checks itself: the record is read back as the encoder reads it and must give the
 * same pieces and the same skeleton.
 *
 * Bounds: at most VG_MAX_MEMBERS samples in all, at most FSB_HEAD_MAX bytes of one bank's headers and names, at most
 * FSB_MAX_BANKS banks, at most FSB_MAX_CHUNKS top-level RIFF chunks.
 */
#include "vgplugin.h"

#include <zlib.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NONE UINT32_MAX
#define FSB_HEAD_MAX (64u << 20)
#define FSB_HEADS_MAX (256ull << 20)
#define FSB_SKEL_ZMAX (64u << 20)
#define FSB_ZERO_SKIP 4096u
#define FSB_MAX_BANKS (1u << 20)
#define FSB_MAX_CHUNKS (1u << 20)
#define FSB_INDEX_MAX (256u << 20)
#define POOL_MAX (256u << 20)
#define TRAILER 64
static const unsigned char MAGIC[8] = { 'V', 'G', 'F', 'S', 'B', 'R', 'C', '1' };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const unsigned char *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* ---- the file's structure ----------------------------------------------------------------------------------------- */

typedef struct fbank {
    uint64_t at, end;          /* its range of the file */
    unsigned char *head;       /* its headers (and FSB5 name table): head_n bytes from `at` */
    uint32_t head_n, first, n; /* its samples: [first, first + n) */
} fbank;

typedef struct fsamp {
    uint32_t bank, piece;      /* piece NONE: no bytes */
    uint32_t name_at, name_n;  /* its name in its bank's head (name_at NONE: none) */
    uint64_t off, len;         /* its data: offset in the bank's data, length (FSB5: its slot, set once sorted) */
} fsamp;

typedef struct fpiece { uint64_t at, n, content_at; } fpiece;

typedef struct ffile {
    uint64_t size, content_size, heads;
    fbank *b;
    fsamp *s;
    fpiece *p;
    uint32_t nb, ns, np, cap_b, cap_s, cap_p;
} ffile;

static void ffree(ffile *F)
{
    for (uint32_t i = 0; i < F->nb; ++i) free(F->b[i].head);
    free(F->b);
    free(F->s);
    free(F->p);
    memset(F, 0, sizeof *F);
}

static int grow(void **p, uint32_t *cap, uint32_t need, size_t elem)
{
    if (need <= *cap) return 0;
    uint64_t c = *cap ? *cap : 16;
    while (c < need) c *= 2;
    void *q = realloc(*p, (size_t)c * elem);
    if (!q) return -1;
    *p = q;
    *cap = (uint32_t)c;
    return 0;
}

/* A bank's header at q (h: its first bytes, hn of them): its kind (3, 4, 5) and sizes; 0 when it is not one that fits
 * in [q, end). */
static int bank_head(const unsigned char *h, size_t hn, uint64_t q, uint64_t end, uint32_t *head_n, uint64_t *bank_n)
{
    if (hn < 24 || q > end) return 0;
    uint64_t room = end - q;
    if (memcmp(h, "FSB3", 4) == 0 || memcmp(h, "FSB4", 4) == 0) {
        int four = h[3] == '4';
        uint64_t hs = four ? 48 : 24, ns = rd32(h + 4), shs = rd32(h + 8), ds = rd32(h + 12), ver = rd32(h + 16);
        if ((ver >> 16) != (four ? 4u : 3u) || ns > VG_MAX_MEMBERS) return 0;
        if (hs + shs > FSB_HEAD_MAX || hs + shs + ds > room) return 0;
        *head_n = (uint32_t)(hs + shs);
        *bank_n = hs + shs + ds;
        return four ? 4 : 3;
    }
    if (memcmp(h, "FSB5", 4) == 0) {
        uint64_t ver = rd32(h + 4), ns = rd32(h + 8), shs = rd32(h + 12), nms = rd32(h + 16), ds = rd32(h + 20);
        if (ver > 1 || ns > VG_MAX_MEMBERS) return 0;
        uint64_t hs = ver == 0 ? 0x40 : 0x3C;
        if (hn < hs) return 0;
        if (hs + shs + nms > FSB_HEAD_MAX || hs + shs + nms + ds > room) return 0;
        *head_n = (uint32_t)(hs + shs + nms);
        *bank_n = hs + shs + nms + ds;
        return 5;
    }
    return 0;
}

/* a merge sort of sample indexes by data offset (stable) */
static void sort_by_off(uint32_t *ix, uint32_t *tmp, size_t n, const fsamp *s)
{
    if (n < 2) return;
    size_t h = n / 2;
    sort_by_off(ix, tmp, h, s);
    sort_by_off(ix + h, tmp, n - h, s);
    size_t i = 0, j = h, k = 0;
    while (i < h && j < n) tmp[k++] = s[ix[j]].off < s[ix[i]].off ? ix[j++] : ix[i++];
    while (i < h) tmp[k++] = ix[i++];
    while (j < n) tmp[k++] = ix[j++];
    memcpy(ix, tmp, n * sizeof *ix);
}

static int add_piece(ffile *F, uint64_t at, uint64_t n)
{
    if (grow((void **)&F->p, &F->cap_p, F->np + 1, sizeof *F->p)) return -1;
    F->p[F->np].at = at;
    F->p[F->np].n = n;
    F->p[F->np].content_at = F->content_size;
    F->content_size += n;
    F->np++;
    return 0;
}

/* Reads the bank at q (of kind `kind`, head_n header bytes, bank_n bytes in all): its samples and pieces. */
static int read_bank(ffile *F, const vg_reader *c, uint64_t q, int kind, uint32_t head_n, uint64_t bank_n, char *err, size_t errlen)
{
    if (F->nb >= FSB_MAX_BANKS) { seterr(err, errlen, "fsb: more than %u banks", FSB_MAX_BANKS); return VG_ERR; }
    if (F->heads + head_n > FSB_HEADS_MAX) { seterr(err, errlen, "fsb: the banks' headers take more than %llu bytes", (unsigned long long)FSB_HEADS_MAX); return VG_ERR; }
    unsigned char *h = malloc(head_n ? head_n : 1);
    if (!h) { seterr(err, errlen, "fsb: out of memory"); return VG_ERR; }
    if (rd(c, q, h, head_n) != VG_OK) { free(h); seterr(err, errlen, "fsb: the bank at byte %llu does not read", (unsigned long long)q); return VG_ERR; }
    uint32_t ns = rd32(h + 8 - (kind == 5 ? 0 : 4));
    if ((uint64_t)F->ns + ns > VG_MAX_MEMBERS) { free(h); seterr(err, errlen, "fsb: more than %u samples", VG_MAX_MEMBERS); return VG_ERR; }
    if (grow((void **)&F->b, &F->cap_b, F->nb + 1, sizeof *F->b) || grow((void **)&F->s, &F->cap_s, F->ns + ns, sizeof *F->s)) {
        free(h); seterr(err, errlen, "fsb: out of memory"); return VG_ERR;
    }
    fbank *B = &F->b[F->nb];
    B->at = q; B->end = q + bank_n; B->head = h; B->head_n = head_n; B->first = F->ns; B->n = ns;
    F->nb++;                  /* owned by F from here (freed by ffree) */
    F->heads += head_n;
    uint64_t data_at = q + head_n, ds = bank_n - head_n;
    if (kind != 5) {
        uint32_t hs = kind == 4 ? 48 : 24, mode = rd32(h + 20), shend = head_n, np0 = F->np;
        uint64_t cs0 = F->content_size;
        /* read plainly first; when the data runs past the bank's, again with shared samples (see PIECES) */
        for (int share = 0; share < 2; ++share) {
            uint64_t p = hs, cur = 0;
            uint32_t prev_ls = 0;
            int over = 0;
            F->np = np0; F->content_size = cs0;
            for (uint32_t i = 0; i < ns; ++i) {
                fsamp *s = &F->s[F->ns + i];
                s->bank = F->nb - 1; s->piece = NONE; s->name_at = NONE; s->name_n = 0;
                uint64_t lc;
                uint32_t ls = 0;
                int full = 0;
                if (i > 0 && (mode & 2)) {
                    if (p + 8 > shend) { seterr(err, errlen, "fsb: the bank at byte %llu: sample %u's header runs past the headers", (unsigned long long)q, i); return VG_ERR; }
                    lc = rd32(h + p + 4);
                    p += 8;
                } else {
                    if (p + 2 > shend) { seterr(err, errlen, "fsb: the bank at byte %llu: sample %u's header runs past the headers", (unsigned long long)q, i); return VG_ERR; }
                    uint32_t sz = rd16(h + p);
                    if (sz < 40 || p + sz > shend) { seterr(err, errlen, "fsb: the bank at byte %llu: sample %u's header (%u bytes) does not fit", (unsigned long long)q, i, sz); return VG_ERR; }
                    uint32_t nl = 0;
                    while (nl < 30 && h[p + 2 + nl]) ++nl;
                    s->name_at = (uint32_t)p + 2; s->name_n = nl;
                    ls = rd32(h + p + 32);
                    lc = rd32(h + p + 36);
                    full = 1;
                    p += sz;
                }
                if (share && full && i > 0 && s->name_n == 0 && ls == prev_ls && lc == s[-1].len) {
                    s->off = s[-1].off; s->len = lc; s->piece = s[-1].piece;   /* the previous sample's data */
                    continue;
                }
                prev_ls = ls;
                if (lc > ds - cur) {
                    if (!share) { over = 1; break; }
                    seterr(err, errlen, "fsb: the bank at byte %llu: sample %u's data runs past the bank's", (unsigned long long)q, i); return VG_ERR;
                }
                s->off = cur; s->len = lc;
                if (lc) {
                    if (add_piece(F, data_at + cur, lc)) { seterr(err, errlen, "fsb: out of memory"); return VG_ERR; }
                    s->piece = F->np - 1;
                }
                cur += lc;
            }
            if (!over) break;
        }
    } else {
        uint32_t ver = rd32(h + 4), hs = ver == 0 ? 0x40 : 0x3C, shs = rd32(h + 12), nms = rd32(h + 16);
        uint64_t p = hs, shend = (uint64_t)hs + shs;
        for (uint32_t i = 0; i < ns; ++i) {
            fsamp *s = &F->s[F->ns + i];
            s->bank = F->nb - 1; s->piece = NONE; s->name_at = NONE; s->name_n = 0;
            if (p + 8 > shend) { seterr(err, errlen, "fsb: the bank at byte %llu: sample %u's header runs past the headers", (unsigned long long)q, i); return VG_ERR; }
            uint32_t m1 = rd32(h + p), m2 = rd32(h + p + 4);
            p += 8;
            s->off = ((uint64_t)(m2 & 3) << 25 | (uint64_t)((m1 >> 7) & 0x1FFFFFFu)) << 5;
            if (m1 & 1)
                for (;;) {
                    if (p + 4 > shend) { seterr(err, errlen, "fsb: the bank at byte %llu: sample %u's chunks run past the headers", (unsigned long long)q, i); return VG_ERR; }
                    uint32_t ck = rd32(h + p), csz = (ck >> 1) & 0xFFFFFFu;
                    p += 4;
                    if (csz > shend - p) { seterr(err, errlen, "fsb: the bank at byte %llu: sample %u's chunks run past the headers", (unsigned long long)q, i); return VG_ERR; }
                    p += csz;
                    if (!(ck & 1)) break;
                }
            if (s->off > ds) { seterr(err, errlen, "fsb: the bank at byte %llu: sample %u's data begins past the bank's", (unsigned long long)q, i); return VG_ERR; }
            if (nms >= 4ull * ns && nms) {
                uint32_t no = rd32(h + shend + 4ull * i);
                if (no < nms) {
                    const unsigned char *nm = h + shend + no;
                    uint32_t nl = 0;
                    while (no + nl < nms && nm[nl]) ++nl;
                    s->name_at = (uint32_t)(shend + no); s->name_n = nl;
                }
            }
        }
        /* the pieces: samples in offset order, each to the next offset (or the data's end); a shared offset, one piece */
        uint32_t *ix = malloc((ns ? ns : 1) * sizeof *ix), *tmp = malloc((ns ? ns : 1) * sizeof *tmp);
        if (!ix || !tmp) { free(ix); free(tmp); seterr(err, errlen, "fsb: out of memory"); return VG_ERR; }
        for (uint32_t i = 0; i < ns; ++i) ix[i] = F->ns + i;
        sort_by_off(ix, tmp, ns, F->s);
        for (uint32_t i = 0; i < ns;) {
            uint32_t j = i;
            uint64_t off = F->s[ix[i]].off;
            while (j < ns && F->s[ix[j]].off == off) ++j;
            uint64_t next = j < ns ? F->s[ix[j]].off : ds, len = next - off;
            uint32_t piece = NONE;
            if (len) {
                if (add_piece(F, data_at + off, len)) { free(ix); free(tmp); seterr(err, errlen, "fsb: out of memory"); return VG_ERR; }
                piece = F->np - 1;
            }
            for (uint32_t k = i; k < j; ++k) { F->s[ix[k]].len = len; F->s[ix[k]].piece = piece; }
            i = j;
        }
        free(ix);
        free(tmp);
    }
    F->ns += ns;
    return VG_OK;
}

/* the first byte at or after `at` (and before `end`) that is not zero, looking at most FSB_ZERO_SKIP bytes: `end` when
 * every byte to the end is zero, UINT64_MAX when a non-zero byte is not found in time (or the bytes do not read) */
static uint64_t skip_zeros(const vg_reader *c, uint64_t at, uint64_t end)
{
    unsigned char buf[512];
    uint64_t limit = end - at > FSB_ZERO_SKIP ? at + FSB_ZERO_SKIP : end;
    while (at < limit) {
        size_t k = limit - at < sizeof buf ? (size_t)(limit - at) : sizeof buf;
        if (rd(c, at, buf, k) != VG_OK) return UINT64_MAX;
        for (size_t i = 0; i < k; ++i) if (buf[i]) return at + i;
        at += k;
    }
    return at == end ? end : UINT64_MAX;
}

/* The banks in [at, end): the first at `at` (or, skip set, after zeros), then each one after zeros. 1: at least one
 * bank was read; 0: none begins there (no error); VG_ERR: the first bank is refused (err set). */
static int read_banks(ffile *F, const vg_reader *c, uint64_t at, uint64_t end, int skip, char *err, size_t errlen)
{
    int found = 0;
    uint64_t pos = at;
    for (;;) {
        uint64_t q = pos;
        if (skip || found) {
            q = skip_zeros(c, pos, end);
            if (q == UINT64_MAX || q >= end) break;
        }
        if (q >= end) break;
        unsigned char h[64];
        size_t hn = end - q < sizeof h ? (size_t)(end - q) : sizeof h;
        if (rd(c, q, h, hn) != VG_OK) break;
        uint32_t head_n;
        uint64_t bank_n;
        int kind = bank_head(h, hn, q, end, &head_n, &bank_n);
        if (!kind) break;
        if (found) {
            /* a later bank that does not read ends the banks: what is left stays in the skeleton */
            uint32_t nb = F->nb, ns = F->ns, np = F->np;
            uint64_t cs = F->content_size, heads = F->heads;
            char e2[8];
            if (read_bank(F, c, q, kind, head_n, bank_n, e2, sizeof e2) != VG_OK) {
                for (uint32_t i = nb; i < F->nb; ++i) free(F->b[i].head);
                F->nb = nb; F->ns = ns; F->np = np; F->content_size = cs; F->heads = heads;
                break;
            }
        } else if (read_bank(F, c, q, kind, head_n, bank_n, err, errlen) != VG_OK) return VG_ERR;
        found = 1;
        pos = q + bank_n;
    }
    return found;
}

/* 1 when the file is a RIFF "FEV " file (h: its first 12 bytes) */
static int is_fev(const unsigned char *h, uint64_t size) { return size >= 12 && memcmp(h, "RIFF", 4) == 0 && memcmp(h + 8, "FEV ", 4) == 0; }

/* The top-level chunks of a RIFF "FEV " file: calls each "SND " chunk's payload range. Returns how many SND chunks,
 * or -1 when the chunks do not read. */
typedef int (*snd_fn)(void *u, uint64_t at, uint64_t end);
static int fev_snd(const vg_reader *c, snd_fn fn, void *u)
{
    unsigned char h[12];
    if (rd(c, 0, h, 12) != VG_OK) return -1;
    uint64_t end = 8 + (uint64_t)rd32(h + 4);
    if (end > c->size) end = c->size;
    uint64_t p = 12;
    int n = 0;
    for (uint32_t k = 0; p + 8 <= end; ++k) {
        if (k >= FSB_MAX_CHUNKS) return -1;
        unsigned char ch[8];
        if (rd(c, p, ch, 8) != VG_OK) return -1;
        uint64_t sz = rd32(ch + 4);
        if (sz > end - p - 8) return -1;
        if (memcmp(ch, "SND ", 4) == 0) {
            ++n;
            if (fn && fn(u, p + 8, p + 8 + sz) != VG_OK) return -1;
        }
        p += 8 + sz + (sz & 1);
    }
    return n;
}

typedef struct sndctx { ffile *F; const vg_reader *c; char *err; size_t errlen; int bad; } sndctx;
static int snd_banks(void *u, uint64_t at, uint64_t end)
{
    sndctx *x = u;
    int r = read_banks(x->F, x->c, at, end, 1, x->err, x->errlen);
    if (r == VG_ERR) { x->bad = 1; return VG_ERR; }
    if (r == 0) {
        seterr(x->err, x->errlen, "fsb: the FMOD Studio bank's SND chunk at byte %llu holds no FSB5: its sound data is encrypted "
               "(FMOD Studio bank encryption); not decoded, no key is tried", (unsigned long long)(at - 8));
        x->bad = 1;
        return VG_ERR;
    }
    return VG_OK;
}

static int fopen_(ffile *F, const vg_reader *c, char *err, size_t errlen)
{
    memset(F, 0, sizeof *F);
    F->size = c->size;
    unsigned char h[12];
    if (c->size < 12 || rd(c, 0, h, 12) != VG_OK) { seterr(err, errlen, "fsb: not an FMOD sound bank"); return VG_ERR; }
    if (is_fev(h, c->size)) {
        sndctx x = { F, c, err, errlen, 0 };
        int n = fev_snd(c, snd_banks, &x);
        if (x.bad) { ffree(F); return VG_ERR; }
        if (n < 0) { ffree(F); seterr(err, errlen, "fsb: the FMOD Studio bank's chunks do not read"); return VG_ERR; }
        if (n == 0) { ffree(F); seterr(err, errlen, "fsb: an FMOD Studio bank with no SND chunk (no sounds)"); return VG_ERR; }
        return VG_OK;
    }
    int r = read_banks(F, c, 0, c->size, 0, err, errlen);
    if (r == VG_ERR) { ffree(F); return VG_ERR; }
    if (r == 0) { ffree(F); seterr(err, errlen, "fsb: not an FMOD sound bank"); return VG_ERR; }
    return VG_OK;
}

static int fsb_recognise(const vg_reader *c)
{
    unsigned char h[64];
    if (c->size < 12) return 0;
    size_t hn = c->size < sizeof h ? (size_t)c->size : sizeof h;
    if (rd(c, 0, h, hn) != VG_OK) return 0;
    if (is_fev(h, c->size)) return fev_snd(c, NULL, NULL) > 0;
    uint32_t head_n;
    uint64_t bank_n;
    return bank_head(h, hn, 0, c->size, &head_n, &bank_n) != 0;
}

/* ---- names -------------------------------------------------------------------------------------------------------- */

static const uint16_t CP1252[32] = {
    0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0,
    0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178
};

static size_t utf8_seq(const unsigned char *s, size_t n)
{
    unsigned c = s[0];
    if (c < 0x80) return 1;
    size_t L = c >= 0xC2 && c < 0xE0 ? 2 : c >= 0xE0 && c < 0xF0 ? 3 : c >= 0xF0 && c < 0xF5 ? 4 : 0;
    if (!L || L > n) return 0;
    for (size_t i = 1; i < L; ++i) if ((s[i] & 0xC0) != 0x80) return 0;
    if (c == 0xE0 && s[1] < 0xA0) return 0;
    if (c == 0xED && s[1] >= 0xA0) return 0;
    if (c == 0xF0 && s[1] < 0x90) return 0;
    if (c == 0xF4 && s[1] >= 0x90) return 0;
    return L;
}

static int utf8_valid(const unsigned char *s, size_t n)
{
    for (size_t i = 0; i < n;) { size_t L = utf8_seq(s + i, n - i); if (!L) return 0; i += L; }
    return 1;
}

static size_t put_hex(char *o, unsigned c)
{
    static const char H[] = "0123456789ABCDEF";
    o[0] = '%'; o[1] = H[c >> 4]; o[2] = H[c & 15];
    return 3;
}

/* raw bytes as UTF-8 (as they are, or from Windows-1252), appended at tmp + t; returns the new t (tmp: 3n more) */
static size_t to_utf8(const unsigned char *raw, size_t n, char *tmp, size_t t)
{
    if (utf8_valid(raw, n)) { memcpy(tmp + t, raw, n); return t + n; }
    for (size_t i = 0; i < n; ++i) {
        unsigned c = raw[i];
        if (c < 0x80) { tmp[t++] = (char)c; continue; }
        unsigned u = c < 0xA0 ? CP1252[c - 0x80] : c;
        if (!u) { t += put_hex(tmp + t, c); continue; }
        if (u < 0x800) { tmp[t++] = (char)(0xC0 | u >> 6); tmp[t++] = (char)(0x80 | (u & 63)); }
        else { tmp[t++] = (char)(0xE0 | u >> 12); tmp[t++] = (char)(0x80 | ((u >> 6) & 63)); tmp[t++] = (char)(0x80 | (u & 63)); }
    }
    return t;
}

/* a UTF-8 name (tmp[0, t)) as a path, appended at out + o: '\' and '/' separate, empty and "." parts go, ".." and
 * control bytes escaped (out: 3t more) */
static size_t clean_path(const char *tmp, size_t t, char *out, size_t o)
{
    size_t o0 = o;
    for (size_t i = 0; i < t;) {
        size_t j = i;
        while (j < t && tmp[j] != '/' && tmp[j] != '\\') ++j;
        size_t len = j - i;
        if (len == 0 || (len == 1 && tmp[i] == '.')) { i = j + 1; continue; }
        if (o > o0) out[o++] = '/';
        if (len == 2 && tmp[i] == '.' && tmp[i + 1] == '.') { memcpy(out + o, "%2E%2E", 6); o += 6; }
        else
            for (size_t k = i; k < j; ++k) {
                unsigned c = (unsigned char)tmp[k];
                if (c < 0x20 || c == 0x7F) o += put_hex(out + o, c);
                else out[o++] = (char)c;
            }
        i = j + 1;
    }
    return o;
}

static int digits(uint32_t n) { int d = 1; while (n >= 10) { n /= 10; ++d; } return d; }

/* a set of strings (open addressing) */
typedef struct hslot { const char *p; uint32_t n, v; uint64_t h; } hslot;
typedef struct htab { hslot *t; size_t cap, count; } htab;

static uint64_t fnv_step(uint64_t h, unsigned char c) { return (h ^ c) * 0x100000001b3ull; }
static uint64_t fnv(const char *p, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; ++i) h = fnv_step(h, (unsigned char)p[i]);
    return h;
}
static uint64_t mix(uint64_t h) { h ^= h >> 31; h *= 0x9e3779b97f4a7c15ull; h ^= h >> 29; return h; }

static hslot *ht_find(htab *ht, const char *p, uint32_t n, uint64_t h)
{
    size_t i = (size_t)mix(h) & (ht->cap - 1);
    while (ht->t[i].p && !(ht->t[i].h == h && ht->t[i].n == n && memcmp(ht->t[i].p, p, n) == 0)) i = (i + 1) & (ht->cap - 1);
    return &ht->t[i];
}

static int ht_init(htab *ht)
{
    ht->cap = 1024;
    ht->count = 0;
    ht->t = calloc(ht->cap, sizeof *ht->t);
    return ht->t ? 0 : -1;
}

static hslot *ht_add(htab *ht, const char *p, uint32_t n, uint64_t h, uint32_t v, int *added)
{
    if ((ht->count + 1) * 2 > ht->cap) {
        htab g = { calloc(ht->cap * 2, sizeof *ht->t), ht->cap * 2, ht->count };
        if (!g.t) return NULL;
        for (size_t i = 0; i < ht->cap; ++i)
            if (ht->t[i].p) *ht_find(&g, ht->t[i].p, ht->t[i].n, ht->t[i].h) = ht->t[i];
        free(ht->t);
        *ht = g;
    }
    hslot *s = ht_find(ht, p, n, h);
    *added = !s->p;
    if (!s->p) { s->p = p; s->n = n; s->v = v; s->h = h; ht->count++; }
    return s;
}

typedef struct achunk { struct achunk *next; size_t n, cap; char data[]; } achunk;
typedef struct pool { achunk *c; size_t total; } pool;

static char *pool_alloc(pool *P, size_t n)
{
    if (!P->c || P->c->cap - P->c->n < n) {
        size_t cap = n > (1u << 20) ? n : (1u << 20);
        if (P->total + cap > POOL_MAX) return NULL;
        achunk *c = malloc(sizeof *c + cap);
        if (!c) return NULL;
        c->next = P->c;
        c->n = 0;
        c->cap = cap;
        P->c = c;
        P->total += cap;
    }
    char *p = P->c->data + P->c->n;
    P->c->n += n;
    return p;
}

static void pool_free(pool *P) { while (P->c) { achunk *n = P->c->next; free(P->c); P->c = n; } P->total = 0; }

typedef struct item { const char *p; uint32_t n, samp; } item;   /* samp: NONE for a folder */

static int cmp_item(const void *x, const void *y)
{
    const item *a = x, *b = y;
    uint32_t n = a->n < b->n ? a->n : b->n;
    int c = memcmp(a->p, b->p, n);
    if (c) return c;
    return a->n < b->n ? -1 : a->n > b->n;
}

static int fsb_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ffile F;
    if (fopen_(&F, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    pool P = { 0 };
    htab taken = { 0 }, dups = { 0 };
    /* a name of at most VG_MAX_PATH bytes (a longer one is not used): 3 bytes of UTF-8 per byte, 3 path bytes per byte
     * of that, after the bank's folder */
    size_t tmpn = 3u * VG_MAX_PATH + 64;
    char *tmp = malloc(tmpn), *out = malloc(3 * tmpn), *pbuf = malloc(VG_MAX_PATH + 1);
    char **path = calloc(F.ns ? F.ns : 1, sizeof *path);
    uint32_t *plen = calloc(F.ns ? F.ns : 1, sizeof *plen);
    item *it = NULL;
    uint64_t nfolders = 0, prefix_h[VG_MAX_PATH / 2 + 2];
    uint32_t prefix_n[VG_MAX_PATH / 2 + 2];
    if (!tmp || !out || !pbuf || !path || !plen || ht_init(&taken) || ht_init(&dups)) { seterr(err, errlen, "fsb: out of memory"); goto done; }
    int bw = digits(F.nb ? F.nb - 1 : 0);
    for (uint32_t b = 0; b < F.nb; ++b) {
        const fbank *B = &F.b[b];
        int sw = digits(B->n ? B->n - 1 : 0);
        for (uint32_t k = 0; k < B->n; ++k) {
            uint32_t i = B->first + k;
            const fsamp *s = &F.s[i];
            size_t o = 0;
            if (F.nb > 1) o = (size_t)snprintf(out, 32, "%0*u/", bw, b);
            size_t o1 = o;
            if (s->name_at != NONE && s->name_n && s->name_n <= VG_MAX_PATH) {
                size_t t = to_utf8(B->head + s->name_at, s->name_n, tmp, 0);
                o = clean_path(tmp, t, out, o);
                if (o > VG_MAX_PATH) o = o1;    /* a name too long for a path: the sample's number instead */
            }
            if (o == o1) o += (size_t)snprintf(out + o, 32, "%0*u", sw, k);
            path[i] = pool_alloc(&P, o + 1);
            if (!path[i]) { seterr(err, errlen, "fsb: the paths take too much memory"); goto done; }
            memcpy(path[i], out, o);
            path[i][o] = 0;
            plen[i] = (uint32_t)o;
        }
    }
    /* the folders: every path's parents (its longest first: once one is there, so are its own) */
    for (uint32_t i = 0; i < F.ns; ++i) {
        int np = 0;
        uint64_t h = 0xcbf29ce484222325ull;
        for (uint32_t k = 0; k < plen[i]; ++k) {
            if (path[i][k] == '/') { prefix_h[np] = h; prefix_n[np++] = k; }
            h = fnv_step(h, (unsigned char)path[i][k]);
        }
        while (np-- > 0) {
            int added;
            if (!ht_add(&taken, path[i], prefix_n[np], prefix_h[np], 1, &added)) { seterr(err, errlen, "fsb: out of memory"); goto done; }
            if (!added) break;
            if (++nfolders > VG_MAX_MEMBERS) { seterr(err, errlen, "fsb: more than %u folders", VG_MAX_MEMBERS); goto done; }
        }
    }
    /* the samples, in file order: a taken path gets ~2, ~3, … */
    for (uint32_t i = 0; i < F.ns; ++i) {
        int added;
        uint64_t h = fnv(path[i], plen[i]);
        if (!ht_add(&taken, path[i], plen[i], h, 2, &added)) { seterr(err, errlen, "fsb: out of memory"); goto done; }
        if (added) continue;
        hslot *d = ht_add(&dups, path[i], plen[i], h, 2, &added);
        if (!d) { seterr(err, errlen, "fsb: out of memory"); goto done; }
        for (;;) {
            char suffix[16];
            int sl = snprintf(suffix, sizeof suffix, "~%u", d->v++);
            if (plen[i] + (size_t)sl > VG_MAX_PATH) { seterr(err, errlen, "fsb: a renamed duplicate's path is too long"); goto done; }
            char *p = pool_alloc(&P, plen[i] + (size_t)sl + 1);
            if (!p) { seterr(err, errlen, "fsb: the paths take too much memory"); goto done; }
            memcpy(p, path[i], plen[i]);
            memcpy(p + plen[i], suffix, (size_t)sl + 1);
            uint32_t pn = plen[i] + (uint32_t)sl;
            if (!ht_add(&taken, p, pn, fnv(p, pn), 2, &added)) { seterr(err, errlen, "fsb: out of memory"); goto done; }
            if (added) { path[i] = p; plen[i] = pn; break; }
        }
    }
    if (nfolders + F.ns > VG_MAX_MEMBERS) { seterr(err, errlen, "fsb: more than %u members", VG_MAX_MEMBERS); goto done; }
    uint64_t ni = 0;
    it = calloc((size_t)(nfolders + F.ns) + 1, sizeof *it);
    if (!it) { seterr(err, errlen, "fsb: out of memory"); goto done; }
    for (size_t i = 0; i < taken.cap; ++i)
        if (taken.t[i].p && taken.t[i].v == 1) { it[ni].p = taken.t[i].p; it[ni].n = taken.t[i].n; it[ni++].samp = NONE; }
    for (uint32_t i = 0; i < F.ns; ++i) { it[ni].p = path[i]; it[ni].n = plen[i]; it[ni++].samp = i; }
    qsort(it, (size_t)ni, sizeof *it, cmp_item);
    for (uint64_t i = 0; i < ni; ++i) {
        vg_member m;
        vg_extent x;
        memset(&m, 0, sizeof m);
        memcpy(pbuf, it[i].p, it[i].n);
        pbuf[it[i].n] = 0;
        m.path = pbuf;
        if (it[i].samp == NONE) {
            m.kind = VG_DIR;
        } else {
            const fsamp *s = &F.s[it[i].samp];
            m.kind = VG_FILE;
            m.where = VG_IN_CONTENT;
            if (s->piece != NONE) {
                x.at = F.p[s->piece].content_at;
                x.n = F.p[s->piece].n;
                m.size = x.n;
                m.nextents = 1;
                m.extents = &x;
            }
        }
        int r = fn(user, &m);
        if (r == VG_STOP) break;
        if (r != VG_OK) { seterr(err, errlen, "fsb: listing stopped by its caller"); goto done; }
    }
    rc = VG_OK;
done:
    free(tmp);
    free(out);
    free(pbuf);
    free(path);
    free(plen);
    free(it);
    free(taken.t);
    free(dups.t);
    pool_free(&P);
    ffree(&F);
    return rc;
}

/* ---- the record --------------------------------------------------------------------------------------------------- */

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

/* The layout a record gives: per piece where it is in the file, its length, where it is in the content and where the
 * skeleton bytes before it begin in the skeleton; and the skeleton itself when it is compressed. */
typedef struct layout {
    uint64_t size, content_size, skel_n, skel_stored, np;
    int zipped;
    uint64_t *at, *n, *cat, *sat;  /* per piece: file offset, length, content offset, skeleton offset of the gap before */
    unsigned char *skel;           /* the skeleton (zipped), else NULL: read from the record at [0, skel_n) */
} layout;

static void free_layout(layout *L)
{
    free(L->at); free(L->n); free(L->cat); free(L->sat); free(L->skel);
    memset(L, 0, sizeof *L);
}

static int load_layout(const vg_reader *record, uint64_t content_size, layout *L, char *err, size_t errlen)
{
    memset(L, 0, sizeof *L);
    unsigned char t[TRAILER];
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, MAGIC, 8) != 0) {
        seterr(err, errlen, "fsb: the record is not an FSB 1 record"); return VG_ERR;
    }
    L->size = rd64(t + 8); L->content_size = rd64(t + 16); L->skel_n = rd64(t + 24); L->skel_stored = rd64(t + 32);
    uint64_t ix_at = rd64(t + 40), ix_n = rd64(t + 48);
    if (L->content_size != content_size) { seterr(err, errlen, "fsb: the content is not the size its record says"); return VG_ERR; }
    if (rd64(t + 56) != 0 || L->skel_stored != ix_at || ix_n > FSB_INDEX_MAX || ix_at > record->size - TRAILER ||
        ix_n != record->size - TRAILER - ix_at || L->skel_n > UINT64_MAX - L->content_size || L->size != L->skel_n + L->content_size) {
        seterr(err, errlen, "fsb: the record's trailer does not add up"); return VG_ERR;
    }
    unsigned char *ix = malloc(ix_n ? (size_t)ix_n : 1);
    if (!ix) { seterr(err, errlen, "fsb: out of memory"); return VG_ERR; }
    if (rd(record, ix_at, ix, (size_t)ix_n) != VG_OK) { free(ix); seterr(err, errlen, "fsb: the record's index does not read"); return VG_ERR; }
    size_t i = 0;
    uint64_t flags, np;
    int rc = VG_ERR;
    if (iv(ix, ix_n, &i, &flags) || flags > 1 || iv(ix, ix_n, &i, &np) || np > VG_MAX_MEMBERS) { seterr(err, errlen, "fsb: the record's index is damaged"); goto out; }
    L->zipped = (int)flags;
    L->np = np;
    size_t cnt = np ? (size_t)np : 1;
    L->at = malloc(cnt * sizeof *L->at); L->n = malloc(cnt * sizeof *L->n);
    L->cat = malloc(cnt * sizeof *L->cat); L->sat = malloc(cnt * sizeof *L->sat);
    if (!L->at || !L->n || !L->cat || !L->sat) { seterr(err, errlen, "fsb: out of memory"); goto out; }
    uint64_t pos = 0, sk = 0, ct = 0;
    for (uint64_t k = 0; k < np; ++k) {
        uint64_t gap, n;
        if (iv(ix, ix_n, &i, &gap) || iv(ix, ix_n, &i, &n) || n == 0 || gap > L->skel_n - sk || n > L->content_size - ct) {
            seterr(err, errlen, "fsb: the record's index is damaged at piece %llu", (unsigned long long)k); goto out;
        }
        L->sat[k] = sk;
        sk += gap;
        pos += gap;
        L->at[k] = pos;
        L->n[k] = n;
        L->cat[k] = ct;
        pos += n;
        ct += n;
    }
    if (i != ix_n || ct != L->content_size) { seterr(err, errlen, "fsb: the record's index does not add up"); goto out; }
    if (L->zipped) {
        if (L->skel_n > FSB_SKEL_ZMAX || L->skel_stored > FSB_SKEL_ZMAX + (FSB_SKEL_ZMAX >> 4) + 1024) { seterr(err, errlen, "fsb: the record's skeleton is too big"); goto out; }
        unsigned char *z = malloc(L->skel_stored ? (size_t)L->skel_stored : 1);
        L->skel = malloc(L->skel_n ? (size_t)L->skel_n : 1);
        if (!z || !L->skel) { free(z); seterr(err, errlen, "fsb: out of memory"); goto out; }
        if (rd(record, 0, z, (size_t)L->skel_stored) != VG_OK) { free(z); seterr(err, errlen, "fsb: the record's skeleton does not read"); goto out; }
        uLongf dn = (uLongf)L->skel_n;
        int zr = uncompress(L->skel, &dn, z, (uLong)L->skel_stored);
        free(z);
        if (zr != Z_OK || dn != L->skel_n) { seterr(err, errlen, "fsb: the record's skeleton does not inflate"); goto out; }
    } else if (L->skel_stored != L->skel_n) { seterr(err, errlen, "fsb: the record's skeleton is not its size"); goto out; }
    rc = VG_OK;
out:
    free(ix);
    if (rc != VG_OK) free_layout(L);
    return rc;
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

static int copy_range(const vg_reader *r, uint64_t at, uint64_t n, vg_writer *w, unsigned char *buf, size_t bufn)
{
    while (n) {
        size_t k = n < bufn ? (size_t)n : bufn;
        if (rd(r, at, buf, k) != VG_OK || w->write(w->ctx, buf, k) != VG_OK) return VG_ERR;
        at += k;
        n -= k;
    }
    return VG_OK;
}

static int vb_write(void *ctx, const void *b, size_t n) { vbuf *v = ctx; vb_put(v, b, n); return v->oom ? VG_ERR : VG_OK; }

typedef struct memspan { const unsigned char *p; uint64_t at, n; } memspan;
static int memspan_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const memspan *m = ctx;
    if (at < m->at || at - m->at > m->n || n > m->n - (at - m->at)) return VG_ERR;
    memcpy(buf, m->p + (at - m->at), n);
    return VG_OK;
}

static int fsb_decode(const vg_reader *c, vg_writer *content_out, vg_writer *record_out, char *err, size_t errlen)
{
    ffile F;
    if (fopen_(&F, c, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    const size_t bufn = 1u << 20;
    unsigned char *buf = malloc(bufn), *zs = NULL;
    vbuf skel = { 0 }, tail = { 0 }, ix = { 0 };
    layout back = { 0 };
    counted cc = { content_out, 0 }, rc_ = { record_out, 0 };
    vg_writer content = { &cc, counted_write }, record = { &rc_, counted_write }, skel_w = { &skel, vb_write };
    if (!buf) { seterr(err, errlen, "fsb: out of memory"); goto done; }
    uint64_t skel_n = F.size - F.content_size;
    int zipped = skel_n <= FSB_SKEL_ZMAX;
    vg_writer *sk = zipped ? &skel_w : &record;
    /* the file in order: skeleton bytes to the skeleton, pieces to the content */
    uint64_t pos = 0;
    vb_v(&ix, (uint64_t)zipped);
    vb_v(&ix, F.np);
    for (uint32_t i = 0; i < F.np; ++i) {
        const fpiece *q = &F.p[i];
        if (q->at < pos || q->n == 0) { seterr(err, errlen, "fsb: internal error: piece %u is out of order", i); goto done; }
        if (copy_range(c, pos, q->at - pos, sk, buf, bufn) != VG_OK) { seterr(err, errlen, "fsb: the skeleton cannot be read or written"); goto done; }
        if (copy_range(c, q->at, q->n, &content, buf, bufn) != VG_OK) { seterr(err, errlen, "fsb: the content cannot be read or written"); goto done; }
        vb_v(&ix, q->at - pos);
        vb_v(&ix, q->n);
        pos = q->at + q->n;
    }
    if (pos > F.size || copy_range(c, pos, F.size - pos, sk, buf, bufn) != VG_OK) { seterr(err, errlen, "fsb: the skeleton cannot be read or written"); goto done; }
    if (cc.n != F.content_size) { seterr(err, errlen, "fsb: internal error: the content's size"); goto done; }
    uint64_t stored = skel_n;
    if (zipped) {
        if (skel.oom || skel.n != skel_n) { seterr(err, errlen, "fsb: out of memory"); goto done; }
        uLongf zn = compressBound((uLong)skel_n);
        zs = malloc((size_t)zn);
        if (!zs || compress2(zs, &zn, skel.p ? skel.p : (const Bytef *)"", (uLong)skel_n, 9) != Z_OK) { seterr(err, errlen, "fsb: the skeleton does not compress"); goto done; }
        stored = zn;
        vb_put(&tail, zs, (size_t)zn);
    } else if (rc_.n != skel_n) { seterr(err, errlen, "fsb: internal error: the skeleton's size"); goto done; }
    if (ix.oom) { seterr(err, errlen, "fsb: out of memory"); goto done; }
    unsigned char t[TRAILER];
    memset(t, 0, sizeof t);
    memcpy(t, MAGIC, 8);
    wr64(t + 8, F.size); wr64(t + 16, F.content_size); wr64(t + 24, skel_n); wr64(t + 32, stored);
    wr64(t + 40, stored); wr64(t + 48, ix.n);
    vb_put(&tail, ix.p, ix.n);
    vb_put(&tail, t, TRAILER);
    if (tail.oom) { seterr(err, errlen, "fsb: out of memory"); goto done; }
    /* the record read back as an encoder reads it must give these pieces and this skeleton */
    {
        uint64_t base = zipped ? 0 : skel_n;
        memspan ms = { tail.p, base, tail.n };
        vg_reader back_r = { &ms, base + tail.n, memspan_read };
        if (load_layout(&back_r, F.content_size, &back, err, errlen) != VG_OK) goto done;
        if (back.size != F.size || back.np != F.np || back.zipped != zipped || back.skel_n != skel_n ||
            (zipped && skel_n && memcmp(back.skel, skel.p, (size_t)skel_n) != 0)) {
            seterr(err, errlen, "fsb: the record does not read back as written"); goto done;
        }
        for (uint32_t i = 0; i < F.np; ++i)
            if (back.at[i] != F.p[i].at || back.n[i] != F.p[i].n || back.cat[i] != F.p[i].content_at) {
                seterr(err, errlen, "fsb: piece %u does not read back as written", i); goto done;
            }
    }
    if (record.write(record.ctx, tail.p, tail.n) != VG_OK) { seterr(err, errlen, "fsb: the record cannot be written"); goto done; }
    rc = VG_OK;
done:
    free(buf);
    free(zs);
    free(skel.p);
    free(tail.p);
    free(ix.p);
    free_layout(&back);
    ffree(&F);
    return rc;
}

/* ---- encode ------------------------------------------------------------------------------------------------------- */

static uint64_t fsb_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char t[TRAILER];
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK || memcmp(t, MAGIC, 8) != 0) {
        seterr(err, errlen, "fsb: the record is not an FSB 1 record"); return UINT64_MAX;
    }
    if (rd64(t + 16) != content->size) { seterr(err, errlen, "fsb: the content is not the size its record says"); return UINT64_MAX; }
    return rd64(t + 8);
}

typedef struct fenc { layout L; const vg_reader *content, *record; } fenc;

static void fsb_encoder_close(void *h)
{
    fenc *e = h;
    if (!e) return;
    free_layout(&e->L);
    free(e);
}

static void *fsb_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    fenc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "fsb: out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    if (load_layout(record, content->size, &e->L, err, errlen) != VG_OK) { free(e); return NULL; }
    return e;
}

static int skel_read(fenc *e, uint64_t at, void *buf, size_t k, char *err, size_t errlen)
{
    if (at > e->L.skel_n || k > e->L.skel_n - at) { seterr(err, errlen, "fsb: read past the skeleton's end"); return VG_ERR; }
    if (e->L.skel) { memcpy(buf, e->L.skel + at, k); return VG_OK; }
    if (rd(e->record, at, buf, k) != VG_OK) { seterr(err, errlen, "fsb: the record does not read"); return VG_ERR; }
    return VG_OK;
}

static int fsb_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    fenc *e = h;
    const layout *L = &e->L;
    unsigned char *o = buf;
    if (at > L->size || n > L->size - at) { seterr(err, errlen, "fsb: read past the file's end"); return VG_ERR; }
    while (n) {
        /* the first piece that ends after `at` */
        uint64_t lo = 0, hi = L->np;
        while (lo < hi) {
            uint64_t mid = (lo + hi) / 2;
            if (L->at[mid] + L->n[mid] <= at) lo = mid + 1; else hi = mid;
        }
        size_t k;
        if (lo == L->np) {                      /* the skeleton after the last piece */
            uint64_t s0 = L->np ? L->at[L->np - 1] + L->n[L->np - 1] : 0, sk0 = L->skel_n - (L->size - s0);
            k = L->size - at < n ? (size_t)(L->size - at) : n;
            if (skel_read(e, sk0 + (at - s0), o, k, err, errlen) != VG_OK) return VG_ERR;
        } else if (at < L->at[lo]) {            /* the skeleton before piece lo */
            uint64_t s0 = lo ? L->at[lo - 1] + L->n[lo - 1] : 0;
            k = L->at[lo] - at < n ? (size_t)(L->at[lo] - at) : n;
            if (skel_read(e, L->sat[lo] + (at - s0), o, k, err, errlen) != VG_OK) return VG_ERR;
        } else {                                /* piece lo, from the content */
            uint64_t off = at - L->at[lo];
            k = L->n[lo] - off < n ? (size_t)(L->n[lo] - off) : n;
            if (rd(e->content, L->cat[lo] + off, o, k) != VG_OK) { seterr(err, errlen, "fsb: the content does not read"); return VG_ERR; }
        }
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t fsb_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_fsb = {
    VG_PLUGIN_ABI, "FSB", 1,
    "FMOD sound banks: FSB3, FSB4, FSB5 (one, or several back to back as in Unity's .resource) and FMOD Studio .bank files "
    "(RIFF FEV) holding FSB5; every sample's data a member, kept as it is",
    fsb_recognise, fsb_list, fsb_decode, fsb_encoded_size, fsb_encoder_open, fsb_encode, fsb_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = fsb_record_kept
};

/* ---- record_kept (vgplugin.h): the record is the skeleton (RIFF chunks around the bank, sample headers) and an index:
 * layout only, 0 once it reads ---- */
static uint64_t fsb_record_kept(const vg_reader *record)
{
    char err[160];
    unsigned char t[TRAILER];
    layout L;
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK) return UINT64_MAX;
    int rc = load_layout(record, rd64(t + 16), &L, err, sizeof err);
    free_layout(&L);
    return rc == VG_OK ? 0 : UINT64_MAX;
}
