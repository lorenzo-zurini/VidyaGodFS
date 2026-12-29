/* mpq.c - the MPQ format plugin, versions 1 and 2 (vgplugin.h): Blizzard's MoPaQ archives, format versions 0 and 1 (Warcraft III
 * and its maps, Diablo II, StarCraft, and the archives tools made in their likeness). Segments, record and listing:
 * segrec.h. It reads no side inputs.
 *
 * THE FORMAT. An archive begins at byte 0 or at a multiple of 512 (a Warcraft III map's 512-byte header before it, or
 * user data "MPQ\x1B" naming where): "MPQ\x1A", its header size, its size, its format version (16-bit, 0 or 1), its
 * sector size shift (16-bit: sectors of 512 << shift bytes), the hash and block tables' offsets and entry counts; format
 * 1 adds the high block table's offset and the tables' offsets' high 16 bits. Offsets count from the archive's start. The
 * tables are ENCRYPTED with Blizzard's key schedule (a table of 1280 words from a fixed seed; each word XORed with a key
 * stream that the plain words feed back into), keyed by the hash of "(hash table)" and "(block table)". A hash entry: the
 * name's two check hashes, a locale and platform, and its block (0xFFFFFFFF: empty, 0xFFFFFFFE: deleted). A block: its
 * data's offset, stored and decoded sizes, and flags (0x80000000 exists, 0x100 imploded, 0x200 compressed, 0x10000
 * encrypted, 0x20000 the key adjusted by offset and size, 0x1000000 a single unit, 0x4000000 sector checksums).
 * A file's data is SECTORS of the sector size (the last one shorter), each encrypted (when the file is) with the key of
 * its name (the hash of its base name, adjusted) plus its number. A compressed or imploded file that is not a single unit
 * begins with its SECTOR TABLE: the offsets of its sectors and of their end (one more with sector checksums: the checksums'
 * end), encrypted with the key minus one. A sector stored in fewer bytes than it decodes to is compressed: imploded
 * (flag 0x100), or (flag 0x200) its first byte a mask of the methods applied in order 0x40/0x80 (IMA ADPCM, mono/stereo),
 * 0x01 (Huffman), 0x02 (zlib), 0x08 (PKWARE implode), 0x10 (bzip2), its decoding in the reverse order.
 * Names come from the archive's "(listfile)" (names separated by CR, LF or ';'); "(listfile)", "(attributes)" and
 * "(signature)" are always known.
 *
 * PIECES: the data of every block a hash entry names that exists and can be read: named, or not encrypted (an encrypted
 * file whose name is not known stays RAW, its key unknown: never searched for). Pieces do not overlap (two blocks with the
 * very same range share one) and lie within the file. Everything else is kept RAW: the user data and header, the tables,
 * sector tables and checksums, gaps, unread blocks.
 * CONTENT: each piece's decoded bytes (a file's sectors decoded and decrypted), in container order. MEMBERS: every piece's
 * block by its first name in the listfile order (its other names by sr_list's "~2"), or "%unnamed/<block>"; a block
 * of no stored bytes is not a member, one of no decoded bytes is an empty member (its stored bytes RAW).
 * SEGMENTS: an uncompressed file not encrypted is SR_STORED; every sector of the others is of kind SECT. Its record:
 *   a flags byte (1 encrypted: its 32-bit key follows; 2 stored as it is; 4 imploded by the file's flag, no mask), then for
 *   a compressed sector its mask, and per method applied, in the order they were applied, the method's bytes: each its
 *   output's length (varint), then ADPCM: the bit shift, the stream's first byte, its exception count and their length
 *   (varints) and its EXCEPTIONS (below); Huffman: its
 *   data type; zlib: the stream's 2 header bytes and its deflate unit (deflate.h: zlib's setting, else its tokens; the
 *   Adler-32 after it is the unit's tail); implode: its type and dictionary size, and the bytes after what PKWARE's
 *   implode (dcl.c) keeps (pkimp.h). Huffman is Storm's coder (mpqhuff.c).
 *   ADPCM is made again by the coder of Storm.dll (as StormLib documents it) from the decoded samples. Decoding loses
 *   what the samples were, so the coder run over the decoded samples may choose otherwise at a sample: there the group of
 *   bytes the original has for that sample (its step markers 0x81 and its code or 0x80) is an exception: per exception its
 *   sample's distance from the last one (varint), its length and its bytes; after every sample the coder's state follows
 *   the bytes written (the original's), so it never drifts. Bytes after the last sample's group are a final exception.
 * A sector that does not decode (or holds a method other than those above) refuses the archive; one that its record does
 * not make again is SR_KEEP.
 *
 * Bounds: tables of at most 2^20 hash and 2^22 block entries, sectors of at most 1 MiB (shift at most 11), a single-unit
 * file of at most SR_MAX_SEG bytes, a listfile of at most 64 MiB, at most 64 KiB of exceptions per sector.
 *
 * VERSION 2 (record layout MPQ/2: segrec.h with the trailer magic "VGMPQAR2"; version 1's records are not read, nor the
 * other way round). Everything above, and:
 *   - FORMATS 2 AND 3 (StormLib's v3 and v4: 64-bit sizes, HET and BET tables) read through their classic hash and block
 *     tables (the HET and BET tables stay RAW); a format 3 whose hash or block table is stored compressed, or an archive
 *     with no hash table, is refused.
 *   - THE PROGRAM BEFORE THE ARCHIVE: when the archive starts STUB_MIN bytes or more into the file (a patch program, an
 *     installer: the archive appended to it), those bytes are the member "%stub.exe" ("%stub.bin" when they do not begin
 *     "MZ"), SR_STORED at the content's start (version 1 keeps them RAW).
 *   - KEYS FROM SECTOR TABLES: an encrypted file of sectors whose name is not known is decrypted when its sector table
 *     gives the key (detect_key: the table's first entry is the table's own length, which leaves 256 candidates; the
 *     first whose whole table rises within the block is taken). Its name is "%unnamed/<block>"; its sectors' records hold
 *     the key as every encrypted sector's does. A stored file of under 4 bytes needs no key (the cipher works on whole
 *     words: its bytes are plain; counted as found). A single unit or a longer stored file whose name is not known
 *     stays RAW.
 *   - BLOCKS THAT OVERLAP another's data (protected maps), share another's bytes but not how they read, or run past the
 *     file are not members (their bytes stay where they are: RAW, or inside the piece they overlap), not refused.
 *   - METHODS: sparse 0x20 (the first applied), bzip2 0x10 (the last applied), and LZMA, the whole mask 0x12 (alone).
 *     Per method in a sector's record, after its output length: sparse nothing (made again by Storm's own coder,
 *     stormsparse.c, adapted from StormLib; checked against it as an oracle), bzip2 the stream's block size digit (made again by bzip2 1.0.x, bz2x.h); an LZMA
 *     sector's record is its mask, its length (varint), its 14 header bytes (a filter byte 0, the 5 properties, the 64-bit
 *     decoded size) and the encoder setting (lzma_make: the LZMA SDK 9.20's one-shot encoder in normal mode, BT4, 32 fast
 *     bytes, no end mark, with its single-thread finder, 0, or its two-thread finder, 1).
 * Seeking: every sector is a segment of its own (at most 1 MiB of output), so a read starts at the sector it needs.
 */
#include "bz2x.h"
#include "deflate.h"
#include "lzmadec.h"
#include "lzmaenc.h"
#include "pkimp.h"
#include "segrec.h"
#include "mpqhuff.h"
#include "stormsparse.h"
#include "vgplugin.h"
#include "zfamily.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { K_SECT = SR_CODED };
#define F_EXISTS 0x80000000u
#define F_IMPLODE 0x100u
#define F_COMPRESS 0x200u
#define F_ENCRYPTED 0x10000u
#define F_FIXKEY 0x20000u
#define F_SINGLE 0x1000000u
#define F_SECTOR_CRC 0x4000000u
#define R_ENC 1u
#define R_RAW 2u
#define R_IMP 4u
#define HASH_MAX (1u << 20)
#define BLOCK_MAX (1u << 22)
#define LIST_MAX (64u << 20)
#define STAGE_MAX (4u << 20)
#define STUB_MIN 4096u          /* version 2: bytes before the archive that make a member (a program: a patch, an installer) */

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint16_t rd16(const unsigned char *p) { return (uint16_t)(p[0] | p[1] << 8); }
static void wr32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

/* ---- Blizzard's key schedule ----------------------------------------------------------------------------------------- */

typedef struct mcrypt { uint32_t t[0x500]; } mcrypt;

static void crypt_init(mcrypt *c)
{
    uint32_t seed = 0x00100001;
    for (unsigned i = 0; i < 0x100; ++i)
        for (unsigned j = 0, idx = i; j < 5; ++j, idx += 0x100) {
            seed = (seed * 125 + 3) % 0x2AAAAB;
            uint32_t t1 = (seed & 0xFFFF) << 16;
            seed = (seed * 125 + 3) % 0x2AAAAB;
            c->t[idx] = t1 | (seed & 0xFFFF);
        }
}

static uint32_t hash_str(const mcrypt *c, const unsigned char *s, size_t n, unsigned type)
{
    uint32_t s1 = 0x7FED7FED, s2 = 0xEEEEEEEE;
    for (size_t i = 0; i < n; ++i) {
        unsigned ch = s[i];
        if (ch >= 'a' && ch <= 'z') ch -= 32;
        if (ch == '/') ch = '\\';
        s1 = c->t[type * 0x100 + ch] ^ (s1 + s2);
        s2 = ch + s1 + s2 + (s2 << 5) + 3;
    }
    return s1;
}

static void decrypt(const mcrypt *c, unsigned char *p, size_t n, uint32_t key)
{
    uint32_t s2 = 0xEEEEEEEE;
    for (size_t i = 0; i + 4 <= n; i += 4) {
        s2 += c->t[0x400 + (key & 0xFF)];
        uint32_t v = rd32(p + i) ^ (key + s2);
        wr32(p + i, v);
        key = ((~key << 0x15) + 0x11111111) | (key >> 0x0B);
        s2 = v + s2 + (s2 << 5) + 3;
    }
}

static void encrypt(const mcrypt *c, unsigned char *p, size_t n, uint32_t key)
{
    uint32_t s2 = 0xEEEEEEEE;
    for (size_t i = 0; i + 4 <= n; i += 4) {
        s2 += c->t[0x400 + (key & 0xFF)];
        uint32_t v = rd32(p + i);
        wr32(p + i, v ^ (key + s2));
        key = ((~key << 0x15) + 0x11111111) | (key >> 0x0B);
        s2 = v + s2 + (s2 << 5) + 3;
    }
}

/* ---- IMA ADPCM as Storm.dll codes it (after StormLib's adpcm.cpp) ------------------------------------------------- */

static const int NEXT_STEP[32] = { -1, 0, -1, 4, -1, 2, -1, 6, -1, 1, -1, 5, -1, 3, -1, 7, -1, 1, -1, 5, -1, 3, -1, 7, -1, 2, -1, 4, -1, 6, -1, 8 };
static const int STEP_SIZE[89] = {
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66, 73, 80, 88, 97, 107, 118,
    130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449, 494, 544, 598, 658, 724, 796, 876, 963, 1060,
    1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132,
    7845, 8630, 9493, 10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767
};

typedef struct adst { int pred[2], step[2]; } adst;

static int clamp_pred(int p, int code, int diff)
{
    if (code & 0x40) { p -= diff; if (p <= -32768) p = -32768; }
    else { p += diff; if (p >= 32767) p = 32767; }
    return p;
}

/* one group's bytes g[0, n) applied to channel ch's state as the decoder applies them; the sample it gives in *out
 * (1: a sample, 0: none, -1: not a group) */
static int ad_apply(adst *s, int ch, unsigned shift, const unsigned char *g, size_t n, int *out)
{
    for (size_t i = 0; i < n; ++i) {
        unsigned b = g[i];
        if (b == 0x81) {
            if (i + 1 == n) return -1;
            s->step[ch] += 8;
            if (s->step[ch] > 0x58) s->step[ch] = 0x58;
            continue;
        }
        if (i + 1 != n) return -1;
        if (b == 0x80) {
            if (s->step[ch]) s->step[ch]--;
            *out = s->pred[ch];
            return 1;
        }
        int ss = STEP_SIZE[s->step[ch]], diff = ss >> shift;
        for (int k = 0; k < 6; ++k) if (b & (1u << k)) diff += ss >> k;
        s->pred[ch] = clamp_pred(s->pred[ch], (int)b, diff);
        int ni = s->step[ch] + NEXT_STEP[b & 0x1F];
        s->step[ch] = ni < 0 ? 0 : ni > 88 ? 88 : ni;
        *out = s->pred[ch];
        return 1;
    }
    return -1;
}

/* the group Storm's coder writes for sample x of channel ch (its state not changed): its length */
static size_t ad_code(const adst *s0, int ch, unsigned shift, int x, unsigned char *g)
{
    adst s = *s0;
    size_t n = 0;
    int enc = 0, absd = x - s.pred[ch];
    if (absd < 0) { absd = -absd; enc |= 0x40; }
    int ss = STEP_SIZE[s.step[ch]];
    if (absd < (ss >> (shift + 1))) { g[n++] = 0x80; return n; }
    while (absd > (ss << 1)) {
        if (s.step[ch] >= 0x58) break;
        s.step[ch] += 8;
        if (s.step[ch] > 0x58) s.step[ch] = 0x58;
        ss = STEP_SIZE[s.step[ch]];
        g[n++] = 0x81;
    }
    int maxbit = shift ? 1 << (shift - 1) : 0;
    if (maxbit > 0x20) maxbit = 0x20;
    int total = 0;
    for (int bit = 1; bit <= maxbit; bit <<= 1) {
        if (total + ss <= absd) { total += ss; enc |= bit; }
        ss >>= 1;
    }
    g[n++] = (unsigned char)enc;
    return n;
}

/* the decoded samples of ADPCM stream a[0, n) (ch channels) into pcm (cap bytes) and its exceptions into ex (cap ex_cap):
 * 0, or -1 when it does not decode */
static int adpcm_split(const unsigned char *a, size_t n, int ch, unsigned char *pcm, size_t cap, size_t *pcm_n,
                       unsigned char *ex, size_t ex_cap, size_t *ex_n, uint64_t *nexc)
{
    if (n < 2 + 2 * (size_t)ch) return -1;
    unsigned shift = a[1];
    if (shift > 15) return -1;
    adst s = { { 0, 0 }, { 0x2C, 0x2C } };
    size_t o = 0, e = 0, i = 2;
    for (int c = 0; c < ch; ++c) {
        int v = (int16_t)rd16(a + i);
        i += 2;
        s.pred[c] = v;
        if (cap - o < 2) return -1;
        pcm[o++] = (unsigned char)(v & 0xFF);
        pcm[o++] = (unsigned char)((v >> 8) & 0xFF);
    }
    int c = ch - 1;
    uint64_t t = 0, last = 0;
    *nexc = 0;
    while (i < n) {
        c = (c + 1) % ch;
        size_t j = i;
        while (j < n && a[j] == 0x81) ++j;
        if (j == n) break;   /* markers with no sample: the final exception */
        size_t gl = j + 1 - i;
        int out;
        adst before = s;
        if (ad_apply(&s, c, shift, a + i, gl, &out) != 1 || cap - o < 2) return -1;
        unsigned char g[16];
        size_t k = ad_code(&before, c, shift, out, g);
        if (k != gl || memcmp(g, a + i, gl) != 0) {
            if (gl > 255 || ex_cap - e < 10 + 1 + gl) return -1;
            e += sr_put_v(ex + e, t - last);
            ex[e++] = (unsigned char)gl;
            memcpy(ex + e, a + i, gl);
            e += gl;
            last = t;
            ++*nexc;
        }
        pcm[o++] = (unsigned char)(out & 0xFF);
        pcm[o++] = (unsigned char)((out >> 8) & 0xFF);
        i += gl;
        ++t;
    }
    /* the final exception: markers after the last sample (a length byte of 0 says there are none) */
    size_t tail = n - i;
    if (tail > 255 || ex_cap - e < 1 + tail) return -1;
    ex[e++] = (unsigned char)tail;
    memcpy(ex + e, a + i, tail);
    e += tail;
    *pcm_n = o;
    *ex_n = e;
    return 0;
}

/* the stream again from pcm[0, pn) and its exceptions ex[0, en) (nexc of them for samples, then the final one): into
 * out (cap bytes), its length; -1 when they do not make one */
static long adpcm_build(const unsigned char *pcm, size_t pn, int ch, unsigned shift, unsigned b0, uint64_t nexc,
                        const unsigned char *ex, size_t en, unsigned char *out, size_t cap)
{
    if (pn < 2 * (size_t)ch || (pn & 1) || cap < 2 + 2 * (size_t)ch || shift > 15) return -1;
    adst s = { { 0, 0 }, { 0x2C, 0x2C } };
    size_t o = 0, i = 0, k = 0;
    out[o++] = (unsigned char)b0;
    out[o++] = (unsigned char)shift;
    for (int c = 0; c < ch; ++c) {
        s.pred[c] = (int16_t)rd16(pcm + i);
        out[o++] = pcm[i];
        out[o++] = pcm[i + 1];
        i += 2;
    }
    uint64_t samples = (pn - i) / 2, left = nexc, next = UINT64_MAX, d;
    if (left) {
        if (sr_get_v(ex, en, &k, &d)) return -1;
        next = d;
    }
    int c = ch - 1;
    unsigned char g[16];
    for (uint64_t t = 0; t < samples; ++t) {
        c = (c + 1) % ch;
        const unsigned char *grp;
        size_t gl;
        if (t == next) {
            if (k >= en || en - k - 1 < ex[k]) return -1;
            gl = ex[k];
            grp = ex + k + 1;
            k += 1 + gl;
            next = UINT64_MAX;
            if (--left) {
                if (sr_get_v(ex, en, &k, &d) || d == 0 || d > UINT64_MAX - t) return -1;
                next = t + d;
            }
        } else {
            gl = ad_code(&s, c, shift, (int16_t)rd16(pcm + i), g);
            grp = g;
        }
        i += 2;
        int got;
        if (cap - o < gl || ad_apply(&s, c, shift, grp, gl, &got) != 1) return -1;
        memcpy(out + o, grp, gl);
        o += gl;
    }
    if (left || k >= en || en - k - 1 != ex[k] || cap - o < ex[k]) return -1;
    memcpy(out + o, ex + k + 1, ex[k]);
    o += ex[k];
    return (long)o;
}

/* ---- the archive ----------------------------------------------------------------------------------------------------- */

typedef struct mblock { uint64_t at, cs, us; uint32_t flags, key; int32_t name; uint32_t piece; uint8_t member; } mblock;
typedef struct mpiece { uint64_t at, cs, us, content_at; uint32_t block; } mpiece;

typedef struct marc {
    mcrypt cr;
    uint64_t base, size;
    unsigned shift;
    uint32_t ss;
    uint32_t hn, bn;
    unsigned char *ht;          /* decrypted hash table */
    mblock *b;
    char *names;                /* the listfile's names, NUL-separated (and the three always known) */
    size_t names_n;
    uint32_t *name_at;          /* per name its offset in names */
    size_t nnames;
    mpiece *p;
    size_t np;
    uint64_t unread;            /* blocks named by the hash table that stay RAW (encrypted, name unknown) */
    unsigned ver;               /* the plugin's version (1, 2) */
    uint64_t detected;          /* version 2: encrypted unnamed blocks whose key the sector table gave */
    uint64_t skipped;           /* version 2: blocks that overlap another's data or run past the file, kept RAW */
    uint64_t stub;              /* version 2: the bytes before the archive, a member when there are STUB_MIN or more */
    uint64_t budget;            /* version 2: sector-table bytes detect_key may still decrypt in full */
} marc;

static void mfree(marc *a) { free(a->ht); free(a->b); free(a->names); free(a->name_at); free(a->p); memset(a, 0, sizeof *a); }

/* the archive's header: where it is (*base) */
static int find_header(const vg_reader *c, uint64_t *base)
{
    unsigned char h[16];
    uint64_t lim = c->size < (1u << 20) ? c->size : (1u << 20);
    for (uint64_t at = 0; at + 32 <= lim; at += 512) {
        if (sr_rd(c, at, h, 16) != VG_OK) return 0;
        if (memcmp(h, "MPQ\x1A", 4) == 0) { *base = at; return 1; }
        if (memcmp(h, "MPQ\x1B", 4) == 0) {
            uint64_t to = at + rd32(h + 8);
            if (to + 32 <= c->size && sr_rd(c, to, h, 4) == VG_OK && memcmp(h, "MPQ\x1A", 4) == 0) { *base = to; return 1; }
        }
    }
    return 0;
}

/* a whole block's decoded bytes (the listfile), without a record */
static int read_block(marc *a, const vg_reader *c, const mblock *bk, unsigned char **out, size_t *outn, char *err, size_t errlen);

static int name_cmp_hash(const marc *a, size_t i, uint32_t *h1, uint32_t *h2)
{
    const unsigned char *s = (const unsigned char *)a->names + a->name_at[i];
    size_t n = strlen((const char *)s);
    *h1 = hash_str(&a->cr, s, n, 1);
    *h2 = hash_str(&a->cr, s, n, 2);
    return 0;
}

static uint32_t file_key(const marc *a, const char *name, const mblock *bk)
{
    const char *bn = name;
    for (const char *q = name; *q; ++q) if (*q == '\\' || *q == '/') bn = q + 1;
    uint32_t k = hash_str(&a->cr, (const unsigned char *)bn, strlen(bn), 3);
    if (bk->flags & F_FIXKEY) k = (k + (uint32_t)(bk->at - a->base)) ^ (uint32_t)bk->us;
    return k;
}

static int add_names(marc *a, const unsigned char *d, size_t n)
{
    size_t cap = a->names_n + n + 64, ncap = a->nnames + n / 2 + 8;
    char *nm = realloc(a->names, cap);
    if (!nm) return -1;
    a->names = nm;
    uint32_t *na = realloc(a->name_at, ncap * sizeof *na);
    if (!na) return -1;
    a->name_at = na;
    for (size_t i = 0; i < n;) {
        size_t j = i;
        while (j < n && d[j] != '\r' && d[j] != '\n' && d[j] != ';' && d[j] != 0) ++j;
        if (j > i && j - i <= VG_MAX_PATH) {
            a->name_at[a->nnames++] = (uint32_t)a->names_n;
            memcpy(a->names + a->names_n, d + i, j - i);
            a->names_n += j - i;
            a->names[a->names_n++] = 0;
        }
        i = j + 1;
    }
    return 0;
}

typedef struct hslot { uint32_t h1, h2, name; } hslot;

/* version 2: the key of an encrypted file whose name is not known, from its sector table (its first entry is the table's
 * own length; the cipher's first word then leaves 256 candidates, one per low byte of the key; a candidate whose second
 * word is an offset within the block has its whole table decrypted, which must rise and stay within the block): the
 * file's key (the table's plus one) in k->key and 1, or 0 when none fits. Bounded: the tables decrypted in full come out
 * of a->budget (a hostile archive's many blocks over one table cost no more than that). */
static int detect_key(marc *a, const vg_reader *c, mblock *k)
{
    uint64_t ns = (k->us + a->ss - 1) / a->ss, nt = ns + 1 + ((k->flags & F_SECTOR_CRC) ? 1 : 0);
    unsigned char t8[8];
    if (ns < 1 || nt > (1u << 20) || 4 * nt > k->cs || sr_rd(c, k->at, t8, 8) != VG_OK) return 0;
    uint32_t want0 = (uint32_t)(4 * nt), k12 = (rd32(t8) ^ want0) - 0xEEEEEEEEu;
    unsigned char *t = NULL, *x = NULL;
    int found = 0;
    for (unsigned i = 0; i < 256 && !found; ++i) {
        uint32_t k1 = k12 - a->cr.t[0x400 + i];
        if ((k1 & 0xFF) != i) continue;
        unsigned char y[8];
        memcpy(y, t8, 8);
        decrypt(&a->cr, y, 8, k1);
        if (rd32(y) != want0 || rd32(y + 4) < want0 || rd32(y + 4) > k->cs) continue;
        if (4 * nt > a->budget) break;
        a->budget -= 4 * nt;
        if (!t) {
            t = malloc((size_t)(4 * nt));
            x = malloc((size_t)(4 * nt));
            if (!t || !x || sr_rd(c, k->at, t, (size_t)(4 * nt)) != VG_OK) break;
        }
        memcpy(x, t, (size_t)(4 * nt));
        decrypt(&a->cr, x, (size_t)(4 * nt), k1);
        int ok = 1;
        for (uint64_t s = 0; s + 1 < nt && ok; ++s) ok = rd32(x + 4 * s) <= rd32(x + 4 * s + 4);
        if (ok && rd32(x + 4 * (nt - 1)) <= k->cs) { k->key = k1 + 1; found = 1; }
    }
    free(t);
    free(x);
    return found;
}

static int mopen(marc *a, const vg_reader *c, unsigned pver, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    a->ver = pver;
    a->budget = 2 * c->size + (64u << 20);
    crypt_init(&a->cr);
    a->size = c->size;
    if (!find_header(c, &a->base)) { sr_seterr(err, errlen, "mpq: no MPQ header"); return VG_ERR; }
    unsigned char h[0x70];
    if (sr_rd(c, a->base, h, 32) != VG_OK) { sr_seterr(err, errlen, "mpq: the header does not read"); return VG_ERR; }
    unsigned ver = rd16(h + 12);
    a->shift = rd16(h + 14);
    uint64_t hto = rd32(h + 16), bto = rd32(h + 20), hibt = 0;
    a->hn = rd32(h + 24);
    a->bn = rd32(h + 28);
    if (ver > (a->ver >= 2 ? 3u : 1u) || a->shift > 11) {
        sr_seterr(err, errlen, "mpq: format version %u or sector shift %u (versions 0 to %u are read)", ver, a->shift, a->ver >= 2 ? 3u : 1u);
        return VG_ERR;
    }
    if (ver >= 1) {
        if (sr_rd(c, a->base, h, 44) != VG_OK) { sr_seterr(err, errlen, "mpq: the header does not read"); return VG_ERR; }
        hibt = (uint64_t)rd32(h + 32) | (uint64_t)rd32(h + 36) << 32;
        hto |= (uint64_t)rd16(h + 40) << 32;
        bto |= (uint64_t)rd16(h + 42) << 32;
    }
    if (ver == 3) {
        /* format 3 gives its tables' stored sizes: smaller than their entries means compressed tables (not read) */
        uint64_t hts, bts;
        if (sr_rd(c, a->base, h, 0x70) != VG_OK) { sr_seterr(err, errlen, "mpq: the header does not read"); return VG_ERR; }
        hts = (uint64_t)rd32(h + 0x44) | (uint64_t)rd32(h + 0x48) << 32;
        bts = (uint64_t)rd32(h + 0x4C) | (uint64_t)rd32(h + 0x50) << 32;
        if ((hts && hts != 16 * (uint64_t)a->hn) || (bts && bts != 16 * (uint64_t)a->bn)) { sr_seterr(err, errlen, "mpq: format 3 with compressed hash or block tables (not read)"); return VG_ERR; }
    }
    if (ver >= 2 && a->hn == 0) { sr_seterr(err, errlen, "mpq: format %u with no hash table (only HET and BET tables: not read)", ver); return VG_ERR; }
    a->ss = 512u << a->shift;
    if (a->hn > HASH_MAX || a->bn > BLOCK_MAX) { sr_seterr(err, errlen, "mpq: its tables are larger than this plugin reads"); return VG_ERR; }
    uint64_t room = c->size - a->base;
    if (hto > room || 16 * (uint64_t)a->hn > room - hto || bto > room || 16 * (uint64_t)a->bn > room - bto ||
        (hibt && (hibt > room || 2 * (uint64_t)a->bn > room - hibt))) { sr_seterr(err, errlen, "mpq: its tables run past the file"); return VG_ERR; }
    a->ht = malloc(16 * (size_t)a->hn + 1);
    unsigned char *bt = malloc(16 * (size_t)a->bn + 1), *hi = hibt ? malloc(2 * (size_t)a->bn + 1) : NULL;
    a->b = calloc(a->bn ? a->bn : 1, sizeof *a->b);
    if (!a->ht || !bt || !a->b || (hibt && !hi)) { free(bt); free(hi); mfree(a); sr_seterr(err, errlen, "mpq: out of memory"); return VG_ERR; }
    if (sr_rd(c, a->base + hto, a->ht, 16 * (size_t)a->hn) != VG_OK || sr_rd(c, a->base + bto, bt, 16 * (size_t)a->bn) != VG_OK ||
        (hibt && sr_rd(c, a->base + hibt, hi, 2 * (size_t)a->bn) != VG_OK)) { free(bt); free(hi); mfree(a); sr_seterr(err, errlen, "mpq: its tables do not read"); return VG_ERR; }
    decrypt(&a->cr, a->ht, 16 * (size_t)a->hn, hash_str(&a->cr, (const unsigned char *)"(hash table)", 12, 3));
    decrypt(&a->cr, bt, 16 * (size_t)a->bn, hash_str(&a->cr, (const unsigned char *)"(block table)", 13, 3));
    for (uint32_t i = 0; i < a->bn; ++i) {
        mblock *k = &a->b[i];
        k->at = a->base + rd32(bt + 16 * i) + (hi ? (uint64_t)rd16(hi + 2 * i) << 32 : 0);
        k->cs = rd32(bt + 16 * i + 4);
        k->us = rd32(bt + 16 * i + 8);
        k->flags = rd32(bt + 16 * i + 12);
        k->name = -1;
        k->piece = UINT32_MAX;
    }
    free(bt);
    free(hi);
    /* the names */
    static const char *const KNOWN = "(listfile)\n(attributes)\n(signature)\n";
    if (add_names(a, (const unsigned char *)KNOWN, strlen(KNOWN))) { mfree(a); sr_seterr(err, errlen, "mpq: out of memory"); return VG_ERR; }
    hslot *hs = NULL;
    size_t hcap = 0;
    for (int round = 0; round < 2; ++round) {
        /* round 0: the three known names; then the listfile's block is read and round 1 maps its names too */
        free(hs);
        hcap = 16;
        while (hcap < 2 * a->nnames + 2) hcap *= 2;
        hs = malloc(hcap * sizeof *hs);
        if (!hs) { mfree(a); sr_seterr(err, errlen, "mpq: out of memory"); return VG_ERR; }
        for (size_t i = 0; i < hcap; ++i) hs[i].name = UINT32_MAX;
        for (size_t i = 0; i < a->nnames; ++i) {
            uint32_t h1, h2;
            name_cmp_hash(a, i, &h1, &h2);
            size_t s = (h1 ^ (h2 * 0x9E3779B1u)) & (hcap - 1);
            while (hs[s].name != UINT32_MAX && !(hs[s].h1 == h1 && hs[s].h2 == h2)) s = (s + 1) & (hcap - 1);
            if (hs[s].name == UINT32_MAX) { hs[s].h1 = h1; hs[s].h2 = h2; hs[s].name = (uint32_t)i; }
        }
        for (uint32_t i = 0; i < a->bn; ++i) a->b[i].name = -1;
        for (uint32_t e = 0; e < a->hn; ++e) {
            const unsigned char *x = a->ht + 16 * (size_t)e;
            uint32_t blk = rd32(x + 12);
            if (blk >= a->bn) continue;
            mblock *k = &a->b[blk];
            k->member = 1;   /* named by the hash table */
            uint32_t h1 = rd32(x), h2 = rd32(x + 4);
            size_t s = (h1 ^ (h2 * 0x9E3779B1u)) & (hcap - 1);
            while (hs[s].name != UINT32_MAX && !(hs[s].h1 == h1 && hs[s].h2 == h2)) s = (s + 1) & (hcap - 1);
            if (hs[s].name != UINT32_MAX && (k->name < 0 || hs[s].name < (uint32_t)k->name)) k->name = (int32_t)hs[s].name;
        }
        if (round == 1) break;
        /* the listfile */
        int lb = -1;
        for (uint32_t i = 0; i < a->bn; ++i) if (a->b[i].name == 0 && (a->b[i].flags & F_EXISTS)) { lb = (int)i; break; }
        if (lb < 0) break;
        mblock *k = &a->b[lb];
        k->key = file_key(a, "(listfile)", k);
        unsigned char *lf = NULL;
        size_t lfn = 0;
        if (k->us <= LIST_MAX && read_block(a, c, k, &lf, &lfn, err, errlen) == VG_OK) {
            int r = add_names(a, lf, lfn);
            free(lf);
            if (r) { free(hs); mfree(a); sr_seterr(err, errlen, "mpq: out of memory"); return VG_ERR; }
        }
        /* a listfile that does not read leaves the files unnamed (its own block is still read below, or refused) */
    }
    free(hs);
    /* which blocks are members, and their keys */
    for (uint32_t i = 0; i < a->bn; ++i) {
        mblock *k = &a->b[i];
        if (!k->member) continue;
        k->member = 0;
        if (!(k->flags & F_EXISTS) || k->cs == 0) continue;   /* no data: nothing to read (a file of no bytes stays unlisted) */
        if (a->ver >= 2 && (k->at > c->size || k->cs > c->size - k->at || k->at < a->base)) { a->skipped++; continue; }
        if ((k->flags & F_ENCRYPTED) && k->name < 0) {
            int comp = (k->flags & (F_IMPLODE | F_COMPRESS)) != 0;
            if (a->ver >= 2 && comp && !(k->flags & F_SINGLE) && detect_key(a, c, k)) {
                a->detected++;
                k->member = 1;
                continue;
            }
            if (a->ver >= 2 && !comp && k->cs < 4 && k->us == k->cs) {   /* under one word: the cipher touches no byte */
                k->key = 0;
                a->detected++;
                k->member = 1;
                continue;
            }
            a->unread++;
            continue;
        }
        if (k->at > c->size || k->cs > c->size - k->at) { mfree(a); sr_seterr(err, errlen, "mpq: block %u runs past the file", i); return VG_ERR; }
        if (k->flags & F_ENCRYPTED) k->key = file_key(a, a->names + a->name_at[k->name], k);
        k->member = 1;
    }
    /* the pieces */
    uint32_t *ix = malloc((a->bn ? a->bn : 1) * sizeof *ix);
    a->p = calloc(a->bn ? a->bn : 1, sizeof *a->p);
    if (!ix || !a->p) { free(ix); mfree(a); sr_seterr(err, errlen, "mpq: out of memory"); return VG_ERR; }
    size_t m = 0;
    for (uint32_t i = 0; i < a->bn; ++i) if (a->b[i].member && a->b[i].cs) ix[m++] = i;
    /* insertion-free sort: by offset, then size, then block (a merge sort through a second array) */
    uint32_t *tmp = malloc((m ? m : 1) * sizeof *tmp);
    if (!tmp) { free(ix); mfree(a); sr_seterr(err, errlen, "mpq: out of memory"); return VG_ERR; }
    for (size_t w = 1; w < m; w *= 2) {
        for (size_t lo = 0; lo < m; lo += 2 * w) {
            size_t mid = lo + w < m ? lo + w : m, hi2 = lo + 2 * w < m ? lo + 2 * w : m, i1 = lo, i2 = mid, o = lo;
            while (i1 < mid && i2 < hi2) {
                const mblock *x = &a->b[ix[i1]], *y = &a->b[ix[i2]];
                int le = x->at != y->at ? x->at < y->at : x->cs != y->cs ? x->cs < y->cs : ix[i1] < ix[i2];
                tmp[o++] = le ? ix[i1++] : ix[i2++];
            }
            while (i1 < mid) tmp[o++] = ix[i1++];
            while (i2 < hi2) tmp[o++] = ix[i2++];
        }
        memcpy(ix, tmp, m * sizeof *ix);
    }
    free(tmp);
    if (a->ver >= 2 && a->base >= STUB_MIN) a->stub = a->base;
    uint64_t end = 0, cat = a->stub;
    for (size_t q = 0; q < m; ++q) {
        mblock *k = &a->b[ix[q]];
        if (a->np) {
            const mpiece *pp = &a->p[a->np - 1];
            const mblock *o = &a->b[pp->block];
            if (k->at == pp->at && k->cs == pp->cs) {
                if (k->us != o->us || k->flags != o->flags || k->key != o->key) {
                    if (a->ver >= 2) { k->member = 0; a->skipped++; continue; }
                    free(ix); mfree(a); sr_seterr(err, errlen, "mpq: two blocks share bytes but not how they read"); return VG_ERR;
                }
                k->piece = (uint32_t)(a->np - 1);
                continue;
            }
        }
        if (k->at < end || k->at < a->base) {
            if (a->ver >= 2) { k->member = 0; a->skipped++; continue; }   /* kept RAW inside the piece it overlaps */
            uint32_t bi = ix[q]; free(ix); mfree(a); sr_seterr(err, errlen, "mpq: block %u's data overlaps another's", bi); return VG_ERR;
        }
        mpiece *pp = &a->p[a->np];
        pp->at = k->at; pp->cs = k->cs; pp->us = k->us; pp->block = ix[q]; pp->content_at = cat;
        k->piece = (uint32_t)a->np++;
        cat += k->us;
        end = k->at + k->cs;
    }
    free(ix);
    return VG_OK;
}

/* ---- sectors: decode ----------------------------------------------------------------------------------------------- */

typedef struct gstate {
    mcrypt cr;
    pki *pk;
    vgu_cursor *uc;
    unsigned char *s1, *s2, *ex;   /* stage buffers (STAGE_MAX each), the exceptions */
    unsigned ver;                  /* the plugin's version: 2 reads bzip2, LZMA and sparse sectors */
    bz2x_enc *bz;                  /* bzip2's compressor (made when a bzip2 sector is first met) */
    unsigned char *sp;             /* sparse coding's room (STAGE_MAX, made when a sparse sector is first met) */
} gstate;

static void g_free(void *v)
{
    gstate *g = v;
    if (!g) return;
    pki_free(g->pk);
    if (g->bz) bz2x_enc_free(g->bz);
    free(g->sp);
    if (g->uc) vgu_cursor_free(g->uc);
    free(g->s1); free(g->s2); free(g->ex);
    free(g);
}

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n) { sr_seterr(err, errlen, "mpq: the record's head does not read"); return NULL; }
    gstate *g = calloc(1, sizeof *g);
    if (!g) { sr_seterr(err, errlen, "mpq: out of memory"); return NULL; }
    crypt_init(&g->cr);
    g->pk = pki_new();
    g->uc = vgu_cursor_new();
    g->s1 = malloc(STAGE_MAX);
    g->s2 = malloc(STAGE_MAX);
    g->ex = malloc(65536 + 512);
    g->ver = 1;
    if (!g->pk || !g->uc || !g->s1 || !g->s2 || !g->ex) { g_free(g); sr_seterr(err, errlen, "mpq: out of memory"); return NULL; }
    return g;
}

static void *g_new2(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    gstate *g = g_new(head, head_n, err, errlen);
    if (g) g->ver = 2;
    return g;
}

/* ---- version 2's methods: sparse, bzip2, LZMA ------------------------------------------------------------------------ */

/* LZMA sectors (mask 0x12, alone): a filter byte (0), the 5 property bytes, the decoded size (64-bit), the stream. Made
 * again by the LZMA SDK 9.20's one-shot encoder (as StormLib links it): normal mode, binary trees, 4-byte hashes, 32 fast
 * bytes, no end mark, the dictionary and lc lp pb its properties name; setting 0 its single-thread finder, 1 its
 * two-thread one. */
typedef struct lzrd { const unsigned char *p; size_t n; } lzrd;
static size_t lz_read(void *arg, uint64_t off, uint8_t *buf, size_t n)
{
    lzrd *r = arg;
    if (off >= r->n) return 0;
    if (n > r->n - off) n = (size_t)(r->n - off);
    memcpy(buf, r->p + off, n);
    return n;
}
static int lzma_make(unsigned setting, const unsigned char props[5], const unsigned char *d, size_t n, unsigned char *out, size_t cap, size_t *len)
{
    unsigned p0 = props[0];
    if (p0 >= 9 * 5 * 5 || setting > 1) return -1;
    int lc = (int)(p0 % 9), lp = (int)(p0 / 9 % 5), pb = (int)(p0 / 45);
    uint32_t dict = rd32(props + 1);
    lzrd r = { d, n };
    Lzma1Step *st = Lzma1StepNew2(0, dict, lc, lp, pb, 32, 1, 1, 4, setting ? 2 : 1, 0, lz_read, &r, n);
    if (!st) return -1;
    size_t o = 0;
    int end = 0, rc = 0;
    while (!end) {
        const uint8_t *q;
        size_t k;
        if (Lzma1StepNext(st, &q, &k, &end)) { rc = -1; break; }
        if (k > cap - o) { rc = -1; break; }
        memcpy(out + o, q, k);
        o += k;
    }
    Lzma1StepFree(st);
    *len = o;
    return rc;
}

/* a growing buffer (record bytes) */
typedef struct rbuf { unsigned char *p; size_t n, cap; } rbuf;
static int rb_put(rbuf *b, const void *d, size_t n)
{
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap * 2 : 256;
        while (c < b->n + n) c *= 2;
        unsigned char *q = realloc(b->p, c);
        if (!q) return -1;
        b->p = q;
        b->cap = c;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
    return 0;
}
static int rb_v(rbuf *b, uint64_t v) { unsigned char t[10]; return rb_put(b, t, sr_put_v(t, v)); }
static int rb_w(void *ctx, const void *d, size_t n) { return rb_put(ctx, d, n) ? VG_ERR : VG_OK; }

typedef struct mem { const unsigned char *p; } mem;
static int mem_read(void *ctx, uint64_t at, void *buf, size_t n) { memcpy(buf, ((mem *)ctx)->p + at, n); return VG_OK; }

/* the methods of a mask, in the order they are applied when compressing */
static const unsigned ORDER[5] = { 0x40, 0x80, 0x01, 0x02, 0x08 };
/* version 2: sparse first, bzip2 last (Storm's tables) */
static const unsigned ORDER2[7] = { 0x20, 0x40, 0x80, 0x01, 0x02, 0x08, 0x10 };
#define M_LZMA 0x12u   /* a whole mask, not bits: LZMA alone */

typedef struct dctx {
    gstate *g;
    vgz_search *zs;
    uint64_t masks[256], adpcm_ex, adpcm_samples, keep;
} dctx;

/* an LZMA sector s[0, sn) (its mask 0x12 first) into out (exactly e bytes); its record: the mask, the stream's length
 * (varint), its 14 header bytes and the encoder setting that makes it again (0 or 1; 0 when neither does: the check then
 * fails and the sector is kept) */
static int lzma_decode_sector(dctx *d, const unsigned char *s, size_t sn, unsigned char *out, size_t e, rbuf *rec, char *err, size_t errlen)
{
    gstate *g = d->g;
    size_t got = 0, used = 0;
    int st = 0;
    if (sn < 1 + 14 || s[1] != 0 || rd32(s + 1 + 6) != e || rd32(s + 1 + 10) != 0 ||
        lzma1_decode_mem(s + 2, s + 15, sn - 15, out, e, LZ1_EXACT, &got, &used, &st) != 0 || got != e || used != sn - 15) {
        sr_seterr(err, errlen, "mpq: an LZMA sector does not decode");
        return -1;
    }
    if (!rec) return 0;
    unsigned setting = 0;
    for (unsigned t = 0; t < 2; ++t) {
        size_t len = 0;
        if (lzma_make(t, s + 2, out, e, g->s1, STAGE_MAX, &len) == 0 && len == sn - 15 && memcmp(g->s1, s + 15, len) == 0) { setting = t; break; }
    }
    unsigned char st8 = (unsigned char)setting;
    if (rb_put(rec, s, 1) || rb_v(rec, sn - 1) || rb_put(rec, s + 1, 14) || rb_put(rec, &st8, 1)) { sr_seterr(err, errlen, "mpq: out of memory"); return -1; }
    return 0;
}

/* decodes one sector's stored bytes s[0, sn) (decrypted) into out (exactly e bytes) and, when rec is given, its record's
 * method bytes. mode: R_IMP (imploded, no mask) or 0 (a mask). 0, or -1 with err set. */
static int sector_decode(dctx *d, const unsigned char *s, size_t sn, unsigned mode, unsigned char *out, size_t e, rbuf *rec,
                         char *err, size_t errlen)
{
    gstate *g = d->g;
    if (mode & R_IMP) {
        size_t len;
        if (pki_explode_n(g->pk, s, sn, out, e, &len) || len != e) { sr_seterr(err, errlen, "mpq: an imploded sector does not explode to its size"); return -1; }
        if (rec) {
            size_t keep;
            if (pki_match(g->pk, s, sn, out, e, &keep)) keep = 0;   /* not made again: the check fails, the sector is kept */
            unsigned char t[3] = { s[0], s[1], (unsigned char)(sn - keep > 255 ? 255 : sn - keep) };
            if (rb_v(rec, sn) || rb_put(rec, t, 3) || rb_put(rec, s + keep, t[2])) { sr_seterr(err, errlen, "mpq: out of memory"); return -1; }
        }
        return 0;
    }
    if (sn < 1) { sr_seterr(err, errlen, "mpq: an empty compressed sector"); return -1; }
    unsigned mask = s[0];
    d->masks[mask]++;
    int v2 = g->ver >= 2;
    const unsigned *ord = v2 ? ORDER2 : ORDER;
    int nord = v2 ? 7 : 5;
    if (v2 && mask == M_LZMA) return lzma_decode_sector(d, s, sn, out, e, rec, err, errlen);
    if (!v2 && (mask & ~0xCBu)) { sr_seterr(err, errlen, "mpq: a sector compressed by methods 0x%02X (0x01, 0x02, 0x08, 0x40 and 0x80 are read)", mask); return -1; }
    if (v2 && (mask & ~0xFBu)) { sr_seterr(err, errlen, "mpq: a sector compressed by methods 0x%02X (0x01, 0x02, 0x08, 0x10, 0x20, 0x40, 0x80 and LZMA 0x12 are read)", mask); return -1; }
    if ((mask & 0xC0) == 0xC0) { sr_seterr(err, errlen, "mpq: a sector both mono and stereo ADPCM"); return -1; }
    if (rec && rb_put(rec, s, 1)) { sr_seterr(err, errlen, "mpq: out of memory"); return -1; }
    /* decompress in the reverse order, keeping each method's input (its stream) for its record */
    const unsigned char *cur = s + 1;
    size_t curn = sn - 1;
    unsigned char *bufs[2] = { g->s1, g->s2 };
    int bi = 0;
    /* the methods' records are written in compress order: collect them per method, then write */
    rbuf mr[7] = { { 0 } };
    int rc = -1;
    for (int k = nord - 1; k >= 0; --k) {
        unsigned m = ord[k];
        if (!(mask & m)) continue;
        /* the last method decoded writes straight into out */
        int last = 1;
        for (int j = k - 1; j >= 0; --j) if (mask & ord[j]) last = 0;
        unsigned char *dst = last ? out : bufs[bi];
        size_t cap = last ? e : STAGE_MAX, got = 0;
        rbuf *r = &mr[k];
        if (rec && rb_v(r, curn)) goto oom;
        if (m == 0x20) {
            got = stsp_decode(cur, curn, dst, cap);
            if (got == (size_t)-1) { sr_seterr(err, errlen, "mpq: a sparse stream does not decode"); goto out; }
        } else if (m == 0x10) {
            size_t used = 0;
            if (curn < 4 || cur[0] != 'B' || cur[1] != 'Z' || cur[2] != 'h' || cur[3] < '1' || cur[3] > '9' ||
                bz2x_decompress(dst, cap, &got, cur, curn, &used) != 0 || used != curn) { sr_seterr(err, errlen, "mpq: a bzip2 stream does not decode"); goto out; }
            if (rec) { unsigned char lv = (unsigned char)(cur[3] - '0'); if (rb_put(r, &lv, 1)) goto oom; }
        } else if (m == 0x08) {
            if (pki_explode_n(g->pk, cur, curn, dst, cap, &got)) { sr_seterr(err, errlen, "mpq: an imploded stream does not explode"); goto out; }
            if (rec) {
                size_t keep;
                if (pki_match(g->pk, cur, curn, dst, got, &keep)) keep = 0;
                unsigned char t[3] = { cur[0], curn > 1 ? cur[1] : 0, (unsigned char)(curn - keep > 255 ? 255 : curn - keep) };
                if (rb_put(r, t, 3) || rb_put(r, cur + keep, t[2])) goto oom;
            }
        } else if (m == 0x02) {
            if (curn < 3) { sr_seterr(err, errlen, "mpq: a zlib stream with no room for its header"); goto out; }
            mem mm = { cur };
            vg_reader cr = { &mm, curn, mem_read };
            rbuf cw = { 0 }, unit = { 0 };
            vg_writer W = { &cw, rb_w }, U = { &unit, rb_w };
            vgu_decode_args ua = { &cr, 2, curn - 2, cap, NULL, 0, &W, &U, 0, NULL, NULL, d->zs, NULL, NULL };
            vgu_decode_result res;
            char why[256];
            if (vgu_decode(&ua, &res, why, sizeof why) != VG_OK) { free(cw.p); free(unit.p); sr_seterr(err, errlen, "mpq: a zlib stream: %s", why); goto out; }
            if (cw.n > cap) { free(cw.p); free(unit.p); sr_seterr(err, errlen, "mpq: a zlib stream decodes to too much"); goto out; }
            memcpy(dst, cw.p, cw.n);
            got = cw.n;
            free(cw.p);
            if (rec && (rb_put(r, cur, 2) || rb_v(r, res.used) || rb_v(r, unit.n) || rb_put(r, unit.p, unit.n))) { free(unit.p); goto oom; }
            free(unit.p);
        } else if (m == 0x01) {
            got = mph_decompress(cur, curn, dst, cap);
            if (!got) { sr_seterr(err, errlen, "mpq: a Huffman stream does not decode"); goto out; }
            if (rec && rb_put(r, cur, 1)) goto oom;
        } else {
            int ch = m == 0x80 ? 2 : 1;
            size_t en = 0;
            uint64_t nexc = 0;
            if (adpcm_split(cur, curn, ch, dst, cap, &got, g->ex, 65536 + 512, &en, &nexc)) { sr_seterr(err, errlen, "mpq: an ADPCM stream does not decode"); goto out; }
            d->adpcm_ex += nexc;
            d->adpcm_samples += got / 2;
            if (rec) {
                unsigned char t[2] = { cur[1], cur[0] };
                if (rb_put(r, t, 2) || rb_v(r, nexc) || rb_v(r, en) || rb_put(r, g->ex, en)) goto oom;
            }
        }
        cur = dst;
        curn = got;
        bi ^= 1;
    }
    if (curn != e || cur != out) {
        if (!mask) { /* no method: the bytes as they are */
            if (sn - 1 != e) { sr_seterr(err, errlen, "mpq: a sector of no method has another size"); goto out; }
            memcpy(out, s + 1, e);
        } else { sr_seterr(err, errlen, "mpq: a sector decodes to %zu bytes, not %zu", curn, e); goto out; }
    }
    if (rec)
        for (int k = 0; k < nord; ++k)
            if (mr[k].n && rb_put(rec, mr[k].p, mr[k].n)) goto oom;
    rc = 0;
    goto out;
oom:
    sr_seterr(err, errlen, "mpq: out of memory");
out:
    for (int k = 0; k < 7; ++k) free(mr[k].p);
    return rc;
}

/* ---- sectors: the generator ------------------------------------------------------------------------------------------ */

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_SECT || s->arg != 0 || s->r_n < 1 || s->n > STAGE_MAX || s->c_n > STAGE_MAX) { sr_seterr(err, errlen, "mpq: a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    gstate *g = state;
    size_t rn = (size_t)s->r_n, p = 0, n = (size_t)s->n;
    unsigned fl = rec[p++];
    uint32_t key = 0;
    if (fl & ~7u) goto bad;
    if (fl & R_ENC) { if (rn - p < 4) goto bad; key = rd32(rec + p); p += 4; }
    if (fl & R_RAW) {
        if (n != s->c_n || p != rn) goto bad;
        memcpy(out, content, n);
    } else if (fl & R_IMP) {
        uint64_t sn;
        if (sr_get_v(rec, rn, &p, &sn) || sn != n || rn - p < 3) goto bad;
        unsigned ct = rec[p], db = rec[p + 1], tl = rec[p + 2];
        p += 3;
        if (rn - p != tl || tl > n) goto bad;
        size_t len;
        if (pki_implode(g->pk, content, (size_t)s->c_n, ct, db, out, n - tl, &len) || len < n - tl) { sr_seterr(err, errlen, "mpq: implode does not make a sector again"); return VG_ERR; }
        memcpy(out + n - tl, rec + p, tl);
    } else {
        if (rn - p < 1 || n < 1) goto bad;
        unsigned mask = rec[p++];
        out[0] = (unsigned char)mask;
        const unsigned char *cur = content;
        size_t curn = (size_t)s->c_n;
        unsigned char *bufs[2] = { g->s1, g->s2 };
        int bi = 0;
        int v2 = g->ver >= 2;
        const unsigned *ord = v2 ? ORDER2 : ORDER;
        int nord = v2 ? 7 : 5;
        if (v2 && mask == M_LZMA) {
            uint64_t on;
            if (sr_get_v(rec, rn, &p, &on) || on != n - 1 || on < 14 || rn - p != 15 || rec[p + 14] > 1) goto bad;
            memcpy(out + 1, rec + p, 14);
            size_t len = 0;
            if (rec[p] != 0 || rd32(rec + p + 6) != curn || rd32(rec + p + 10) != 0 ||
                lzma_make(rec[p + 14], rec + p + 1, cur, curn, out + 15, (size_t)on - 14, &len) || len != on - 14) { sr_seterr(err, errlen, "mpq: LZMA does not make a sector again"); return VG_ERR; }
            p = rn;
            goto done;
        }
        for (int k = 0; k < nord; ++k) {
            unsigned m = ord[k];
            if (!(mask & m)) continue;
            int last = 1;
            for (int j = k + 1; j < nord; ++j) if (mask & ord[j]) last = 0;
            unsigned char *dst = last ? out + 1 : bufs[bi];
            uint64_t on;
            if (sr_get_v(rec, rn, &p, &on) || on > STAGE_MAX || (last && on != n - 1)) goto bad;
            if (m == 0x20) {
                /* Storm's coder gives up where its buffer would end: run it with room to spare (a stream that did not
                 * fit Storm's buffer was never written as sparse), then compare */
                if (!g->sp && !(g->sp = malloc(STAGE_MAX + 64))) { sr_seterr(err, errlen, "mpq: out of memory"); return VG_ERR; }
                size_t k2 = stsp_encode(cur, curn, g->sp, STAGE_MAX + 64);
                if (k2 != on) { sr_seterr(err, errlen, "mpq: sparse does not make a stream again"); return VG_ERR; }
                memcpy(dst, g->sp, k2);
            } else if (m == 0x10) {
                if (rn - p < 1 || rec[p] < 1 || rec[p] > 9) goto bad;
                unsigned lv = rec[p++];
                if (!g->bz && !(g->bz = bz2x_enc_new())) { sr_seterr(err, errlen, "mpq: out of memory"); return VG_ERR; }
                size_t k2 = bz2x_compress(g->bz, dst, (size_t)on, cur, curn, lv);
                if (k2 != on) { sr_seterr(err, errlen, "mpq: bzip2 does not make a stream again"); return VG_ERR; }
            } else if (m == 0x08) {
                if (rn - p < 3) goto bad;
                unsigned ct = rec[p], db = rec[p + 1], tl = rec[p + 2];
                p += 3;
                if (rn - p < tl || tl > on) goto bad;
                size_t len;
                if (pki_implode(g->pk, cur, curn, ct, db, dst, (size_t)on - tl, &len) || len < on - tl) { sr_seterr(err, errlen, "mpq: implode does not make a stream again"); return VG_ERR; }
                memcpy(dst + on - tl, rec + p, tl);
                p += tl;
            } else if (m == 0x02) {
                uint64_t used, un;
                if (rn - p < 2) goto bad;
                memcpy(dst, rec + p, 2);
                p += 2;
                if (sr_get_v(rec, rn, &p, &used) || sr_get_v(rec, rn, &p, &un) || un > rn - p || on < 2 || used > on - 2) goto bad;
                mem cm = { cur }, rm = { rec };
                vg_reader cr = { &cm, curn, mem_read }, rr = { &rm, rn, mem_read };
                vgu_unit u = { p, p + un, 0, curn, 0, on - 2, used, NULL, 0 };
                if (vgu_check(g->uc, &rr, p, p + un, err, errlen) != VG_OK) return VG_ERR;
                if (vgu_cursor_open(g->uc, &cr, &rr, &u, err, errlen) != VG_OK || vgu_cursor_read(g->uc, 0, dst + 2, (size_t)on - 2, err, errlen) != VG_OK) return VG_ERR;
                p += un;
            } else if (m == 0x01) {
                if (rn - p < 1) goto bad;
                size_t k2 = mph_compress(rec[p++], cur, curn, dst, (size_t)on);
                if (k2 != on) { sr_seterr(err, errlen, "mpq: Huffman does not make a stream again"); return VG_ERR; }
            } else {
                uint64_t en, nexc;
                if (rn - p < 2) goto bad;
                unsigned shift = rec[p], b0 = rec[p + 1];
                p += 2;
                if (sr_get_v(rec, rn, &p, &nexc) || sr_get_v(rec, rn, &p, &en) || en > rn - p) goto bad;
                long k2 = adpcm_build(cur, curn, m == 0x80 ? 2 : 1, shift, b0, nexc, rec + p, (size_t)en, dst, (size_t)on);
                if (k2 < 0 || (uint64_t)k2 != on) { sr_seterr(err, errlen, "mpq: ADPCM does not make a stream again"); return VG_ERR; }
                p += en;
            }
            cur = dst;
            curn = (size_t)on;
            bi ^= 1;
        }
        if (p != rn) goto bad;
        if (!mask) {
            if (curn != n - 1) goto bad;
            memcpy(out + 1, cur, curn);
        } else if (cur != out + 1 || curn != n - 1) goto bad;
    }
done:
    if (fl & R_ENC) encrypt(&g->cr, out, n, key);
    return VG_OK;
bad:
    sr_seterr(err, errlen, "mpq: a sector's record does not read");
    return VG_ERR;
}

static const sr_plugin SP = { "mpq", { 'V', 'G', 'M', 'P', 'Q', 'A', 'R', '1' }, 1, gen, g_new, g_free, g_check };
static const sr_plugin SP2 = { "mpq", { 'V', 'G', 'M', 'P', 'Q', 'A', 'R', '2' }, 1, gen, g_new2, g_free, g_check };

/* ---- reading a whole block (the listfile) --------------------------------------------------------------------------- */

static int read_block(marc *a, const vg_reader *c, const mblock *bk, unsigned char **out, size_t *outn, char *err, size_t errlen)
{
    gstate *g = g_new(NULL, 0, err, errlen);
    if (!g) return VG_ERR;
    g->ver = a->ver;
    dctx d = { g, vgz_search_new(), { 0 }, 0, 0, 0 };
    unsigned char *src = malloc(bk->cs ? (size_t)bk->cs : 1), *dst = malloc(bk->us ? (size_t)bk->us : 1);
    int rc = VG_ERR;
    if (!src || !dst || !d.zs) { sr_seterr(err, errlen, "mpq: out of memory"); goto done; }
    if (sr_rd(c, bk->at, src, (size_t)bk->cs) != VG_OK) { sr_seterr(err, errlen, "mpq: a block does not read"); goto done; }
    int enc = (bk->flags & F_ENCRYPTED) != 0, comp = (bk->flags & (F_IMPLODE | F_COMPRESS)) != 0;
    unsigned mode = (bk->flags & F_IMPLODE) ? R_IMP : 0;
    if ((bk->flags & F_SINGLE) || !comp) {
        if (enc) decrypt(&a->cr, src, (size_t)bk->cs, bk->key);
        if (!comp || bk->cs >= bk->us) {
            if (bk->cs < bk->us) { sr_seterr(err, errlen, "mpq: a stored block is shorter than its size"); goto done; }
            memcpy(dst, src, (size_t)bk->us);
        } else if (sector_decode(&d, src, (size_t)bk->cs, mode, dst, (size_t)bk->us, NULL, err, errlen)) goto done;
    } else {
        uint64_t ns = (bk->us + a->ss - 1) / a->ss, nt = ns + 1 + ((bk->flags & F_SECTOR_CRC) ? 1 : 0);
        if (4 * nt > bk->cs) { sr_seterr(err, errlen, "mpq: a sector table runs past its block"); goto done; }
        unsigned char *t = malloc((size_t)(4 * nt));
        if (!t) { sr_seterr(err, errlen, "mpq: out of memory"); goto done; }
        memcpy(t, src, (size_t)(4 * nt));
        if (enc) decrypt(&a->cr, t, (size_t)(4 * nt), bk->key - 1);
        for (uint64_t k = 0; k < ns; ++k) {
            uint64_t o0 = rd32(t + 4 * k), o1 = rd32(t + 4 * k + 4), e = k + 1 < ns ? a->ss : bk->us - k * a->ss;
            if (o0 > o1 || o1 > bk->cs) { free(t); sr_seterr(err, errlen, "mpq: a sector table does not fit its block"); goto done; }
            if (enc) decrypt(&a->cr, src + o0, (size_t)(o1 - o0), bk->key + (uint32_t)k);
            if (o1 - o0 == e) memcpy(dst + k * a->ss, src + o0, (size_t)e);
            else if (sector_decode(&d, src + o0, (size_t)(o1 - o0), mode, dst + k * a->ss, (size_t)e, NULL, err, errlen)) { free(t); goto done; }
        }
        free(t);
    }
    *out = dst;
    *outn = (size_t)bk->us;
    dst = NULL;
    rc = VG_OK;
done:
    free(src);
    free(dst);
    if (d.zs) vgz_search_free(d.zs);
    g_free(g);
    return rc;
}

/* ---- the calls ------------------------------------------------------------------------------------------------------- */

static int recognise_v(const vg_reader *c, unsigned maxver)
{
    uint64_t base;
    unsigned char h[32];
    if (!find_header(c, &base) || sr_rd(c, base, h, 32) != VG_OK) return 0;
    return rd16(h + 12) <= maxver && rd16(h + 14) <= 11;
}
static int mpq_recognise(const vg_reader *c) { return recognise_v(c, 1); }
static int mpq2_recognise(const vg_reader *c) { return recognise_v(c, 3); }

static int list_v(const vg_reader *c, unsigned ver, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    marc a;
    if (mopen(&a, c, ver, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, "mpq: out of memory"); goto done; }
    if (a.stub) {
        unsigned char mz[2] = { 0, 0 };
        const char *nm = sr_rd(c, 0, mz, 2) == VG_OK && mz[0] == 'M' && mz[1] == 'Z' ? "%stub.exe" : "%stub.bin";
        if (sr_list_add(l, (const unsigned char *)nm, strlen(nm), 0, a.stub, err, errlen) != VG_OK) goto done;
    }
    for (uint32_t i = 0; i < a.bn; ++i) {
        const mblock *k = &a.b[i];
        if (!k->member) continue;
        char nm[40];
        const char *s = nm;
        if (k->name >= 0) s = a.names + a.name_at[k->name];
        else snprintf(nm, sizeof nm, "%%unnamed/%u", i);
        uint64_t at = k->piece == UINT32_MAX ? 0 : a.p[k->piece].content_at;
        if (sr_list_add(l, (const unsigned char *)s, strlen(s), at, k->piece == UINT32_MAX ? 0 : k->us, err, errlen) != VG_OK) goto done;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    mfree(&a);
    return rc;
}
static int mpq_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, 1, fn, user, err, errlen); }
static int mpq2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, 2, fn, user, err, errlen); }

/* one sector: its stored bytes s[0, sn) (as in the archive), its key, its decoded size e: checked and put */
static int put_sector(sr_build *b, dctx *d, const unsigned char *s, size_t sn, int enc, uint32_t key, unsigned mode, size_t e,
                      unsigned char *plain, unsigned char *dec, uint64_t *nkeep, char *err, size_t errlen)
{
    memcpy(plain, s, sn);
    if (enc) decrypt(&d->g->cr, plain, sn, key);
    rbuf rec = { 0 };
    unsigned char hd[5] = { (unsigned char)((enc ? R_ENC : 0) | (sn == e ? R_RAW : 0) | ((mode & R_IMP) && sn != e ? R_IMP : 0)) };
    wr32(hd + 1, key);
    if (rb_put(&rec, hd, enc ? 5 : 1)) { sr_seterr(err, errlen, "mpq: out of memory"); return VG_ERR; }
    if (sn == e) memcpy(dec, plain, e);
    else if (sector_decode(d, plain, sn, mode, dec, e, &rec, err, errlen)) { free(rec.p); return VG_ERR; }
    int r = sr_check(b, sr_build_count(b), K_SECT, 0, s, sn, dec, e, rec.p, rec.n, err, errlen);
    int rc;
    if (r < 0) rc = VG_ERR;
    else if (r) rc = sr_put(b, K_SECT, 0, sn, dec, e, rec.p, rec.n, err, errlen);
    else { rc = sr_keep(b, s, sn, dec, e, err, errlen); ++*nkeep; }
    free(rec.p);
    return rc;
}

static int decode_v(const vg_reader *c, unsigned ver, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    marc a;
    if (mopen(&a, c, ver, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t nsect = 0, nstored = 0, nkeep = 0;
    unsigned char *src = NULL, *plain = NULL, *dec = NULL;
    size_t cap = 0;
    sr_build *b = sr_build_new(ver >= 2 ? &SP2 : &SP, content, record, NULL, 0, err, errlen);
    dctx d = { NULL, vgz_search_new(), { 0 }, 0, 0, 0 };
    if (!b || !d.zs) { if (!d.zs) sr_seterr(err, errlen, "mpq: out of memory"); goto done; }
    d.g = sr_build_state(b);
    uint64_t pos = 0;
    if (a.stub) {
        if (sr_stored(b, c, 0, a.stub, err, errlen) != VG_OK) goto done;
        pos = a.stub;
    }
    for (size_t i = 0; i < a.np; ++i) {
        const mpiece *q = &a.p[i];
        const mblock *k = &a.b[q->block];
        if (sr_raw(b, c, pos, q->at - pos, err, errlen) != VG_OK) goto done;
        pos = q->at + q->cs;
        int enc = (k->flags & F_ENCRYPTED) != 0, comp = (k->flags & (F_IMPLODE | F_COMPRESS)) != 0;
        unsigned mode = (k->flags & F_IMPLODE) ? R_IMP : 0;
        if (k->us == 0) {   /* a file of no bytes: its stored bytes as they are */
            if (sr_raw(b, c, q->at, k->cs, err, errlen) != VG_OK) goto done;
            continue;
        }
        if (!enc && (!comp || ((k->flags & F_SINGLE) && k->cs == k->us))) {
            if (k->cs < k->us) { sr_seterr(err, errlen, "mpq: a stored file is shorter than its size"); goto done; }
            if (sr_stored(b, c, q->at, k->us, err, errlen) != VG_OK || sr_raw(b, c, q->at + k->us, k->cs - k->us, err, errlen) != VG_OK) goto done;
            ++nstored;
            continue;
        }
        size_t need = (size_t)(k->cs > k->us ? k->cs : k->us) + 16;
        if ((k->flags & F_SINGLE) && need > SR_MAX_SEG) { sr_seterr(err, errlen, "mpq: a single-unit file larger than %u bytes", SR_MAX_SEG); goto done; }
        if (need > cap) {
            free(src); free(plain); free(dec);
            cap = need;
            src = malloc(cap); plain = malloc(cap); dec = malloc(cap);
            if (!src || !plain || !dec) { cap = 0; sr_seterr(err, errlen, "mpq: out of memory"); goto done; }
        }
        if (sr_rd(c, q->at, src, (size_t)k->cs) != VG_OK) { sr_seterr(err, errlen, "mpq: the archive does not read"); goto done; }
        if ((k->flags & F_SINGLE) || !comp) {
            /* a single unit, or sectors stored as they are (encrypted) */
            if (!comp || k->cs >= k->us) {
                if (k->cs < k->us) { sr_seterr(err, errlen, "mpq: a stored file is shorter than its size"); goto done; }
                uint64_t ns = (k->flags & F_SINGLE) ? 1 : (k->us + a.ss - 1) / a.ss;
                for (uint64_t s = 0; s < ns; ++s) {
                    uint64_t o = s * a.ss, e = (k->flags & F_SINGLE) ? k->us : (s + 1 < ns ? a.ss : k->us - o);
                    if (put_sector(b, &d, src + o, (size_t)e, enc, k->key + (uint32_t)s, 0, (size_t)e, plain, dec, &nkeep, err, errlen) != VG_OK) goto done;
                    ++nsect;
                }
                if (sr_raw(b, c, q->at + k->us, k->cs - k->us, err, errlen) != VG_OK) goto done;
            } else {
                if (put_sector(b, &d, src, (size_t)k->cs, enc, k->key, mode, (size_t)k->us, plain, dec, &nkeep, err, errlen) != VG_OK) goto done;
                ++nsect;
            }
            continue;
        }
        uint64_t ns = (k->us + a.ss - 1) / a.ss, nt = ns + 1 + ((k->flags & F_SECTOR_CRC) ? 1 : 0);
        if (4 * nt > k->cs) { sr_seterr(err, errlen, "mpq: a sector table runs past its block"); goto done; }
        memcpy(plain, src, (size_t)(4 * nt));
        if (enc) decrypt(&a.cr, plain, (size_t)(4 * nt), k->key - 1);
        uint32_t *off = malloc((size_t)nt * sizeof *off);
        if (!off) { sr_seterr(err, errlen, "mpq: out of memory"); goto done; }
        for (uint64_t s = 0; s < nt; ++s) off[s] = rd32(plain + 4 * s);
        int ok = off[0] >= 4 * nt;
        for (uint64_t s = 0; s + 1 < nt && ok; ++s) ok = off[s] <= off[s + 1];
        ok = ok && off[nt - 1] <= k->cs;
        if (!ok) { free(off); sr_seterr(err, errlen, "mpq: a sector table does not fit its block"); goto done; }
        if (sr_raw(b, c, q->at, off[0], err, errlen) != VG_OK) { free(off); goto done; }
        for (uint64_t s = 0; s < ns; ++s) {
            uint64_t e = s + 1 < ns ? a.ss : k->us - s * a.ss;
            if (put_sector(b, &d, src + off[s], off[s + 1] - off[s], enc, k->key + (uint32_t)s, mode, (size_t)e, plain, dec, &nkeep, err, errlen) != VG_OK) { free(off); goto done; }
            ++nsect;
        }
        int rr = sr_raw(b, c, q->at + off[ns], k->cs - off[ns], err, errlen);
        free(off);
        if (rr != VG_OK) goto done;
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) {
        char m[160] = "";
        size_t ml = 0;
        for (int k = 0; k < 256 && ml < sizeof m - 24; ++k)
            if (d.masks[k]) ml += (size_t)snprintf(m + ml, sizeof m - ml, " %02X:%llu", k, (unsigned long long)d.masks[k]);
        if (ver >= 2)
            sr_seterr(err, errlen, "mpq: %llu stored files, %llu sectors (%llu kept), methods%s; ADPCM exceptions %llu of %llu samples; %llu unnamed encrypted blocks (%llu keys found); %llu blocks skipped",
                      (unsigned long long)nstored, (unsigned long long)nsect, (unsigned long long)nkeep, m, (unsigned long long)d.adpcm_ex,
                      (unsigned long long)d.adpcm_samples, (unsigned long long)a.unread, (unsigned long long)a.detected, (unsigned long long)a.skipped);
        else
        sr_seterr(err, errlen, "mpq: %llu stored files, %llu sectors (%llu kept), methods%s; ADPCM exceptions %llu of %llu samples; %llu unnamed encrypted blocks",
                  (unsigned long long)nstored, (unsigned long long)nsect, (unsigned long long)nkeep, m, (unsigned long long)d.adpcm_ex,
                  (unsigned long long)d.adpcm_samples, (unsigned long long)a.unread);
    }
done:
    sr_build_free(b);
    if (d.zs) vgz_search_free(d.zs);
    free(src); free(plain); free(dec);
    mfree(&a);
    return rc;
}

static int mpq_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_v(c, 1, content, record, err, errlen); }
static int mpq2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_v(c, 2, content, record, err, errlen); }

static uint64_t mpq_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *mpq_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int mpq_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void mpq_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t mpq_record_kept(const vg_reader *record);
static uint64_t mpq2_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_mpq = {
    VG_PLUGIN_ABI, "MPQ", 1,
    "Blizzard MPQ, format 0 and 1: encrypted tables and files read by Blizzard's key schedule, sectors made again (zlib family, PKWARE implode, Storm's Huffman and ADPCM with exceptions)",
    mpq_recognise, mpq_list, mpq_decode, mpq_encoded_size, mpq_encoder_open, mpq_encode, mpq_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = mpq_record_kept
};

static uint64_t mpq2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP2, content, record, err, errlen); }
static void *mpq2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP2, content, record, err, errlen); }

const vg_plugin vg_plugin_mpq2 = {
    VG_PLUGIN_ABI, "MPQ", 2,
    "Blizzard MPQ, formats 0 to 3: as version 1, and bzip2, LZMA and sparse sectors, the keys of unnamed encrypted files "
    "found from their sector tables, blocks that overlap or run past the file kept as they are",
    mpq2_recognise, mpq2_list, mpq2_decode, mpq2_encoded_size, mpq2_encoder_open, mpq_encode, mpq_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = mpq2_record_kept
};

/* ---- record_kept (vgplugin.h). A SECT segment's record: its flags and key, the methods' settings (sparse, Huffman's
 * data type, bzip2's level, implode's type, dictionary and the few bytes after its end marker, LZMA's header and
 * setting) are parameters; an ADPCM method's EXCEPTIONS are kept (but for the final exception's length byte, a parameter),
 * and so is a zlib method's deflate unit unless it is a
 * family unit (deflate.h). SR_KEEP keeps its bytes. RAW segments are layout, except the UNREAD BLOCKS below. ---- */
static uint64_t mpq_kept_sect(const sr_seg *s, const vg_reader *record, int v2)
{
    unsigned char *rec = sr_seg_bytes(s, record);
    if (!rec) return UINT64_MAX;
    size_t rn = (size_t)s->r_n, p = 0;
    uint64_t kept = 0;
    if (rn < 1) goto bad;
    unsigned fl = rec[p++];
    if (fl & ~7u) goto bad;
    if (fl & R_ENC) { if (rn - p < 4) goto bad; p += 4; }
    if (fl & R_RAW) { if (p != rn) goto bad; }
    else if (fl & R_IMP) {
        uint64_t sn;
        if (sr_get_v(rec, rn, &p, &sn) || rn - p < 3 || rn - p - 3 != rec[p + 2]) goto bad;
    } else {
        if (rn - p < 1) goto bad;
        unsigned mask = rec[p++];
        if (v2 && mask == M_LZMA) {
            uint64_t on;
            if (sr_get_v(rec, rn, &p, &on) || rn - p != 15) goto bad;
            p = rn;
        } else {
            if (mask & ~(v2 ? 0xFBu : 0xCBu)) goto bad;
            for (int k = 0; k < 7; ++k) {
                unsigned m = ORDER2[k];
                if (!(mask & m)) continue;
                uint64_t on;
                if (sr_get_v(rec, rn, &p, &on)) goto bad;
                if (m == 0x10 || m == 0x01) { if (rn - p < 1) goto bad; p += 1; }
                else if (m == 0x08) {
                    if (rn - p < 3) goto bad;
                    unsigned tl = rec[p + 2];
                    p += 3;
                    if (rn - p < tl) goto bad;
                    p += tl;                                          /* the bytes after the end marker: layout */
                } else if (m == 0x02) {
                    uint64_t used, un;
                    if (rn - p < 2) goto bad;
                    p += 2;
                    if (sr_get_v(rec, rn, &p, &used) || sr_get_v(rec, rn, &p, &un) || un > rn - p) goto bad;
                    uint64_t u = vgu_record_kept(record, s->r_at + p, un);
                    if (u == UINT64_MAX) goto bad;
                    kept += u;
                    p += (size_t)un;
                } else if (m == 0x40 || m == 0x80) {
                    uint64_t en, nexc;
                    if (rn - p < 2) goto bad;
                    p += 2;
                    if (sr_get_v(rec, rn, &p, &nexc) || sr_get_v(rec, rn, &p, &en) || en > rn - p) goto bad;
                    /* the exceptions: every sample's and the markers after the last sample; the length byte of those
                     * markers is a parameter (arc-misc5, 12-29: a sector with no exception, 1 byte "0", keeps nothing; the
                     * Frozen Throne's scenario maps' ADPCM sectors are all such, made again by Storm's coder alone) */
                    kept += en ? en - 1 : 0;
                    p += (size_t)en;
                }
            }
        }
        if (p != rn) goto bad;
    }
    free(rec);
    return kept;
bad:
    free(rec);
    return UINT64_MAX;
}
static uint64_t mpq_kept_seg1(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n)
{ (void)head; (void)head_n; return mpq_kept_sect(s, record, 0); }
static uint64_t mpq_kept_seg2(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n)
{ (void)head; (void)head_n; return mpq_kept_sect(s, record, 1); }
/* UNREAD BLOCKS. A block no hash entry names (or encrypted under a name not known) stays RAW, its compressed bytes kept,
 * among the RAW bytes of headers and tables. The header and the block table are themselves RAW bytes of the record, so
 * they are read back from it: a block that exists, has bytes, lies in the file and away from the header and tables, and
 * whose every byte is RAW (no segment of a member inside it) is unread, and its bytes count as kept. */
typedef struct mraw { const sr_seg *s; uint64_t ns; const vg_reader *rec; } mraw;
static uint64_t mraw_find(const mraw *M, uint64_t at)
{
    uint64_t lo = 0, hi = M->ns;
    while (hi - lo > 1) { uint64_t m = (lo + hi) / 2; if (M->s[m].at <= at) lo = m; else hi = m; }
    return lo;
}
static int mraw_all(const mraw *M, uint64_t at, uint64_t n)   /* every byte of [at, at + n) RAW */
{
    if (!M->ns) return 0;
    for (uint64_t i = mraw_find(M, at); n; ++i) {
        if (i >= M->ns || M->s[i].kind != SR_RAW || at < M->s[i].at) return 0;
        uint64_t k = M->s[i].at + M->s[i].n - at;
        if (k > n) k = n;
        at += k; n -= k;
    }
    return 1;
}
static int mraw_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const mraw *M = ctx;
    unsigned char *o = buf;
    if (!mraw_all(M, at, n)) return VG_ERR;
    for (uint64_t i = mraw_find(M, at); n; ++i) {
        size_t k = (size_t)(M->s[i].at + M->s[i].n - at < n ? M->s[i].at + M->s[i].n - at : n);
        if (sr_rd(M->rec, M->s[i].r_at + (at - M->s[i].at), o, k) != VG_OK) return VG_ERR;
        o += k; at += k; n -= k;
    }
    return VG_OK;
}
typedef struct mrange { uint64_t at, n; } mrange;
static int mrange_cmp(const void *x, const void *y) { const mrange *a = x, *b = y; return a->at < b->at ? -1 : a->at > b->at; }
static uint64_t mpq_unread(const sr_plugin *P, const vg_reader *record)
{
    sr_seg *S;
    uint64_t ns, kept = 0;
    if (sr_record_segs(P, record, &S, &ns) != VG_OK) return UINT64_MAX;
    mraw M = { S, ns, record };
    vg_reader v = { &M, ns ? S[ns - 1].at + S[ns - 1].n : 0, mraw_read };
    uint64_t base;
    unsigned char h[44];
    mcrypt cr;
    unsigned char *bt = NULL, *hi = NULL;
    mrange *r = NULL;
    if (!find_header(&v, &base) || sr_rd(&v, base, h, 32) != VG_OK) goto out;   /* no header among the RAW bytes: none */
    unsigned ver = rd16(h + 12);
    uint64_t hto = rd32(h + 16), bto = rd32(h + 20), hibt = 0, hn = rd32(h + 24), bn = rd32(h + 28);
    if (ver >= 1) {
        if (sr_rd(&v, base, h, 44) != VG_OK) goto out;
        hibt = (uint64_t)rd32(h + 32) | (uint64_t)rd32(h + 36) << 32;
        hto |= (uint64_t)rd16(h + 40) << 32;
        bto |= (uint64_t)rd16(h + 42) << 32;
    }
    if (hn > HASH_MAX || bn > BLOCK_MAX || !bn) goto out;
    bt = malloc(16 * (size_t)bn);
    hi = hibt ? malloc(2 * (size_t)bn) : NULL;
    r = malloc((size_t)bn * sizeof *r);
    if (!bt || (hibt && !hi) || !r) { kept = UINT64_MAX; goto out; }
    if (sr_rd(&v, base + bto, bt, 16 * (size_t)bn) != VG_OK || (hibt && sr_rd(&v, base + hibt, hi, 2 * (size_t)bn) != VG_OK)) goto out;
    crypt_init(&cr);
    decrypt(&cr, bt, 16 * (size_t)bn, hash_str(&cr, (const unsigned char *)"(block table)", 13, 3));
    const mrange tabs[3] = { { base, 44 }, { base + hto, 16 * hn }, { base + bto, 16 * bn } };
    size_t nr = 0;
    for (uint32_t i = 0; i < bn; ++i) {
        uint64_t at = base + rd32(bt + 16 * i) + (hi ? (uint64_t)rd16(hi + 2 * i) << 32 : 0), cs = rd32(bt + 16 * i + 4);
        uint32_t us = rd32(bt + 16 * i + 8), fl = rd32(bt + 16 * i + 12);
        if (!(fl & F_EXISTS) || !cs || !us || at > v.size || cs > v.size - at) continue;
        int clash = 0;
        for (int t = 0; t < 3; ++t) if (at < tabs[t].at + tabs[t].n && tabs[t].at < at + cs) clash = 1;
        if (!clash && mraw_all(&M, at, cs)) r[nr++] = (mrange){ at, cs };
    }
    qsort(r, nr, sizeof *r, mrange_cmp);
    for (size_t i = 0, end = 0; i < nr; ++i) {   /* their union */
        uint64_t a = r[i].at > end ? r[i].at : end, e = r[i].at + r[i].n;
        if (e > a) kept += e - a;
        if (e > end) end = e;
    }
out:
    free(bt); free(hi); free(r); free(S);
    return kept;
}
static uint64_t mpq_kept_v(const sr_plugin *P, sr_kept_fn fn, const vg_reader *record)
{
    uint64_t s = sr_record_kept(P, record, 0, fn), u = s == UINT64_MAX ? 0 : mpq_unread(P, record);
    return s == UINT64_MAX || u == UINT64_MAX ? UINT64_MAX : s + u;
}
static uint64_t mpq_record_kept(const vg_reader *record) { return mpq_kept_v(&SP, mpq_kept_seg1, record); }
static uint64_t mpq2_record_kept(const vg_reader *record) { return mpq_kept_v(&SP2, mpq_kept_seg2, record); }
