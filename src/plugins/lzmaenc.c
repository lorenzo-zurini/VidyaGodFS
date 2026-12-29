/* lzmaenc.c - our LZMA encoders (lzmaenc.h): one encoder, two flavours (SDK920, XZ545), two price models (9.20's, SDK 4.x's).
 *
 * Adapted from the LZMA SDK 9.20 (LzmaEnc.c, LzFind.c, LzFindMt.c, Lzma2Enc.c: 2009-2010, Igor Pavlov, placed in the
 * public domain), from liblzma 5.4.5 (lzma_encoder*.c, lzma2_encoder.c, lz_encoder*.c: Lasse Collin and Igor Pavlov,
 * placed in the public domain) and, for its price table alone, from the LZMA SDK 4.x (RangeCoderBit.cpp's CPriceTables:
 * Igor Pavlov, public domain): their encoders' decisions, fitted to one encoder of our own structure and naming.
 *
 * HOW THE ENCODER DECIDES (both references, as we found them to behave):
 *
 * The MATCH FINDER reports, at each position, the matches it can see: pairs (length, distance), lengths strictly
 * increasing, from 2- and 3-byte hash heads and then from a hash chain (HC) or a binary tree (BT) over the dictionary,
 * walked at most `cut` steps, lengths capped at the fast bytes (`nice`) and at the bytes left. A match as long as the
 * fast bytes is then measured on, up to 273. The 2-byte hash is the CRC table of byte 0 xor byte 1 (10 bits), the
 * 3-byte one adds byte 2 << 8 (16 bits), the main one adds CRC(byte 3) << 5 under a mask sized from the dictionary.
 * (SDK920Z, lzma_sdk920z_encode: the same encoder with a mixing table of zeros where the CRC table is, see lzmaenc.h.)
 * (SDK4MAX, lzma_sdk4max_encode: the LZMA SDK 4.x's max mode, an older parser and finder rules, see optimum_max.)
 * (SDK443, lzma_sdk443_encode, arc-misc4: the normal mode priced as SDK 4.x, with the max modes' BT4 rule that the 2-byte
 *  hash's candidate alone is not measured on: the LZMA SDK 4.43 and Inno Setup 5.1.8 to 5.1.13, see lzmaenc.h.)
 *
 * The NORMAL parser prices every way to code the next stretch (up to 4095 positions ahead, cut short when a match of
 * the fast bytes or more turns up): a literal, a short rep, a rep of each of the four distances at each length, a match
 * at each length of each reported pair, and the two-step forms literal + rep0, rep + literal + rep0 and match + literal
 * + rep0; prices come from a 128-entry table of bit costs (in 1/16 bits; the SDK 4.x's: 512 entries in 1/64 bits, its
 * only difference here) and per-state tables of length, distance-slot, distance and align prices that are refreshed
 * after so many matches (128) or align codings (16). It then codes the
 * cheapest path one symbol at a time. The FAST parser takes the longest rep or match with a few rules of thumb.
 *
 * What the encoder SEES AHEAD matters: the parsers measure reps and the two-step forms only within the bytes the match
 * finder has (its "available" count). The SDK reads its input into a window of a fixed size and reads more only when
 * the bytes ahead fall to exactly the fast bytes + 273 (its two-thread finder reads in its hash stage, whose counts the
 * encoder then sees), so this file keeps the same window with the same reads. liblzma never starts a symbol with less
 * than 4370 bytes ahead unless the input has ended, which makes its bytes independent of how input arrives.
 *
 * LZMA2: the SDK codes a sub-block until 2 MiB - 4396 bytes or 57344 coded bytes are reached (checked only between
 * parser runs), recomputes every price table and restarts its range coder at each sub-block, keeps a sub-block's model
 * aside and puts it back when the sub-block goes out as copy chunks. liblzma checks before every symbol (2 MiB - 273
 * bytes, or 61439 coded bytes with its pending ones), carries parsed-ahead symbols into the next chunk, and after an
 * uncompressed chunk resets the model. */
#include "lzmaenc.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

typedef uint16_t prob;

#define NUM_REPS 4
#define NUM_STATES 12
#define MATCH_MIN 2
#define MATCH_MAX 273
#define OPTS 4096
#define INFINITY_PRICE (1u << 30)
#define FULL_DIST 128
#define DIST_MODEL_END 14
#define ALIGN_BITS 4
#define ALIGN_SIZE 16
#define PROB_INIT 1024
#define TOP (1u << 24)

static const uint8_t LIT_NEXT[12] = { 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 4, 5 };
static const uint8_t MATCH_NEXT[12] = { 7, 7, 7, 7, 7, 7, 7, 10, 10, 10, 10, 10 };
static const uint8_t REP_NEXT[12] = { 8, 8, 8, 8, 8, 8, 8, 11, 11, 11, 11, 11 };
static const uint8_t SHORTREP_NEXT[12] = { 9, 9, 9, 9, 9, 9, 9, 11, 11, 11, 11, 11 };
#define IS_LIT_STATE(s) ((s) < 7)
#define LEN_TO_DIST_STATE(len) ((len) < 6 ? (len) - 2 : 3)

enum { FLAVOR_SDK = 0, FLAVOR_XZ = 1 };
enum { MF_HC4 = 0, MF_BT2, MF_BT3, MF_BT4, MF_HC3 };

/* ---- small helpers ----------------------------------------------------------------------------------------------- */

/* the CRC-32 table (polynomial 0xEDB88320): the hash functions' mixing table */
static const uint32_t CRC_TABLE[256] = {
    0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA, 0x076DC419, 0x706AF48F, 0xE963A535, 0x9E6495A3,
    0x0EDB8832, 0x79DCB8A4, 0xE0D5E91E, 0x97D2D988, 0x09B64C2B, 0x7EB17CBD, 0xE7B82D07, 0x90BF1D91,
    0x1DB71064, 0x6AB020F2, 0xF3B97148, 0x84BE41DE, 0x1ADAD47D, 0x6DDDE4EB, 0xF4D4B551, 0x83D385C7,
    0x136C9856, 0x646BA8C0, 0xFD62F97A, 0x8A65C9EC, 0x14015C4F, 0x63066CD9, 0xFA0F3D63, 0x8D080DF5,
    0x3B6E20C8, 0x4C69105E, 0xD56041E4, 0xA2677172, 0x3C03E4D1, 0x4B04D447, 0xD20D85FD, 0xA50AB56B,
    0x35B5A8FA, 0x42B2986C, 0xDBBBC9D6, 0xACBCF940, 0x32D86CE3, 0x45DF5C75, 0xDCD60DCF, 0xABD13D59,
    0x26D930AC, 0x51DE003A, 0xC8D75180, 0xBFD06116, 0x21B4F4B5, 0x56B3C423, 0xCFBA9599, 0xB8BDA50F,
    0x2802B89E, 0x5F058808, 0xC60CD9B2, 0xB10BE924, 0x2F6F7C87, 0x58684C11, 0xC1611DAB, 0xB6662D3D,
    0x76DC4190, 0x01DB7106, 0x98D220BC, 0xEFD5102A, 0x71B18589, 0x06B6B51F, 0x9FBFE4A5, 0xE8B8D433,
    0x7807C9A2, 0x0F00F934, 0x9609A88E, 0xE10E9818, 0x7F6A0DBB, 0x086D3D2D, 0x91646C97, 0xE6635C01,
    0x6B6B51F4, 0x1C6C6162, 0x856530D8, 0xF262004E, 0x6C0695ED, 0x1B01A57B, 0x8208F4C1, 0xF50FC457,
    0x65B0D9C6, 0x12B7E950, 0x8BBEB8EA, 0xFCB9887C, 0x62DD1DDF, 0x15DA2D49, 0x8CD37CF3, 0xFBD44C65,
    0x4DB26158, 0x3AB551CE, 0xA3BC0074, 0xD4BB30E2, 0x4ADFA541, 0x3DD895D7, 0xA4D1C46D, 0xD3D6F4FB,
    0x4369E96A, 0x346ED9FC, 0xAD678846, 0xDA60B8D0, 0x44042D73, 0x33031DE5, 0xAA0A4C5F, 0xDD0D7CC9,
    0x5005713C, 0x270241AA, 0xBE0B1010, 0xC90C2086, 0x5768B525, 0x206F85B3, 0xB966D409, 0xCE61E49F,
    0x5EDEF90E, 0x29D9C998, 0xB0D09822, 0xC7D7A8B4, 0x59B33D17, 0x2EB40D81, 0xB7BD5C3B, 0xC0BA6CAD,
    0xEDB88320, 0x9ABFB3B6, 0x03B6E20C, 0x74B1D29A, 0xEAD54739, 0x9DD277AF, 0x04DB2615, 0x73DC1683,
    0xE3630B12, 0x94643B84, 0x0D6D6A3E, 0x7A6A5AA8, 0xE40ECF0B, 0x9309FF9D, 0x0A00AE27, 0x7D079EB1,
    0xF00F9344, 0x8708A3D2, 0x1E01F268, 0x6906C2FE, 0xF762575D, 0x806567CB, 0x196C3671, 0x6E6B06E7,
    0xFED41B76, 0x89D32BE0, 0x10DA7A5A, 0x67DD4ACC, 0xF9B9DF6F, 0x8EBEEFF9, 0x17B7BE43, 0x60B08ED5,
    0xD6D6A3E8, 0xA1D1937E, 0x38D8C2C4, 0x4FDFF252, 0xD1BB67F1, 0xA6BC5767, 0x3FB506DD, 0x48B2364B,
    0xD80D2BDA, 0xAF0A1B4C, 0x36034AF6, 0x41047A60, 0xDF60EFC3, 0xA867DF55, 0x316E8EEF, 0x4669BE79,
    0xCB61B38C, 0xBC66831A, 0x256FD2A0, 0x5268E236, 0xCC0C7795, 0xBB0B4703, 0x220216B9, 0x5505262F,
    0xC5BA3BBE, 0xB2BD0B28, 0x2BB45A92, 0x5CB36A04, 0xC2D7FFA7, 0xB5D0CF31, 0x2CD99E8B, 0x5BDEAE1D,
    0x9B64C2B0, 0xEC63F226, 0x756AA39C, 0x026D930A, 0x9C0906A9, 0xEB0E363F, 0x72076785, 0x05005713,
    0x95BF4A82, 0xE2B87A14, 0x7BB12BAE, 0x0CB61B38, 0x92D28E9B, 0xE5D5BE0D, 0x7CDCEFB7, 0x0BDBDF21,
    0x86D3D2D4, 0xF1D4E242, 0x68DDB3F8, 0x1FDA836E, 0x81BE16CD, 0xF6B9265B, 0x6FB077E1, 0x18B74777,
    0x88085AE6, 0xFF0F6A70, 0x66063BCA, 0x11010B5C, 0x8F659EFF, 0xF862AE69, 0x616BFFD3, 0x166CCF45,
    0xA00AE278, 0xD70DD2EE, 0x4E048354, 0x3903B3C2, 0xA7672661, 0xD06016F7, 0x4969474D, 0x3E6E77DB,
    0xAED16A4A, 0xD9D65ADC, 0x40DF0B66, 0x37D83BF0, 0xA9BCAE53, 0xDEBB9EC5, 0x47B2CF7F, 0x30B5FFE9,
    0xBDBDF21C, 0xCABAC28A, 0x53B39330, 0x24B4A3A6, 0xBAD03605, 0xCDD70693, 0x54DE5729, 0x23D967BF,
    0xB3667A2E, 0xC4614AB8, 0x5D681B02, 0x2A6F2B94, 0xB40BBE37, 0xC30C8EA1, 0x5A05DF1B, 0x2D02EF8D
};
/* SDK920Z's mixing table: all zeros (Horn of the Abyss's HotA.dll hashes with it, see lzmaenc.h) */
static const uint32_t ZERO_MIX[256] = { 0 };

/* the bit prices: the cost of coding a bit whose probability is p/2048, in 1/16 bits, by p's top 7 bits (log2 of
 * 2048/p by squaring 4 times, at the middle of each 16-wide step) */
static const uint8_t PRICES[128] = {
    128, 103, 91, 84, 78, 73, 69, 66, 63, 61, 58, 56, 54, 52, 51, 49,
    48, 46, 45, 44, 43, 42, 41, 40, 39, 38, 37, 36, 35, 34, 34, 33,
    32, 31, 31, 30, 29, 29, 28, 28, 27, 26, 26, 25, 25, 24, 24, 23,
    23, 22, 22, 22, 21, 21, 20, 20, 19, 19, 19, 18, 18, 17, 17, 17,
    16, 16, 16, 15, 15, 15, 14, 14, 14, 13, 13, 13, 12, 12, 12, 11,
    11, 11, 11, 10, 10, 10, 10, 9, 9, 9, 9, 8, 8, 8, 8, 7,
    7, 7, 7, 6, 6, 6, 6, 5, 5, 5, 5, 5, 4, 4, 4, 4,
    3, 3, 3, 3, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1
};

#if defined(_MSC_VER)
#include <intrin.h>
static unsigned bsr32(uint32_t v) { unsigned long i; _BitScanReverse(&i, v); return (unsigned)i; }
#else
static unsigned bsr32(uint32_t v) { return 31u - (unsigned)__builtin_clz(v); }
#endif
/* a distance's slot: 2 log2(d) + its second bit (d >= 2), d below 2 itself */
static inline uint32_t dist_slot(uint32_t d)
{
    if (d < 4) return d;
    const unsigned i = bsr32(d);
    return (i + i) + ((d >> (i - 1)) & 1);
}


/* how far a and b agree from len on, up to limit (never reading at or past limit): 8 bytes at a time */
static inline uint32_t match_len(const uint8_t *a, const uint8_t *b, uint32_t len, uint32_t limit)
{
    while (len + 8 <= limit) {
        uint64_t x, y;
        memcpy(&x, a + len, 8);
        memcpy(&y, b + len, 8);
        const uint64_t d = x ^ y;
        if (d) {
#if defined(_MSC_VER)
            unsigned long i; _BitScanForward64(&i, d); return len + (uint32_t)(i >> 3);
#elif defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
            return len + (uint32_t)(__builtin_clzll(d) >> 3);
#else
            return len + (uint32_t)(__builtin_ctzll(d) >> 3);
#endif
        }
        len += 8;
    }
    while (len < limit && a[len] == b[len]) len++;
    return len;
}

/* a bit's price by its probability, from the encoder's price table PT (pricing code keeps PT in scope: a parameter, or
 * e->pt): PT[bit][p], made from a model's table by price_table() */
typedef uint32_t ptable[2][2048];
#define PRICE0(p) (PT[0][(p)])
#define PRICE1(p) (PT[1][(p)])
#define PRICE(p, bit) (PT[(bit)][(p)])

/* ---- the range encoder --------------------------------------------------------------------------------------------- */

typedef struct rcenc {
    uint64_t low, cache_size;
    uint32_t range;
    uint8_t cache;
    uint8_t *out;
    size_t n, cap;
    int oom;
    uint64_t shifts;          /* shift_low calls since its start: bytes out + cache_size - 1 */
    int last_shift;           /* the last bit or direct bit ended in a shift (liblzma defers it to the next one) */
} rcenc;

static void rc_start(rcenc *r)
{
    r->low = 0; r->cache_size = 1; r->range = 0xFFFFFFFFu; r->cache = 0;
    r->n = 0; r->shifts = 0; r->last_shift = 0;
}

static void rc_put(rcenc *r, uint8_t b)
{
    if (r->n == r->cap) {
        size_t c = r->cap ? r->cap * 2 : (1u << 17);
        uint8_t *q = (uint8_t *)realloc(r->out, c);
        if (!q) { r->oom = 1; r->n = 0; }
        else { r->out = q; r->cap = c; }
    }
    r->out[r->n++] = b;
}

static void rc_shift(rcenc *r)
{
    if ((uint32_t)r->low < 0xFF000000u || (r->low >> 32) != 0) {
        uint8_t t = r->cache;
        do { rc_put(r, (uint8_t)(t + (uint8_t)(r->low >> 32))); t = 0xFF; } while (--r->cache_size != 0);
        r->cache = (uint8_t)(r->low >> 24);
    }
    r->cache_size++;
    r->low = (r->low & 0x00FFFFFFu) << 8;
    r->shifts++;
}

static inline void rc_bit(rcenc *r, prob *p, uint32_t bit)
{
    const uint32_t v = *p, bound = (r->range >> 11) * v;
    if (!bit) { r->range = bound; *p = (prob)(v + ((2048u - v) >> 5)); }
    else { r->low += bound; r->range -= bound; *p = (prob)(v - (v >> 5)); }
    if (r->range < TOP) { r->range <<= 8; rc_shift(r); r->last_shift = 1; }
    else r->last_shift = 0;
}

static void rc_direct(rcenc *r, uint32_t v, unsigned nbits)
{
    do {
        r->range >>= 1;
        r->low += r->range & (0u - ((v >> --nbits) & 1));
        if (r->range < TOP) { r->range <<= 8; rc_shift(r); r->last_shift = 1; }
        else r->last_shift = 0;
    } while (nbits);
}

static void rc_flush(rcenc *r) { for (int i = 0; i < 5; ++i) rc_shift(r); }

static void rc_tree(rcenc *r, prob *probs, unsigned nbits, uint32_t sym)
{
    uint32_t m = 1;
    while (nbits) {
        const uint32_t b = (sym >> --nbits) & 1;
        rc_bit(r, probs + m, b);
        m = (m << 1) | b;
    }
}

static void rc_tree_rev(rcenc *r, prob *probs, unsigned nbits, uint32_t sym)
{
    uint32_t m = 1;
    while (nbits--) {
        const uint32_t b = sym & 1;
        sym >>= 1;
        rc_bit(r, probs + m, b);
        m = (m << 1) | b;
    }
}

static inline uint32_t tree_price(const ptable PT, const prob *probs, unsigned nbits, uint32_t sym)
{
    uint32_t price = 0;
    sym |= 1u << nbits;
    while (sym != 1) { price += PRICE(probs[sym >> 1], sym & 1); sym >>= 1; }
    return price;
}

static inline uint32_t tree_rev_price(const ptable PT, const prob *probs, unsigned nbits, uint32_t sym)
{
    uint32_t price = 0, m = 1;
    while (nbits--) {
        const uint32_t b = sym & 1;
        sym >>= 1;
        price += PRICE(probs[m], b);
        m = (m << 1) | b;
    }
    return price;
}

/* ---- the model ----------------------------------------------------------------------------------------------------- */

typedef struct lenenc {
    prob choice, choice2, low[16][8], mid[16][8], high[256];
    uint32_t prices[16][272];
    uint32_t counters[16];
    uint32_t table_size;
    uint32_t refresh;                /* codings between a position state's refreshes: 0 the table's size (SDK4MAX: fast bytes) */
} lenenc;

typedef struct model {
    prob is_match[NUM_STATES][16], is_rep[NUM_STATES], is_rep0[NUM_STATES], is_rep1[NUM_STATES], is_rep2[NUM_STATES];
    prob is_rep0_long[NUM_STATES][16];
    prob slot[4][64], special[FULL_DIST - DIST_MODEL_END], align[ALIGN_SIZE];
    lenenc len, replen;
    uint32_t state, reps[NUM_REPS];
} model;

static void len_encode(rcenc *r, lenenc *L, uint32_t sym, uint32_t ps)
{
    if (sym < 8) { rc_bit(r, &L->choice, 0); rc_tree(r, L->low[ps], 3, sym); }
    else {
        rc_bit(r, &L->choice, 1);
        if (sym < 16) { rc_bit(r, &L->choice2, 0); rc_tree(r, L->mid[ps], 3, sym - 8); }
        else { rc_bit(r, &L->choice2, 1); rc_tree(r, L->high, 8, sym - 16); }
    }
}

/* the length prices of position state ps, from the given probabilities (L's own, or a copy of them) */
static void len_prices_of(const ptable PT, lenenc *L, prob choice, prob choice2, const prob *low, const prob *mid, const prob *high, uint32_t ps)
{
    const uint32_t a0 = PRICE0(choice), a1 = PRICE1(choice);
    const uint32_t b0 = a1 + PRICE0(choice2), b1 = a1 + PRICE1(choice2);
    uint32_t *pr = L->prices[ps];
    const uint32_t n = L->table_size;
    uint32_t i = 0;
    for (; i < 8 && i < n; ++i) pr[i] = a0 + tree_price(PT, low, 3, i);
    for (; i < 16 && i < n; ++i) pr[i] = b0 + tree_price(PT, mid, 3, i - 8);
    for (; i < n; ++i) pr[i] = b1 + tree_price(PT, high, 8, i - 16);
    L->counters[ps] = L->refresh ? L->refresh : n;
}

static void len_prices(const ptable PT, lenenc *L, uint32_t ps) { len_prices_of(PT, L, L->choice, L->choice2, L->low[ps], L->mid[ps], L->high, ps); }

static void fill_probs(prob *p, size_t n) { for (size_t i = 0; i < n; ++i) p[i] = PROB_INIT; }

static void len_reset(lenenc *L)
{
    L->choice = L->choice2 = PROB_INIT;
    fill_probs(&L->low[0][0], 16 * 8);
    fill_probs(&L->mid[0][0], 16 * 8);
    fill_probs(L->high, 256);
}

/* ---- the encoder's state ------------------------------------------------------------------------------------------- */

typedef struct opt {
    uint32_t price, state;
    int prev1_lit, prev2;
    uint32_t pos_prev2, back_prev2, pos_prev, back_prev;
    uint32_t backs[NUM_REPS];
} opt;

enum { WIN_PULL = 0, WIN_DIRECT = 1, WIN_PUSH = 2 };

#define MT_HASH_BLOCK 8192u          /* the two-thread finder's blocks: hash heads, and matches */
#define MT_BT_BLOCK 16384u
#define MT_HASH_BUFS (MT_HASH_BLOCK * 8)
#define MT_BT_BUFS (MT_BT_BLOCK * 64)

typedef struct lze lze;
struct lze {
    int flavor;
    uint32_t lc, lp, pb, nice, fast, dict, dist_table_size;
    int mfkind, mt, hash_bytes;
    /* the model */
    model m;
    prob *lit;
    model saved;                     /* (SDK LZMA2: the model before a sub-block, back when it goes out as copies) */
    prob *saved_lit;
    uint32_t slot_prices[4][64], dist_prices[4][FULL_DIST], align_prices[ALIGN_SIZE];
    uint32_t match_price_count, align_price_count;
    ptable pt;                       /* the bit prices (price_table: the price model's) */
    uint32_t pshift;                 /* a direct bit's price: 1 << pshift */
    /* the parser */
    opt opts[OPTS];
    uint32_t opt_end, opt_cur;
    uint32_t matches[MATCH_MAX * 2 + 3];
    uint32_t npairs, longest, num_avail, ahead;
    /* coding */
    rcenc rc;
    uint64_t now;                    /* positions coded */
    /* the window: the finder reads its input into it (the SDK's way), or is handed it */
    uint8_t *wbuf;
    size_t wsize;
    int wmode, wown, eof, rerr;
    uint8_t *wp;                     /* the finder's position (the two-thread finder's: its hash stage's) */
    uint32_t avail;                  /* the bytes in from wp on */
    uint32_t keep_before, keep_after;
    Lzma2StepRead read;
    void *rarg;
    uint64_t rsize, rat;
    /* the single-thread finder (and the hash stage's tables) */
    uint32_t pos, cyc_pos, cyc_size, cut;
    uint32_t *hash, *son, hash_mask, hash_count, son_count, fixed;
    /* the two-thread finder: its binary-tree stage and the encoder's side */
    uint32_t *heads, hb_pos, hb_lim, hash_num_avail;
    uint32_t bt_pos, bt_cyc_pos;
    uint8_t *bt_p;
    uint32_t *btbuf, bb_pos, bb_lim, bt_num_avail;
    uint32_t lz_pos;
    uint8_t *ep;
    int big_hash;
    const uint32_t *mix;             /* the hash functions' mixing table: CRC_TABLE, or ZERO_MIX (SDK920Z) */
    uint32_t h3_mask;                /* the 3-byte hash's mask: 16 bits (SDK4MAX: 18) */
    int max_mode;                    /* the max mode (a=2): 1 the LZMA SDK 4.x's (SDK4MAX), 2 7-Zip 2.30's (7Z230MAX) */
    int h2_lone;                     /* (arc-misc4, SDK443) the BT4 finder's 2-byte head alone is not measured on (as max_mode) */
    uint32_t (*f_avail)(lze *);
    uint32_t (*f_find)(lze *, uint32_t *);
    void (*f_skip)(lze *, uint32_t);
};

static inline const uint8_t *mf_cur(const lze *e) { return e->mt ? e->ep : e->wp; }

/* ---- the window ------------------------------------------------------------------------------------------------------ */

/* SDK: reads into the room after the bytes in, until more than keep_after are in (or the input ends) */
static void win_read(lze *e)
{
    if (e->eof || e->rerr) return;
    for (;;) {
        uint8_t *dest = e->wp + e->avail;
        const size_t size = (size_t)(e->wbuf + e->wsize - dest);
        if (!size) return;
        size_t want = size;
        if ((uint64_t)want > e->rsize - e->rat) want = (size_t)(e->rsize - e->rat);
        const size_t got = want ? e->read(e->rarg, e->rat, dest, want) : 0;
        if (got != want) { e->rerr = 1; return; }
        if (!got) { e->eof = 1; return; }
        e->rat += got;
        e->avail += (uint32_t)got;
        if (e->avail > e->keep_after) return;
    }
}

static int win_need_move(const lze *e) { return e->wmode != WIN_DIRECT && (size_t)(e->wbuf + e->wsize - e->wp) <= e->keep_after; }

/* the bytes kept behind the finder and every byte in moved to the buffer's start */
static void win_move(lze *e)
{
    uint8_t *from = e->wp - e->keep_before;
    const ptrdiff_t delta = from - e->wbuf;
    memmove(e->wbuf, from, (size_t)e->avail + e->keep_before);
    e->wp -= delta;
    if (e->mt) { e->bt_p -= delta; e->ep -= delta; }
}

/* positions are 32-bit, as the references count them; long inputs take the oldest away (what they then reach is out of
 * the window either way) */
static void normalize(uint32_t sub, uint32_t *v, size_t n)
{
    for (size_t i = 0; i < n; ++i) v[i] = v[i] <= sub ? 0 : v[i] - sub;
}

/* ---- the single-thread match finder (SDK LzFind; liblzma's finders decide alike) --------------------------------------- */

static void st_advance(lze *e)
{
    if (++e->cyc_pos == e->cyc_size) e->cyc_pos = 0;
    e->wp++;
    e->avail--;
    if (++e->pos == 0xFFFFFFFFu) {
        const uint32_t sub = (e->pos - e->dict - 1) & ~(uint32_t)1023;
        normalize(sub, e->hash, e->hash_count);
        normalize(sub, e->son, e->son_count);
        e->pos -= sub;
    }
    if (e->wmode == WIN_PULL && !e->eof && e->avail == e->keep_after) {
        if (win_need_move(e)) win_move(e);
        win_read(e);
    }
}

static uint32_t st_avail(lze *e) { return e->avail; }

/* a hash chain from cur_match: matches longer than best, at most cut links */
static uint32_t *hc_walk(uint32_t len_limit, uint32_t cur_match, uint32_t pos, const uint8_t *cur, uint32_t *son,
                         uint32_t cyc_pos, uint32_t cyc_size, uint32_t cut, uint32_t *d, uint32_t best)
{
    son[cyc_pos] = cur_match;
    for (;;) {
        const uint32_t delta = pos - cur_match;
        if (cut-- == 0 || delta >= cyc_size) return d;
        const uint8_t *pb = cur - delta;
        cur_match = son[cyc_pos - delta + (delta > cyc_pos ? cyc_size : 0)];
        if (pb[best] == cur[best] && pb[0] == cur[0]) {
            const uint32_t len = match_len(pb, cur, 1, len_limit);
            if (best < len) {
                *d++ = best = len;
                *d++ = delta - 1;
                if (len == len_limit) return d;
            }
        }
    }
}

/* a binary tree from cur_match: matches longer than best (d NULL: none wanted), the tree re-rooted at the position */
static uint32_t *bt_walk(uint32_t len_limit, uint32_t cur_match, uint32_t pos, const uint8_t *cur, uint32_t *son,
                         uint32_t cyc_pos, uint32_t cyc_size, uint32_t cut, uint32_t *d, uint32_t best)
{
    uint32_t *p0 = son + (cyc_pos << 1) + 1, *p1 = son + (cyc_pos << 1);
    uint32_t len0 = 0, len1 = 0;
    for (;;) {
        const uint32_t delta = pos - cur_match;
        if (cut-- == 0 || delta >= cyc_size) { *p0 = *p1 = 0; return d; }
        uint32_t *pair = son + ((cyc_pos - delta + (delta > cyc_pos ? cyc_size : 0)) << 1);
        const uint8_t *pb = cur - delta;
        uint32_t len = len0 < len1 ? len0 : len1;
        if (pb[len] == cur[len]) {
            len = match_len(pb, cur, len + 1, len_limit);
            if (d) {
                if (best < len) {
                    *d++ = best = len;
                    *d++ = delta - 1;
                    if (len == len_limit) { *p1 = pair[0]; *p0 = pair[1]; return d; }
                }
            } else if (len == len_limit) { *p1 = pair[0]; *p0 = pair[1]; return d; }
        }
        if (pb[len] < cur[len]) { *p1 = cur_match; p1 = pair + 1; cur_match = *p1; len1 = len; }
        else { *p0 = cur_match; p0 = pair; cur_match = *p0; len0 = len; }
    }
}

/* the 2-, 3- and main hashes of cur */
#define HASH3(cur, h2, hv, mask) { const uint32_t t_ = e->mix[(cur)[0]] ^ (cur)[1]; h2 = t_ & 1023; hv = (t_ ^ ((uint32_t)(cur)[2] << 8)) & (mask); }
#define HASH4(cur, h2, h3, hv, mask) { const uint32_t t_ = e->mix[(cur)[0]] ^ (cur)[1]; h2 = t_ & 1023; \
    h3 = (t_ ^ ((uint32_t)(cur)[2] << 8)) & e->h3_mask; hv = (t_ ^ ((uint32_t)(cur)[2] << 8) ^ (e->mix[(cur)[3]] << 5)) & (mask); }
#define FIX3 1024u
#define FIX4 (1024u + e->h3_mask + 1u)

/* the length limit (the fast bytes, or the bytes in when fewer); below min_len the position is passed over unhashed */
#define LIMIT_OR(min_len, ret) uint32_t len_limit = e->avail < e->nice ? e->avail : e->nice; \
    if (len_limit < (min_len)) { st_advance(e); ret; }

static uint32_t st_find_bt4(lze *e, uint32_t *d)
{
    LIMIT_OR(4, return 0)
    const uint8_t *cur = e->wp;
    uint32_t h2, h3, hv;
    HASH4(cur, h2, h3, hv, e->hash_mask);
    uint32_t *H = e->hash;
    uint32_t delta2 = e->pos - H[h2];
    const uint32_t delta3 = e->pos - H[FIX3 + h3], cur_match = H[FIX4 + hv];
    H[h2] = H[FIX3 + h3] = H[FIX4 + hv] = e->pos;
    uint32_t best = 1, off = 0;
    if (delta2 < e->cyc_size && *(cur - delta2) == *cur) { d[0] = best = 2; d[1] = delta2 - 1; off = 2; }
    if (delta2 != delta3 && delta3 < e->cyc_size && *(cur - delta3) == *cur) { best = 3; d[off + 1] = delta3 - 1; off += 2; delta2 = delta3; }
    /* (SDK4MAX, SDK443) the 2-byte head alone gives a match of 2 and is not measured on: only the 3-byte head gives 3 */
    const int h2_only = (e->max_mode || e->h2_lone) && best == 2 && !(delta3 < e->cyc_size && *(cur - delta3) == *cur);
    if (off && !h2_only) {
        best = match_len(cur - delta2, cur, best, len_limit);
        d[off - 2] = best;
        if (best == len_limit) {
            bt_walk(len_limit, cur_match, e->pos, cur, e->son, e->cyc_pos, e->cyc_size, e->cut, NULL, 0);
            st_advance(e);
            return off;
        }
    }
    if (best < 3) best = 3;
    off = (uint32_t)(bt_walk(len_limit, cur_match, e->pos, cur, e->son, e->cyc_pos, e->cyc_size, e->cut, d + off, best) - d);
    st_advance(e);
    return off;
}

static uint32_t st_find_hc4(lze *e, uint32_t *d)
{
    LIMIT_OR(4, return 0)
    const uint8_t *cur = e->wp;
    uint32_t h2, h3, hv;
    HASH4(cur, h2, h3, hv, e->hash_mask);
    uint32_t *H = e->hash;
    uint32_t delta2 = e->pos - H[h2];
    const uint32_t delta3 = e->pos - H[FIX3 + h3], cur_match = H[FIX4 + hv];
    H[h2] = H[FIX3 + h3] = H[FIX4 + hv] = e->pos;
    uint32_t best = 1, off = 0;
    if (delta2 < e->cyc_size && *(cur - delta2) == *cur) { d[0] = best = 2; d[1] = delta2 - 1; off = 2; }
    if (delta2 != delta3 && delta3 < e->cyc_size && *(cur - delta3) == *cur) { best = 3; d[off + 1] = delta3 - 1; off += 2; delta2 = delta3; }
    if (off) {
        best = match_len(cur - delta2, cur, best, len_limit);
        d[off - 2] = best;
        if (best == len_limit) { e->son[e->cyc_pos] = cur_match; st_advance(e); return off; }
    }
    if (best < 3) best = 3;
    off = (uint32_t)(hc_walk(len_limit, cur_match, e->pos, cur, e->son, e->cyc_pos, e->cyc_size, e->cut, d + off, best) - d);
    st_advance(e);
    return off;
}

static uint32_t st_find_bt3(lze *e, uint32_t *d)
{
    LIMIT_OR(3, return 0)
    const uint8_t *cur = e->wp;
    uint32_t h2, hv;
    HASH3(cur, h2, hv, e->hash_mask);
    uint32_t *H = e->hash;
    const uint32_t delta2 = e->pos - H[h2], cur_match = H[FIX3 + hv];
    H[h2] = H[FIX3 + hv] = e->pos;
    uint32_t best = 2, off = 0;
    if (delta2 < e->cyc_size && *(cur - delta2) == *cur) {
        best = match_len(cur - delta2, cur, best, len_limit);
        d[0] = best; d[1] = delta2 - 1; off = 2;
        if (best == len_limit) {
            bt_walk(len_limit, cur_match, e->pos, cur, e->son, e->cyc_pos, e->cyc_size, e->cut, NULL, 0);
            st_advance(e);
            return off;
        }
    }
    off = (uint32_t)(bt_walk(len_limit, cur_match, e->pos, cur, e->son, e->cyc_pos, e->cyc_size, e->cut, d + off, best) - d);
    st_advance(e);
    return off;
}

static uint32_t st_find_hc3(lze *e, uint32_t *d)
{
    LIMIT_OR(3, return 0)
    const uint8_t *cur = e->wp;
    uint32_t h2, hv;
    HASH3(cur, h2, hv, e->hash_mask);
    uint32_t *H = e->hash;
    const uint32_t delta2 = e->pos - H[h2], cur_match = H[FIX3 + hv];
    H[h2] = H[FIX3 + hv] = e->pos;
    uint32_t best = 2, off = 0;
    if (delta2 < e->cyc_size && *(cur - delta2) == *cur) {
        best = match_len(cur - delta2, cur, best, len_limit);
        d[0] = best; d[1] = delta2 - 1; off = 2;
        if (best == len_limit) { e->son[e->cyc_pos] = cur_match; st_advance(e); return off; }
    }
    off = (uint32_t)(hc_walk(len_limit, cur_match, e->pos, cur, e->son, e->cyc_pos, e->cyc_size, e->cut, d + off, best) - d);
    st_advance(e);
    return off;
}

static uint32_t st_find_bt2(lze *e, uint32_t *d)
{
    LIMIT_OR(2, return 0)
    const uint8_t *cur = e->wp;
    const uint32_t hv = cur[0] | (uint32_t)cur[1] << 8;
    const uint32_t cur_match = e->hash[hv];
    e->hash[hv] = e->pos;
    const uint32_t off = (uint32_t)(bt_walk(len_limit, cur_match, e->pos, cur, e->son, e->cyc_pos, e->cyc_size, e->cut, d, 1) - d);
    st_advance(e);
    return off;
}

static void st_skip_bt4(lze *e, uint32_t n)
{
    do {
        LIMIT_OR(4, continue)
        const uint8_t *cur = e->wp;
        uint32_t h2, h3, hv;
        HASH4(cur, h2, h3, hv, e->hash_mask);
        const uint32_t cur_match = e->hash[FIX4 + hv];
        e->hash[h2] = e->hash[FIX3 + h3] = e->hash[FIX4 + hv] = e->pos;
        bt_walk(len_limit, cur_match, e->pos, cur, e->son, e->cyc_pos, e->cyc_size, e->cut, NULL, 0);
        st_advance(e);
    } while (--n);
}

static void st_skip_hc4(lze *e, uint32_t n)
{
    do {
        LIMIT_OR(4, continue)
        (void)len_limit;
        const uint8_t *cur = e->wp;
        uint32_t h2, h3, hv;
        HASH4(cur, h2, h3, hv, e->hash_mask);
        const uint32_t cur_match = e->hash[FIX4 + hv];
        e->hash[h2] = e->hash[FIX3 + h3] = e->hash[FIX4 + hv] = e->pos;
        e->son[e->cyc_pos] = cur_match;
        st_advance(e);
    } while (--n);
}

static void st_skip_bt3(lze *e, uint32_t n)
{
    do {
        LIMIT_OR(3, continue)
        const uint8_t *cur = e->wp;
        uint32_t h2, hv;
        HASH3(cur, h2, hv, e->hash_mask);
        const uint32_t cur_match = e->hash[FIX3 + hv];
        e->hash[h2] = e->hash[FIX3 + hv] = e->pos;
        bt_walk(len_limit, cur_match, e->pos, cur, e->son, e->cyc_pos, e->cyc_size, e->cut, NULL, 0);
        st_advance(e);
    } while (--n);
}

static void st_skip_hc3(lze *e, uint32_t n)
{
    do {
        LIMIT_OR(3, continue)
        (void)len_limit;
        const uint8_t *cur = e->wp;
        uint32_t h2, hv;
        HASH3(cur, h2, hv, e->hash_mask);
        const uint32_t cur_match = e->hash[FIX3 + hv];
        e->hash[h2] = e->hash[FIX3 + hv] = e->pos;
        e->son[e->cyc_pos] = cur_match;
        st_advance(e);
    } while (--n);
}

static void st_skip_bt2(lze *e, uint32_t n)
{
    do {
        LIMIT_OR(2, continue)
        const uint8_t *cur = e->wp;
        const uint32_t hv = cur[0] | (uint32_t)cur[1] << 8;
        const uint32_t cur_match = e->hash[hv];
        e->hash[hv] = e->pos;
        bt_walk(len_limit, cur_match, e->pos, cur, e->son, e->cyc_pos, e->cyc_size, e->cut, NULL, 0);
        st_advance(e);
    } while (--n);
}

/* ---- the SDK's two-thread match finder, its stages in turn --------------------------------------------------------- *
 * A HASH stage reads the input into the window and makes blocks of up to 8190 hash heads (as distances back) from the
 * main hash, each block headed by how many bytes it saw in; a BINARY-TREE stage turns heads into blocks of matches
 * (each position: a count, then pairs; lengths from the hash bytes on), capped by the bytes its hash block saw; the
 * ENCODER's side reads those, and puts its own 2- and 3-byte hash matches (no longer than 3, nearer than the tree's
 * first) in front. A stage makes its next block when the one after it asks. */

static void mt_hash_block(lze *e)
{
    while (win_need_move(e)) win_move(e);
    if (!e->eof && e->keep_after >= e->avail) win_read(e);
    if (e->pos > 0xFFFFFFFFu - MT_HASH_BLOCK) {
        const uint32_t sub = e->pos - e->dict - 1;
        e->pos -= sub;
        normalize(sub, e->hash + e->fixed, (size_t)e->hash_mask + 1);
    }
    uint32_t *heads = e->heads, num = e->avail;
    heads[0] = 2;
    heads[1] = num;
    if (num >= (uint32_t)e->hash_bytes) {
        num = num - (uint32_t)e->hash_bytes + 1;
        if (num > MT_HASH_BLOCK - 2) num = MT_HASH_BLOCK - 2;
        uint32_t *H = e->hash + e->fixed, pos = e->pos, *o = heads + 2;
        const uint8_t *p = e->wp;
        const uint32_t mask = e->hash_mask;
        for (uint32_t i = 0; i < num; ++i, ++p) {
            uint32_t v;
            if (e->hash_bytes == 2) v = p[0] | (uint32_t)p[1] << 8;
            else if (e->hash_bytes == 3) v = (e->mix[p[0]] ^ p[1] ^ ((uint32_t)p[2] << 8)) & mask;
            else if (e->big_hash) v = (e->mix[p[0]] ^ p[1] ^ ((uint32_t)p[2] << 8) ^ ((uint32_t)p[3] << 16)) & mask;
            else v = (e->mix[p[0]] ^ p[1] ^ ((uint32_t)p[2] << 8) ^ (e->mix[p[3]] << 5)) & mask;
            *o++ = pos - H[v];
            H[v] = pos++;
        }
        heads[0] += num;
    }
    e->pos += num;
    e->wp += num;
    e->avail -= num;
}

static void mt_bt_block(lze *e)
{
    uint32_t *d = e->btbuf;
    uint32_t processed = 0, cur = 2;
    const uint32_t limit = MT_BT_BLOCK - e->nice * 2;
    d[1] = e->hash_num_avail;
    while (cur < limit) {
        if (e->hb_pos == e->hb_lim) {
            mt_hash_block(e);
            e->hb_lim = e->heads[0];
            e->hash_num_avail = e->heads[1];
            e->hb_pos = 2;
            d[1] = processed + e->hash_num_avail;
            if (e->hash_num_avail >= (uint32_t)e->hash_bytes) continue;
            for (; e->hash_num_avail; e->hash_num_avail--) d[cur++] = 0;
            break;
        }
        uint32_t size = e->hb_lim - e->hb_pos;
        uint32_t len_limit = e->nice;
        if (len_limit >= e->hash_num_avail) len_limit = e->hash_num_avail;
        uint32_t s2 = e->hash_num_avail - len_limit + 1;
        if (s2 < size) size = s2;
        s2 = e->cyc_size - e->bt_cyc_pos;
        if (s2 < size) size = s2;
        uint32_t pos = e->bt_pos, cp = e->bt_cyc_pos;
        while (cur < limit && size-- != 0) {
            uint32_t *start = d + cur;
            const uint32_t num = (uint32_t)(bt_walk(len_limit, pos - e->heads[e->hb_pos++], pos, e->bt_p, e->son, cp, e->cyc_size,
                                                    e->cut, start + 1, (uint32_t)e->hash_bytes - 1) - start);
            *start = num - 1;
            cur += num;
            cp++; pos++; e->bt_p++;
        }
        processed += pos - e->bt_pos;
        e->hash_num_avail -= pos - e->bt_pos;
        e->bt_pos = pos;
        if (cp == e->cyc_size) cp = 0;
        e->bt_cyc_pos = cp;
    }
    d[0] = cur;
    if (e->bt_pos > 0xFFFFFFFFu - MT_BT_BLOCK) {
        const uint32_t sub = e->bt_pos - e->cyc_size;
        normalize(sub, e->son, (size_t)e->cyc_size * 2);
        e->bt_pos -= sub;
    }
}

static void mt_next(lze *e)
{
    mt_bt_block(e);
    e->bb_lim = e->btbuf[0];
    e->bb_pos = 2;
    e->bt_num_avail = e->btbuf[1];
    if (e->lz_pos >= 0xFFFFFFFFu - MT_BT_BLOCK) {
        normalize(e->lz_pos - e->dict - 1, e->hash, e->fixed);
        e->lz_pos = e->dict + 1;
    }
}

static uint32_t mt_avail(lze *e)
{
    if (e->bb_pos == e->bb_lim) mt_next(e);
    return e->bt_num_avail;
}

/* the encoder's own hashes: a 2-byte match (3 when byte 2 agrees too, and then nothing else), a 3-byte one */
static uint32_t *mt_mix(lze *e, uint32_t min_pos, uint32_t *d)
{
    const uint8_t *cur = e->ep;
    const uint32_t lz = e->lz_pos, t = e->mix[cur[0]] ^ cur[1], h2 = t & 1023;
    uint32_t *H = e->hash;
    const uint32_t m2 = H[h2];
    if (e->hash_bytes == 3) {
        H[h2] = lz;
        if (m2 >= min_pos && *(cur - (lz - m2)) == cur[0]) { *d++ = 2; *d++ = lz - m2 - 1; }
        return d;
    }
    const uint32_t h3 = (t ^ ((uint32_t)cur[2] << 8)) & 0xFFFF, m3 = H[FIX3 + h3];
    H[h2] = H[FIX3 + h3] = lz;
    if (m2 >= min_pos && *(cur - (lz - m2)) == cur[0]) {
        d[1] = lz - m2 - 1;
        if (*(cur - (lz - m2) + 2) == cur[2]) { d[0] = 3; return d + 2; }
        d[0] = 2;
        d += 2;
    }
    if (m3 >= min_pos && *(cur - (lz - m3)) == cur[0]) { *d++ = 3; *d++ = lz - m3 - 1; }
    return d;
}

static uint32_t mt_find(lze *e, uint32_t *d)
{
    const uint32_t *b = e->btbuf + e->bb_pos;
    uint32_t len = *b++;
    e->bb_pos += 1 + len;
    if (e->hash_bytes == 2) {
        e->bt_num_avail--;
        for (uint32_t i = 0; i < len; ++i) d[i] = b[i];
    } else if (len == 0) {
        if (e->bt_num_avail-- >= 4) len = (uint32_t)(mt_mix(e, e->lz_pos - e->dict, d) - d);
    } else {
        e->bt_num_avail--;
        uint32_t *d2 = mt_mix(e, e->lz_pos - b[1], d);
        for (uint32_t i = 0; i < len; ++i) *d2++ = b[i];
        len = (uint32_t)(d2 - d);
    }
    e->lz_pos++;
    e->ep++;
    return len;
}

static void mt_skip(lze *e, uint32_t n)
{
    do {
        if (e->bb_pos == e->bb_lim) mt_next(e);
        if (e->hash_bytes == 2) e->bt_num_avail--;
        else if (e->bt_num_avail-- >= (uint32_t)e->hash_bytes - 1) {
            const uint8_t *cur = e->ep;
            const uint32_t t = e->mix[cur[0]] ^ cur[1];
            e->hash[t & 1023] = e->lz_pos;
            if (e->hash_bytes == 4) e->hash[FIX3 + ((t ^ ((uint32_t)cur[2] << 8)) & 0xFFFF)] = e->lz_pos;
        }
        e->lz_pos++;
        e->ep++;
        e->bb_pos += e->btbuf[e->bb_pos] + 1;
    } while (--n);
}

/* ---- prices ---------------------------------------------------------------------------------------------------------- */

static void fill_align_prices(lze *e)
{
    for (uint32_t i = 0; i < ALIGN_SIZE; ++i) e->align_prices[i] = tree_rev_price(e->pt, e->m.align, ALIGN_BITS, i);
    e->align_price_count = 0;
}

static void fill_dist_prices(lze *e)
{
    uint32_t temp[FULL_DIST];
    for (uint32_t i = 4; i < FULL_DIST; ++i) {
        const uint32_t slot = dist_slot(i), fb = (slot >> 1) - 1, base = (2 | (slot & 1)) << fb;
        temp[i] = tree_rev_price(e->pt, e->m.special + base - slot - 1, fb, i - base);
    }
    for (uint32_t ls = 0; ls < 4; ++ls) {
        uint32_t *sp = e->slot_prices[ls];
        for (uint32_t s = 0; s < e->dist_table_size; ++s) sp[s] = tree_price(e->pt, e->m.slot[ls], 6, s);
        for (uint32_t s = DIST_MODEL_END; s < e->dist_table_size; ++s) sp[s] += ((s >> 1) - 1 - ALIGN_BITS) << e->pshift;
        uint32_t *dp = e->dist_prices[ls];
        for (uint32_t i = 0; i < 4; ++i) dp[i] = sp[i];
        for (uint32_t i = 4; i < FULL_DIST; ++i) dp[i] = sp[dist_slot(i)] + temp[i];
    }
    e->match_price_count = 0;
}

static inline uint32_t lit_price(const ptable PT, const prob *probs, uint32_t sym)
{
    uint32_t price = 0;
    sym |= 0x100;
    do { price += PRICE(probs[sym >> 8], (sym >> 7) & 1); sym <<= 1; } while (sym < 0x10000);
    return price;
}

static inline uint32_t lit_price_matched(const ptable PT, const prob *probs, uint32_t sym, uint32_t mb)
{
    uint32_t price = 0, offs = 0x100;
    sym |= 0x100;
    do {
        mb <<= 1;
        price += PRICE(probs[offs + (mb & offs) + (sym >> 8)], (sym >> 7) & 1);
        sym <<= 1;
        offs &= ~(mb ^ sym);
    } while (sym < 0x10000);
    return price;
}

static inline prob *lit_probs(const lze *e, uint32_t pos, uint32_t prev)
{
    return e->lit + (size_t)0x300 * ((((pos) & ((1u << e->lp) - 1)) << e->lc) + (prev >> (8 - e->lc)));
}

static inline uint32_t rep1_price(const lze *e, uint32_t state, uint32_t ps)
{
    const ptable *const PTP = &e->pt;
#define PT (*PTP)
    return PRICE0(e->m.is_rep0[state]) + PRICE0(e->m.is_rep0_long[state][ps]);
#undef PT
}

static inline uint32_t pure_rep_price(const lze *e, uint32_t idx, uint32_t state, uint32_t ps)
{
    const ptable *const PTP = &e->pt;
#define PT (*PTP)
    uint32_t price;
    if (idx == 0) { price = PRICE0(e->m.is_rep0[state]); price += PRICE1(e->m.is_rep0_long[state][ps]); }
    else {
        price = PRICE1(e->m.is_rep0[state]);
        if (idx == 1) price += PRICE0(e->m.is_rep1[state]);
        else { price += PRICE1(e->m.is_rep1[state]); price += PRICE(e->m.is_rep2[state], idx - 2); }
    }
    return price;
#undef PT
}

static inline uint32_t rep_price(const lze *e, uint32_t idx, uint32_t len, uint32_t state, uint32_t ps)
{
    return e->m.replen.prices[ps][len - MATCH_MIN] + pure_rep_price(e, idx, state, ps);
}

/* every price table afresh (SDK: at the start and at every LZMA2 sub-block) */
static void init_prices(lze *e)
{
    if (!e->fast) { fill_dist_prices(e); fill_align_prices(e); }
    e->m.len.table_size = e->m.replen.table_size = e->nice + 1 - MATCH_MIN;
    for (uint32_t ps = 0; ps < (1u << e->pb); ++ps) { len_prices(e->pt, &e->m.len, ps); len_prices(e->pt, &e->m.replen, ps); }
}

/* the model, state and reps reset (and the parser's buffered results dropped) */
static void model_reset(lze *e)
{
    model *m = &e->m;
    m->state = 0;
    for (int i = 0; i < NUM_REPS; ++i) m->reps[i] = 0;
    fill_probs(&m->is_match[0][0], NUM_STATES * 16);
    fill_probs(&m->is_rep0_long[0][0], NUM_STATES * 16);
    fill_probs(m->is_rep, NUM_STATES); fill_probs(m->is_rep0, NUM_STATES); fill_probs(m->is_rep1, NUM_STATES); fill_probs(m->is_rep2, NUM_STATES);
    fill_probs(e->lit, (size_t)0x300 << (e->lc + e->lp));
    fill_probs(&m->slot[0][0], 4 * 64);
    fill_probs(m->special, FULL_DIST - DIST_MODEL_END);
    len_reset(&m->len);
    len_reset(&m->replen);
    fill_probs(m->align, ALIGN_SIZE);
    e->opt_end = e->opt_cur = 0;
}

/* ---- the parsers (adapted from the LZMA SDK 9.20's LzmaEnc.c, public domain; liblzma 5.4.5 decides alike) ----------- */

/* the matches at the finder's position; the longest measured on to 273 when it reaches the fast bytes */
static uint32_t read_matches(lze *e, uint32_t *npairs)
{
    uint32_t len = 0;
    e->num_avail = e->f_avail(e);
    const uint32_t n = e->f_find(e, e->matches);
    if (n > 0) {
        len = e->matches[n - 2];
        if (len == e->nice) {
            const uint8_t *p = mf_cur(e) - 1, *q = p - e->matches[n - 1] - 1;
            uint32_t lim = e->num_avail < MATCH_MAX ? e->num_avail : MATCH_MAX;
            len = match_len(p, q, len, lim);
        }
    }
    e->ahead++;
    *npairs = n;
    return len;
}

static void move_pos(lze *e, uint32_t n)
{
    if (n) { e->ahead += n; e->f_skip(e, n); }
}

#define MAKE_LIT(o) ((o)->back_prev = 0xFFFFFFFFu, (o)->prev1_lit = 0)
#define MAKE_SHORTREP(o) ((o)->back_prev = 0, (o)->prev1_lit = 0)
#define IS_SHORTREP(o) ((o)->back_prev == 0)

static uint32_t backward(lze *e, uint32_t *back, uint32_t cur)
{
    opt *o = e->opts;
    uint32_t pos_mem = o[cur].pos_prev, back_mem = o[cur].back_prev;
    e->opt_end = cur;
    do {
        if (o[cur].prev1_lit) {
            MAKE_LIT(&o[pos_mem]);
            o[pos_mem].pos_prev = pos_mem - 1;
            if (o[cur].prev2) {
                o[pos_mem - 1].prev1_lit = 0;
                o[pos_mem - 1].pos_prev = o[cur].pos_prev2;
                o[pos_mem - 1].back_prev = o[cur].back_prev2;
            }
        }
        const uint32_t pos_prev = pos_mem, back_cur = back_mem;
        back_mem = o[pos_prev].back_prev;
        pos_mem = o[pos_prev].pos_prev;
        o[pos_prev].back_prev = back_cur;
        o[pos_prev].pos_prev = cur;
        cur = pos_prev;
    } while (cur != 0);
    *back = o[0].back_prev;
    e->opt_cur = o[0].pos_prev;
    return e->opt_cur;
}

static inline uint32_t dist_len_price(const lze *e, uint32_t dist, uint32_t len, uint32_t ps)
{
    const uint32_t ls = LEN_TO_DIST_STATE(len);
    uint32_t price = e->m.len.prices[ps][len - MATCH_MIN];
    if (dist < FULL_DIST) price += e->dist_prices[ls][dist];
    else price += e->align_prices[dist & (ALIGN_SIZE - 1)] + e->slot_prices[ls][dist_slot(dist)];
    return price;
}

/* the normal (optimal) parser: the next symbol's length, *back its rep index (< 4), distance + 4, or ~0 a literal */
static uint32_t optimum(lze *e, uint32_t position, uint32_t *back)
{
    const ptable *const PTP = &e->pt;
#define PT (*PTP)
    opt *const o = e->opts;
    if (e->opt_end != e->opt_cur) {
        const opt *c = &o[e->opt_cur];
        const uint32_t len = c->pos_prev - e->opt_cur;
        *back = c->back_prev;
        e->opt_cur = c->pos_prev;
        return len;
    }
    e->opt_cur = e->opt_end = 0;
    uint32_t main_len, npairs;
    if (e->ahead == 0) main_len = read_matches(e, &npairs);
    else { main_len = e->longest; npairs = e->npairs; }

    uint32_t avail = e->num_avail;
    if (avail < 2) { *back = 0xFFFFFFFFu; return 1; }
    if (avail > MATCH_MAX) avail = MATCH_MAX;

    const uint8_t *data = mf_cur(e) - 1;
    uint32_t reps[NUM_REPS], rep_lens[NUM_REPS], rep_max = 0;
    for (uint32_t i = 0; i < NUM_REPS; ++i) {
        reps[i] = e->m.reps[i];
        const uint8_t *d2 = data - (reps[i] + 1);
        if (data[0] != d2[0] || data[1] != d2[1]) { rep_lens[i] = 0; continue; }
        const uint32_t lt = match_len(data, d2, 2, avail);
        rep_lens[i] = lt;
        if (lt > rep_lens[rep_max]) rep_max = i;
    }
    if (rep_lens[rep_max] >= e->nice) {
        *back = rep_max;
        const uint32_t len = rep_lens[rep_max];
        move_pos(e, len - 1);
        return len;
    }
    uint32_t *const matches = e->matches;
    if (main_len >= e->nice) {
        *back = matches[npairs - 1] + NUM_REPS;
        move_pos(e, main_len - 1);
        return main_len;
    }
    uint8_t cur_byte = *data, match_byte = *(data - (reps[0] + 1));
    if (main_len < 2 && cur_byte != match_byte && rep_lens[rep_max] < 2) { *back = 0xFFFFFFFFu; return 1; }

    const uint32_t st0 = e->m.state;
    o[0].state = st0;
    uint32_t ps = position & ((1u << e->pb) - 1);
    {
        const prob *lp = lit_probs(e, position, *(data - 1));
        o[1].price = PRICE0(e->m.is_match[st0][ps]) + (!IS_LIT_STATE(st0) ? lit_price_matched(e->pt, lp, cur_byte, match_byte) : lit_price(e->pt, lp, cur_byte));
    }
    MAKE_LIT(&o[1]);
    uint32_t match_price = PRICE1(e->m.is_match[st0][ps]);
    uint32_t rep_match_price = match_price + PRICE1(e->m.is_rep[st0]);
    if (match_byte == cur_byte) {
        const uint32_t sr = rep_match_price + rep1_price(e, st0, ps);
        if (sr < o[1].price) { o[1].price = sr; MAKE_SHORTREP(&o[1]); }
    }
    uint32_t len_end = main_len >= rep_lens[rep_max] ? main_len : rep_lens[rep_max];
    if (len_end < 2) { *back = o[1].back_prev; return 1; }
    o[1].pos_prev = 0;
    for (uint32_t i = 0; i < NUM_REPS; ++i) o[0].backs[i] = reps[i];
    uint32_t len = len_end;
    do o[len--].price = INFINITY_PRICE; while (len >= 2);

    for (uint32_t i = 0; i < NUM_REPS; ++i) {
        uint32_t rl = rep_lens[i];
        if (rl < 2) continue;
        const uint32_t price = rep_match_price + pure_rep_price(e, i, st0, ps);
        do {
            const uint32_t cl = price + e->m.replen.prices[ps][rl - 2];
            opt *x = &o[rl];
            if (cl < x->price) { x->price = cl; x->pos_prev = 0; x->back_prev = i; x->prev1_lit = 0; }
        } while (--rl >= 2);
    }
    uint32_t normal_price = match_price + PRICE0(e->m.is_rep[st0]);
    len = rep_lens[0] >= 2 ? rep_lens[0] + 1 : 2;
    if (len <= main_len) {
        uint32_t off = 0;
        while (len > matches[off]) off += 2;
        for (;; len++) {
            const uint32_t dist = matches[off + 1];
            const uint32_t cl = normal_price + dist_len_price(e, dist, len, ps);
            opt *x = &o[len];
            if (cl < x->price) { x->price = cl; x->pos_prev = 0; x->back_prev = dist + NUM_REPS; x->prev1_lit = 0; }
            if (len == matches[off]) { off += 2; if (off == npairs) break; }
        }
    }

    uint32_t cur = 0;
    for (;;) {
        cur++;
        if (cur == len_end) return backward(e, back, cur);
        uint32_t new_len = read_matches(e, &npairs);
        if (new_len >= e->nice) { e->npairs = npairs; e->longest = new_len; return backward(e, back, cur); }
        position++;
        opt *co = &o[cur];
        uint32_t pos_prev = co->pos_prev, state;
        if (co->prev1_lit) {
            pos_prev--;
            if (co->prev2) {
                state = o[co->pos_prev2].state;
                state = co->back_prev2 < NUM_REPS ? REP_NEXT[state] : MATCH_NEXT[state];
            } else state = o[pos_prev].state;
            state = LIT_NEXT[state];
        } else state = o[pos_prev].state;
        if (pos_prev == cur - 1) state = IS_SHORTREP(co) ? SHORTREP_NEXT[state] : LIT_NEXT[state];
        else {
            uint32_t pos;
            if (co->prev1_lit && co->prev2) { pos_prev = co->pos_prev2; pos = co->back_prev2; state = REP_NEXT[state]; }
            else { pos = co->back_prev; state = pos < NUM_REPS ? REP_NEXT[state] : MATCH_NEXT[state]; }
            const opt *po = &o[pos_prev];
            if (pos < NUM_REPS) {
                uint32_t i;
                reps[0] = po->backs[pos];
                for (i = 1; i <= pos; ++i) reps[i] = po->backs[i - 1];
                for (; i < NUM_REPS; ++i) reps[i] = po->backs[i];
            } else {
                reps[0] = pos - NUM_REPS;
                for (uint32_t i = 1; i < NUM_REPS; ++i) reps[i] = po->backs[i - 1];
            }
        }
        co->state = state;
        for (int i = 0; i < NUM_REPS; ++i) co->backs[i] = reps[i];
        const uint32_t cur_price = co->price;
        int next_is_char = 0;
        data = mf_cur(e) - 1;
        cur_byte = *data;
        match_byte = *(data - (reps[0] + 1));
        ps = position & ((1u << e->pb) - 1);
        uint32_t cur1_price = cur_price + PRICE0(e->m.is_match[state][ps]);
        {
            const prob *lp = lit_probs(e, position, *(data - 1));
            cur1_price += !IS_LIT_STATE(state) ? lit_price_matched(e->pt, lp, cur_byte, match_byte) : lit_price(e->pt, lp, cur_byte);
        }
        opt *no = &o[cur + 1];
        if (cur1_price < no->price) { no->price = cur1_price; no->pos_prev = cur; MAKE_LIT(no); next_is_char = 1; }
        match_price = cur_price + PRICE1(e->m.is_match[state][ps]);
        rep_match_price = match_price + PRICE1(e->m.is_rep[state]);
        if (match_byte == cur_byte && !(no->pos_prev < cur && no->back_prev == 0)) {
            const uint32_t sr = rep_match_price + rep1_price(e, state, ps);
            if (sr <= no->price) { no->price = sr; no->pos_prev = cur; MAKE_SHORTREP(no); next_is_char = 1; }
        }
        uint32_t avail_full = e->num_avail;
        if (OPTS - 1 - cur < avail_full) avail_full = OPTS - 1 - cur;
        if (avail_full < 2) continue;
        avail = avail_full <= e->nice ? avail_full : e->nice;
        if (!next_is_char && match_byte != cur_byte) {
            /* literal + rep0 */
            const uint8_t *d2 = data - (reps[0] + 1);
            uint32_t limit = e->nice + 1;
            if (limit > avail_full) limit = avail_full;
            const uint32_t t = match_len(data, d2, 1, limit);
            const uint32_t lt2 = t - 1;
            if (lt2 >= 2) {
                const uint32_t st2 = LIT_NEXT[state], psn = (position + 1) & ((1u << e->pb) - 1);
                const uint32_t nrp = cur1_price + PRICE1(e->m.is_match[st2][psn]) + PRICE1(e->m.is_rep[st2]);
                const uint32_t offset = cur + 1 + lt2;
                while (len_end < offset) o[++len_end].price = INFINITY_PRICE;
                const uint32_t cl = nrp + rep_price(e, 0, lt2, st2, psn);
                opt *x = &o[offset];
                if (cl < x->price) { x->price = cl; x->pos_prev = cur + 1; x->back_prev = 0; x->prev1_lit = 1; x->prev2 = 0; }
            }
        }
        uint32_t start_len = 2;
        for (uint32_t ri = 0; ri < NUM_REPS; ++ri) {
            const uint8_t *d2 = data - (reps[ri] + 1);
            if (data[0] != d2[0] || data[1] != d2[1]) continue;
            uint32_t lt = match_len(data, d2, 2, avail);
            while (len_end < cur + lt) o[++len_end].price = INFINITY_PRICE;
            const uint32_t lt_keep = lt;
            const uint32_t price = rep_match_price + pure_rep_price(e, ri, state, ps);
            do {
                const uint32_t cl = price + e->m.replen.prices[ps][lt - 2];
                opt *x = &o[cur + lt];
                if (cl < x->price) { x->price = cl; x->pos_prev = cur; x->back_prev = ri; x->prev1_lit = 0; }
            } while (--lt >= 2);
            lt = lt_keep;
            if (ri == 0) start_len = lt + 1;
            /* rep + literal + rep0 */
            uint32_t lt2 = lt + 1, limit = lt2 + e->nice;
            if (limit > avail_full) limit = avail_full;
            if (lt2 < limit) lt2 = match_len(data, d2, lt2, limit);
            lt2 -= lt + 1;
            if (lt2 >= 2) {
                uint32_t st2 = REP_NEXT[state], psn = (position + lt) & ((1u << e->pb) - 1);
                const uint32_t clc = price + e->m.replen.prices[ps][lt - 2] + PRICE0(e->m.is_match[st2][psn]) +
                                     lit_price_matched(e->pt, lit_probs(e, position + lt, data[lt - 1]), data[lt], d2[lt]);
                st2 = LIT_NEXT[st2];
                psn = (position + lt + 1) & ((1u << e->pb) - 1);
                const uint32_t nrp = clc + PRICE1(e->m.is_match[st2][psn]) + PRICE1(e->m.is_rep[st2]);
                const uint32_t offset = cur + lt + 1 + lt2;
                while (len_end < offset) o[++len_end].price = INFINITY_PRICE;
                const uint32_t cl = nrp + rep_price(e, 0, lt2, st2, psn);
                opt *x = &o[offset];
                if (cl < x->price) { x->price = cl; x->pos_prev = cur + lt + 1; x->back_prev = 0; x->prev1_lit = 1; x->prev2 = 1; x->pos_prev2 = cur; x->back_prev2 = ri; }
            }
        }
        if (new_len > avail) {
            new_len = avail;
            for (npairs = 0; new_len > matches[npairs]; npairs += 2) {}
            matches[npairs] = new_len;
            npairs += 2;
        }
        if (new_len >= start_len) {
            normal_price = match_price + PRICE0(e->m.is_rep[state]);
            while (len_end < cur + new_len) o[++len_end].price = INFINITY_PRICE;
            uint32_t off = 0;
            while (start_len > matches[off]) off += 2;
            uint32_t cur_back = matches[off + 1];
            for (uint32_t lt = start_len;; lt++) {
                uint32_t cl = normal_price + dist_len_price(e, cur_back, lt, ps);
                opt *x = &o[cur + lt];
                if (cl < x->price) { x->price = cl; x->pos_prev = cur; x->back_prev = cur_back + NUM_REPS; x->prev1_lit = 0; }
                if (lt == matches[off]) {
                    /* match + literal + rep0 */
                    const uint8_t *d2 = data - (cur_back + 1);
                    uint32_t lt2 = lt + 1, limit = lt2 + e->nice;
                    if (limit > avail_full) limit = avail_full;
                    if (lt2 < limit) lt2 = match_len(data, d2, lt2, limit);
                    lt2 -= lt + 1;
                    if (lt2 >= 2) {
                        uint32_t st2 = MATCH_NEXT[state], psn = (position + lt) & ((1u << e->pb) - 1);
                        const uint32_t clc = cl + PRICE0(e->m.is_match[st2][psn]) +
                                             lit_price_matched(e->pt, lit_probs(e, position + lt, data[lt - 1]), data[lt], d2[lt]);
                        st2 = LIT_NEXT[st2];
                        psn = (psn + 1) & ((1u << e->pb) - 1);
                        const uint32_t nrp = clc + PRICE1(e->m.is_match[st2][psn]) + PRICE1(e->m.is_rep[st2]);
                        const uint32_t offset = cur + lt + 1 + lt2;
                        while (len_end < offset) o[++len_end].price = INFINITY_PRICE;
                        cl = nrp + rep_price(e, 0, lt2, st2, psn);
                        x = &o[offset];
                        if (cl < x->price) { x->price = cl; x->pos_prev = cur + lt + 1; x->back_prev = 0; x->prev1_lit = 1; x->prev2 = 1; x->pos_prev2 = cur; x->back_prev2 = cur_back + NUM_REPS; }
                    }
                    off += 2;
                    if (off == npairs) break;
                    cur_back = matches[off + 1];
                }
            }
        }
    }
#undef PT
}

#define CHANGE_PAIR(small, big) (((big) >> 7) > (small))

/* the fast parser (SDK GetOptimumFast; liblzma's differs only in two comparisons, by flavour) */
static uint32_t optimum_fast(lze *e, uint32_t *back)
{
    uint32_t main_len, npairs;
    if (e->ahead == 0) main_len = read_matches(e, &npairs);
    else { main_len = e->longest; npairs = e->npairs; }
    uint32_t avail = e->num_avail;
    *back = 0xFFFFFFFFu;
    if (avail < 2) return 1;
    if (avail > MATCH_MAX) avail = MATCH_MAX;
    const uint8_t *data = mf_cur(e) - 1;
    uint32_t rep_len = 0, rep_idx = 0;
    for (uint32_t i = 0; i < NUM_REPS; ++i) {
        const uint8_t *d2 = data - (e->m.reps[i] + 1);
        if (data[0] != d2[0] || data[1] != d2[1]) continue;
        const uint32_t len = match_len(data, d2, 2, avail);
        if (len >= e->nice) { *back = i; move_pos(e, len - 1); return len; }
        if (len > rep_len) { rep_idx = i; rep_len = len; }
    }
    const uint32_t *m = e->matches;
    if (main_len >= e->nice) { *back = m[npairs - 1] + NUM_REPS; move_pos(e, main_len - 1); return main_len; }
    uint32_t main_dist = 0;
    if (main_len >= 2) {
        main_dist = m[npairs - 1];
        while (npairs > 2 && main_len == m[npairs - 4] + 1) {
            if (!CHANGE_PAIR(m[npairs - 3], main_dist)) break;
            npairs -= 2;
            main_len = m[npairs - 2];
            main_dist = m[npairs - 1];
        }
        if (main_len == 2 && main_dist >= 0x80) main_len = 1;
    }
    const int xz = e->flavor == FLAVOR_XZ;
    if (rep_len >= 2 && (rep_len + 1 >= main_len || (rep_len + 2 >= main_len && (xz ? main_dist > (1u << 9) : main_dist >= (1u << 9))) ||
                         (rep_len + 3 >= main_len && (xz ? main_dist > (1u << 15) : main_dist >= (1u << 15))))) {
        *back = rep_idx;
        move_pos(e, rep_len - 1);
        return rep_len;
    }
    if (main_len < 2 || avail <= 2) return 1;
    e->longest = read_matches(e, &e->npairs);
    if (e->longest >= 2) {
        const uint32_t nd = m[e->npairs - 1];
        if ((e->longest >= main_len && nd < main_dist) || (e->longest == main_len + 1 && !CHANGE_PAIR(main_dist, nd)) ||
            (e->longest > main_len + 1) || (e->longest + 1 >= main_len && main_len >= 3 && CHANGE_PAIR(nd, main_dist)))
            return 1;
    }
    data = mf_cur(e) - 1;
    for (uint32_t i = 0; i < NUM_REPS; ++i) {
        const uint8_t *d2 = data - (e->m.reps[i] + 1);
        if (data[0] != d2[0] || data[1] != d2[1]) continue;
        const uint32_t limit = main_len - 1;
        uint32_t len = 2;
        while (len < limit && data[len] == d2[len]) len++;
        if (len >= limit) return 1;
    }
    *back = main_dist + NUM_REPS;
    move_pos(e, main_len - 2);
    return main_len;
}

/* ---- coding a symbol ------------------------------------------------------------------------------------------------ */

/* ---- SDK4MAX: the LZMA SDK 4.x's max-mode parser (7-Zip 3.09 to 4.20 with -m0=LZMA:a=2) ---------------------------------
 *
 * Found by differential testing against 7-Zip 4.20's 7za.exe run as a black box (Wine): its raw streams of 41 inputs
 * at a=2, fb 64, d 20, replayed token by token against this parser until the first difference, each difference then
 * explained by pricing both paths (our own replay tools). What it does that the 9.20 parser above does not:
 *   - lengths per distance: the distance for each length 2..longest is the nearest reported pair that reaches it;
 *   - at the first position, a rep or a match of the fast bytes or more is taken at once; with no match of 2 or more
 *     the literal or short rep is taken (rep matches are then not priced); a match no longer than the longest rep is
 *     not priced; the rep lengths 2.. of each rep replace a match's price only when cheaper;
 *   - at the last byte of the input, a literal and a short rep are both priced;
 *   - later positions: the literal replaces only when cheaper, the short rep when cheaper or equal (and not after a
 *     short rep there); literal + rep0 when 3 or more bytes are left and the literal did not win; each rep at each
 *     length from the longest down; matches from the longest down, a length-2 match at distance 128 or more never;
 *     match + literal + rep0 after the longest length of each distance; no rep + literal + rep0;
 *   - a length-2 match at distance 128 or more is never priced, at the first position either.
 * The finder and the refreshes differ too: see lzma_sdk4max_encode. */
static inline uint32_t max_dlp(const lze *e, uint32_t dist, uint32_t len, uint32_t ps)
{
    return (len == 2 && dist >= 0x80) ? INFINITY_PRICE : dist_len_price(e, dist, len, ps);
}

static uint32_t optimum_max(lze *e, uint32_t position, uint32_t *back)
{
    const ptable *const PTP = &e->pt;
#define PT (*PTP)
    opt *const o = e->opts;
    if (e->opt_end != e->opt_cur) {
        const opt *c = &o[e->opt_cur];
        const uint32_t len = c->pos_prev - e->opt_cur;
        *back = c->back_prev;
        e->opt_cur = c->pos_prev;
        return len;
    }
    e->opt_cur = e->opt_end = 0;
    uint32_t main_len, npairs;
    if (e->ahead == 0) main_len = read_matches(e, &npairs);
    else { main_len = e->longest; npairs = e->npairs; }
    uint32_t dl[MATCH_MAX + 2];   /* the distance for each length (the nearest pair reaching it) */
    {
        uint32_t off = 0;
        for (uint32_t l = 2; l <= main_len && off < npairs; ++l) {
            while (off < npairs && e->matches[off] < l) off += 2;
            dl[l] = off < npairs ? e->matches[off + 1] : e->matches[npairs - 1];
        }
    }
    uint32_t avail = e->num_avail;
    if (avail > MATCH_MAX) avail = MATCH_MAX;
    const uint8_t *data = mf_cur(e) - 1;
    if (avail < 2) {
        /* the last byte: a literal or a short rep */
        const uint32_t s0 = e->m.state, p0 = position & ((1u << e->pb) - 1);
        const uint8_t cb = data[0], mb = data[-(int)e->m.reps[0] - 1];
        const prob *lp = lit_probs(e, position, data[-1]);
        const uint32_t lpr = PRICE0(e->m.is_match[s0][p0]) + (!IS_LIT_STATE(s0) ? lit_price_matched(e->pt, lp, cb, mb) : lit_price(e->pt, lp, cb));
        *back = 0xFFFFFFFFu;
        if (cb == mb && PRICE1(e->m.is_match[s0][p0]) + PRICE1(e->m.is_rep[s0]) + rep1_price(e, s0, p0) < lpr) *back = 0;
        return 1;
    }
    uint32_t reps[NUM_REPS], rep_lens[NUM_REPS], rep_max = 0;
    for (uint32_t i = 0; i < NUM_REPS; ++i) {
        reps[i] = e->m.reps[i];
        const uint8_t *d2 = data - (reps[i] + 1);
        if (data[0] != d2[0] || data[1] != d2[1]) { rep_lens[i] = 0; continue; }
        const uint32_t lt = match_len(data, d2, 2, avail);
        rep_lens[i] = lt;
        if (lt > rep_lens[rep_max]) rep_max = i;
    }
    /* (7Z230MAX: taken at once only when longer than the fast bytes) */
    const uint32_t take = e->max_mode == 2 ? e->nice + 1 : e->nice;
    if (rep_lens[rep_max] >= take) { *back = rep_max; const uint32_t len = rep_lens[rep_max]; move_pos(e, len - 1); return len; }
    if (main_len >= take) { *back = e->matches[npairs - 1] + NUM_REPS; move_pos(e, main_len - 1); return main_len; }
    uint8_t cur_byte = *data, match_byte = *(data - (reps[0] + 1));
    const uint32_t st0 = e->m.state;
    o[0].state = st0;
    uint32_t ps = position & ((1u << e->pb) - 1);
    {
        const prob *lp = lit_probs(e, position, *(data - 1));
        o[1].price = PRICE0(e->m.is_match[st0][ps]) + (!IS_LIT_STATE(st0) ? lit_price_matched(e->pt, lp, cur_byte, match_byte) : lit_price(e->pt, lp, cur_byte));
    }
    MAKE_LIT(&o[1]);
    o[1].pos_prev = 0;
    for (uint32_t i = 0; i < NUM_REPS; ++i) o[0].backs[i] = reps[i];
    uint32_t match_price = PRICE1(e->m.is_match[st0][ps]);
    uint32_t rep_match_price = match_price + PRICE1(e->m.is_rep[st0]);
    if (match_byte == cur_byte) {
        const uint32_t sr = rep_match_price + rep1_price(e, st0, ps);
        if (sr < o[1].price) { o[1].price = sr; MAKE_SHORTREP(&o[1]); }
    }
    if (main_len < 2) { *back = o[1].back_prev; return 1; }
    const uint32_t normal_price = match_price + PRICE0(e->m.is_rep[st0]);
    if (main_len <= rep_lens[rep_max]) main_len = 0;
    uint32_t len;
    for (len = 2; len <= main_len; len++) {
        opt *x = &o[len];
        x->pos_prev = 0; x->back_prev = dl[len] + NUM_REPS; x->prev1_lit = 0;
        x->price = normal_price + max_dlp(e, dl[len], len, ps);
    }
    if (main_len < rep_lens[rep_max]) main_len = rep_lens[rep_max];
    for (; len <= main_len; len++) o[len].price = INFINITY_PRICE;
    for (uint32_t i = 0; i < NUM_REPS; ++i) {
        const uint32_t rl = rep_lens[i];
        for (uint32_t lt = 2; lt <= rl; ++lt) {
            const uint32_t cl = rep_match_price + rep_price(e, i, lt, st0, ps);
            opt *x = &o[lt];
            if (cl < x->price) { x->price = cl; x->pos_prev = 0; x->back_prev = i; x->prev1_lit = 0; }
        }
    }
    uint32_t len_end = main_len;
    uint32_t cur = 0;
    for (;;) {
        cur++;
        if (cur == len_end) return backward(e, back, cur);
        position++;
        opt *co = &o[cur];
        uint32_t pos_prev = co->pos_prev, state;
        if (co->prev1_lit) {
            pos_prev--;
            if (co->prev2) {
                state = o[co->pos_prev2].state;
                state = co->back_prev2 < NUM_REPS ? REP_NEXT[state] : MATCH_NEXT[state];
            } else state = o[pos_prev].state;
            state = LIT_NEXT[state];
        } else state = o[pos_prev].state;
        if (pos_prev == cur - 1) state = IS_SHORTREP(co) ? SHORTREP_NEXT[state] : LIT_NEXT[state];
        else {
            uint32_t pos;
            if (co->prev1_lit && co->prev2) { pos_prev = co->pos_prev2; pos = co->back_prev2; state = REP_NEXT[state]; }
            else { pos = co->back_prev; state = pos < NUM_REPS ? REP_NEXT[state] : MATCH_NEXT[state]; }
            const opt *po = &o[pos_prev];
            if (pos < NUM_REPS) {
                uint32_t i;
                reps[0] = po->backs[pos];
                for (i = 1; i <= pos; ++i) reps[i] = po->backs[i - 1];
                for (; i < NUM_REPS; ++i) reps[i] = po->backs[i];
            } else {
                reps[0] = pos - NUM_REPS;
                for (uint32_t i = 1; i < NUM_REPS; ++i) reps[i] = po->backs[i - 1];
            }
        }
        co->state = state;
        for (int i = 0; i < NUM_REPS; ++i) co->backs[i] = reps[i];
        uint32_t new_len = read_matches(e, &npairs);
        if (new_len >= take) { e->npairs = npairs; e->longest = new_len; return backward(e, back, cur); }
        {
            uint32_t off = 0;
            for (uint32_t l = 2; l <= new_len && off < npairs; ++l) {
                while (off < npairs && e->matches[off] < l) off += 2;
                dl[l] = e->matches[off + 1];
            }
        }
        const uint32_t cur_price = co->price;
        int next_is_char = 0;
        data = mf_cur(e) - 1;
        cur_byte = *data;
        match_byte = *(data - (reps[0] + 1));
        ps = position & ((1u << e->pb) - 1);
        uint32_t cur1_price = cur_price + PRICE0(e->m.is_match[state][ps]);
        {
            const prob *lp = lit_probs(e, position, *(data - 1));
            cur1_price += !IS_LIT_STATE(state) ? lit_price_matched(e->pt, lp, cur_byte, match_byte) : lit_price(e->pt, lp, cur_byte);
        }
        opt *no = &o[cur + 1];
        if (cur1_price < no->price) { no->price = cur1_price; no->pos_prev = cur; MAKE_LIT(no); next_is_char = 1; }
        match_price = cur_price + PRICE1(e->m.is_match[state][ps]);
        rep_match_price = match_price + PRICE1(e->m.is_rep[state]);
        if (match_byte == cur_byte && !(no->pos_prev < cur && no->back_prev == 0)) {
            const uint32_t sr = rep_match_price + rep1_price(e, state, ps);
            if (sr <= no->price) { no->price = sr; no->pos_prev = cur; MAKE_SHORTREP(no); }
        }
        uint32_t avail_full = e->num_avail;
        if (OPTS - 1 - cur < avail_full) avail_full = OPTS - 1 - cur;
        if (avail_full < 2) continue;
        avail = avail_full <= e->nice ? avail_full : e->nice;
        if (avail >= 3 && !next_is_char) {
            /* literal + rep0 */
            const uint8_t *d2 = data - (reps[0] + 1);
            uint32_t t = 1;
            while (t < avail && data[t] == d2[t]) t++;
            const uint32_t lt2 = t - 1;
            if (lt2 >= 2) {
                const uint32_t st2 = LIT_NEXT[state], psn = (position + 1) & ((1u << e->pb) - 1);
                const uint32_t nrp = cur1_price + PRICE1(e->m.is_match[st2][psn]) + PRICE1(e->m.is_rep[st2]);
                const uint32_t offset = cur + 1 + lt2;
                while (len_end < offset) o[++len_end].price = INFINITY_PRICE;
                const uint32_t cl = nrp + rep_price(e, 0, lt2, st2, psn);
                opt *x = &o[offset];
                if (cl < x->price) { x->price = cl; x->pos_prev = cur + 1; x->back_prev = 0; x->prev1_lit = 1; x->prev2 = 0; }
            }
        }
        for (uint32_t ri = 0; ri < NUM_REPS; ++ri) {
            const uint8_t *d2 = data - (reps[ri] + 1);
            if (data[0] != d2[0] || data[1] != d2[1]) continue;
            uint32_t lt = 2;
            while (lt < avail && data[lt] == d2[lt]) lt++;
            do {
                while (len_end < cur + lt) o[++len_end].price = INFINITY_PRICE;
                const uint32_t cl = rep_match_price + rep_price(e, ri, lt, state, ps);
                opt *x = &o[cur + lt];
                if (cl < x->price) { x->price = cl; x->pos_prev = cur; x->back_prev = ri; x->prev1_lit = 0; }
            } while (--lt >= 2);
        }
        if (new_len > avail) new_len = avail;
        if (new_len >= 2) {
            if (new_len == 2 && dl[2] >= 0x80) continue;
            const uint32_t np = match_price + PRICE0(e->m.is_rep[state]);
            while (len_end < cur + new_len) o[++len_end].price = INFINITY_PRICE;
            for (uint32_t lt = new_len; lt >= 2; lt--) {
                const uint32_t cb = dl[lt];
                const uint32_t cl = np + max_dlp(e, cb, lt, ps);
                opt *x = &o[cur + lt];
                if (cl < x->price) { x->price = cl; x->pos_prev = cur; x->back_prev = cb + NUM_REPS; x->prev1_lit = 0; }
                if (e->max_mode == 2 || lt == new_len || cb != dl[lt + 1]) {
                    /* match + literal + rep0 (7Z230MAX: after every length, the three within the fast bytes) */
                    const uint8_t *d2 = data - (cb + 1);
                    uint32_t lt2 = lt + 1, limit = lt2 + e->nice;
                    if (limit > avail_full) limit = avail_full;
                    if (e->max_mode == 2 && limit > avail) limit = avail;
                    while (lt2 < limit && data[lt2] == d2[lt2]) lt2++;
                    lt2 -= lt + 1;
                    if (lt2 >= 2) {
                        uint32_t st2 = MATCH_NEXT[state], psn = (position + lt) & ((1u << e->pb) - 1);
                        const uint32_t clc = cl + PRICE0(e->m.is_match[st2][psn]) +
                                             lit_price_matched(e->pt, lit_probs(e, position + lt, data[lt - 1]), data[lt], d2[lt]);
                        st2 = LIT_NEXT[st2];
                        psn = (position + lt + 1) & ((1u << e->pb) - 1);
                        const uint32_t nrp = clc + PRICE1(e->m.is_match[st2][psn]) + PRICE1(e->m.is_rep[st2]);
                        const uint32_t offset = cur + lt + 1 + lt2;
                        while (len_end < offset) o[++len_end].price = INFINITY_PRICE;
                        const uint32_t cl2 = nrp + rep_price(e, 0, lt2, st2, psn);
                        opt *y = &o[offset];
                        if (cl2 < y->price) { y->price = cl2; y->pos_prev = cur + lt + 1; y->back_prev = 0; y->prev1_lit = 1; y->prev2 = 1; y->pos_prev2 = cur; y->back_prev2 = cb + NUM_REPS; }
                    }
                }
            }
        }
    }
#undef PT
}

/* a length, and (normal mode) the position state's prices when their counter runs out. liblzma's range coder applies a
 * symbol's bits only after the symbol, so its prices are those of the probabilities before this length was coded. */
static void code_len(lze *e, lenenc *L, uint32_t sym, uint32_t ps)
{
    if (e->fast) { len_encode(&e->rc, L, sym, ps); return; }
    if (e->flavor == FLAVOR_XZ && L->counters[ps] == 1) {
        prob low[8], mid[8], high[256];
        const prob c1 = L->choice, c2 = L->choice2;
        memcpy(low, L->low[ps], sizeof low); memcpy(mid, L->mid[ps], sizeof mid); memcpy(high, L->high, sizeof high);
        len_encode(&e->rc, L, sym, ps);
        len_prices_of(e->pt, L, c1, c2, low, mid, high, ps);
        return;
    }
    len_encode(&e->rc, L, sym, ps);
    if (--L->counters[ps] == 0) len_prices(e->pt, L, ps);
}

static void code_symbol(lze *e, uint32_t len, uint32_t back, uint32_t pos32)
{
    model *m = &e->m;
    rcenc *r = &e->rc;
    if (e->max_mode) e->match_price_count += len;   /* (SDK4MAX: the distance prices are refreshed by bytes coded) */
    const uint32_t ps = pos32 & ((1u << e->pb) - 1);
    if (len == 1 && back == 0xFFFFFFFFu) {
        rc_bit(r, &m->is_match[m->state][ps], 0);
        const uint8_t *data = mf_cur(e) - e->ahead;
        prob *probs = lit_probs(e, pos32, *(data - 1));
        if (IS_LIT_STATE(m->state)) rc_tree(r, probs, 8, *data);
        else {
            /* matched literal */
            uint32_t sym = *data | 0x100, mb = *(data - m->reps[0] - 1), offs = 0x100;
            do {
                mb <<= 1;
                rc_bit(r, probs + (offs + (mb & offs) + (sym >> 8)), (sym >> 7) & 1);
                sym <<= 1;
                offs &= ~(mb ^ sym);
            } while (sym < 0x10000);
        }
        m->state = LIT_NEXT[m->state];
        return;
    }
    rc_bit(r, &m->is_match[m->state][ps], 1);
    if (back < NUM_REPS) {
        rc_bit(r, &m->is_rep[m->state], 1);
        if (back == 0) {
            rc_bit(r, &m->is_rep0[m->state], 0);
            rc_bit(r, &m->is_rep0_long[m->state][ps], len == 1 ? 0 : 1);
        } else {
            const uint32_t dist = m->reps[back];
            rc_bit(r, &m->is_rep0[m->state], 1);
            if (back == 1) rc_bit(r, &m->is_rep1[m->state], 0);
            else {
                rc_bit(r, &m->is_rep1[m->state], 1);
                rc_bit(r, &m->is_rep2[m->state], back - 2);
                if (back == 3) m->reps[3] = m->reps[2];
                m->reps[2] = m->reps[1];
            }
            m->reps[1] = m->reps[0];
            m->reps[0] = dist;
        }
        if (len == 1) m->state = SHORTREP_NEXT[m->state];
        else {
            code_len(e, &m->replen, len - MATCH_MIN, ps);
            m->state = REP_NEXT[m->state];
        }
        return;
    }
    rc_bit(r, &m->is_rep[m->state], 0);
    m->state = MATCH_NEXT[m->state];
    code_len(e, &m->len, len - MATCH_MIN, ps);
    const uint32_t dist = back - NUM_REPS, slot = dist_slot(dist);
    rc_tree(r, m->slot[LEN_TO_DIST_STATE(len)], 6, slot);
    if (slot >= 4) {
        const uint32_t fb = (slot >> 1) - 1, base = (2 | (slot & 1)) << fb, red = dist - base;
        if (slot < DIST_MODEL_END) rc_tree_rev(r, m->special + base - slot - 1, fb, red);
        else {
            rc_direct(r, red >> ALIGN_BITS, fb - ALIGN_BITS);
            rc_tree_rev(r, m->align, ALIGN_BITS, red & (ALIGN_SIZE - 1));
            e->align_price_count++;
        }
    }
    m->reps[3] = m->reps[2]; m->reps[2] = m->reps[1]; m->reps[1] = m->reps[0]; m->reps[0] = dist;
    if (!e->max_mode) e->match_price_count++;
}

static void code_end_mark(lze *e, uint32_t ps)
{
    model *m = &e->m;
    rcenc *r = &e->rc;
    rc_bit(r, &m->is_match[m->state][ps], 1);
    rc_bit(r, &m->is_rep[m->state], 0);
    m->state = MATCH_NEXT[m->state];
    code_len(e, &m->len, 0, ps);
    rc_tree(r, m->slot[0], 6, 63);
    rc_direct(r, ((1u << 30) - 1) >> ALIGN_BITS, 30 - ALIGN_BITS);
    rc_tree_rev(r, m->align, ALIGN_BITS, ALIGN_SIZE - 1);
}

/* ---- making an encoder ---------------------------------------------------------------------------------------------- */

static void lze_free(lze *e)
{
    if (!e) return;
    if (e->wown) free(e->wbuf);
    free(e->hash); free(e->son); free(e->lit); free(e->saved_lit); free(e->heads); free(e->btbuf); free(e->rc.out);
    free(e);
}

static uint32_t hash_mask_for(uint32_t dict, int hash_bytes)
{
    if (hash_bytes == 2) return 0xFFFF;
    uint32_t hs = dict - 1;
    hs |= hs >> 1; hs |= hs >> 2; hs |= hs >> 4; hs |= hs >> 8;
    hs >>= 1;
    hs |= 0xFFFF;
    if (hs > (1u << 24)) hs = hash_bytes == 3 ? (1u << 24) - 1 : hs >> 1;
    return hs;
}

/* an encoder: the model, the finder's tables, and its window (before/after: what the window keeps behind and ahead of
 * the finder besides the dictionary and the longest match; wbuf NULL: a window of its own) */
/* the price models: PM_920, the LZMA SDK 9.20's and liblzma's (PRICES: 128 entries by p's top 7 bits, in 1/16 bits;
 * a bit 1 priced at p ^ 2047); PM_SDK4, the LZMA SDK 4.x's (CPriceTables: 512 entries by p's top 9 bits, in 1/64 bits
 * (kNumMoveReducingBits 2, kNumBitPriceShiftBits 6), each a whole number of bits plus the linear part of the next; a
 * bit 1 priced at 2048 - p). The encoder's decisions are the same code: only the prices they compare differ. */
/* (7Z230MAX) 7-Zip 2.30's bit prices: -log2(i / 512) in 1/64 bits, rounded to nearest, by p's top 9 bits (a bit 1 priced
 * at 2048 - p): the table its prices fit (found by differential testing against 7-Zip 2.30 beta 28; written out here so
 * that no floating point is involved) */
static const uint16_t LOG512[512] = {
    0, 576, 512, 475, 448, 427, 411, 396, 384, 373, 363, 355, 347, 339, 332, 326, 320, 314, 309, 304, 299, 295, 291, 286,
    283, 279, 275, 272, 268, 265, 262, 259, 256, 253, 250, 248, 245, 243, 240, 238, 235, 233, 231, 229, 227, 225, 222, 221,
    219, 217, 215, 213, 211, 209, 208, 206, 204, 203, 201, 200, 198, 196, 195, 193, 192, 191, 189, 188, 186, 185, 184, 182,
    181, 180, 179, 177, 176, 175, 174, 173, 171, 170, 169, 168, 167, 166, 165, 164, 163, 162, 161, 160, 158, 157, 157, 156,
    155, 154, 153, 152, 151, 150, 149, 148, 147, 146, 145, 145, 144, 143, 142, 141, 140, 140, 139, 138, 137, 136, 136, 135,
    134, 133, 132, 132, 131, 130, 129, 129, 128, 127, 127, 126, 125, 124, 124, 123, 122, 122, 121, 120, 120, 119, 118, 118,
    117, 116, 116, 115, 115, 114, 113, 113, 112, 112, 111, 110, 110, 109, 109, 108, 107, 107, 106, 106, 105, 105, 104, 103,
    103, 102, 102, 101, 101, 100, 100, 99, 99, 98, 98, 97, 97, 96, 96, 95, 94, 94, 93, 93, 93, 92, 92, 91,
    91, 90, 90, 89, 89, 88, 88, 87, 87, 86, 86, 85, 85, 85, 84, 84, 83, 83, 82, 82, 81, 81, 81, 80,
    80, 79, 79, 78, 78, 78, 77, 77, 76, 76, 76, 75, 75, 74, 74, 73, 73, 73, 72, 72, 72, 71, 71, 70,
    70, 70, 69, 69, 68, 68, 68, 67, 67, 67, 66, 66, 65, 65, 65, 64, 64, 64, 63, 63, 63, 62, 62, 62,
    61, 61, 60, 60, 60, 59, 59, 59, 58, 58, 58, 57, 57, 57, 56, 56, 56, 55, 55, 55, 54, 54, 54, 53,
    53, 53, 52, 52, 52, 52, 51, 51, 51, 50, 50, 50, 49, 49, 49, 48, 48, 48, 48, 47, 47, 47, 46, 46,
    46, 45, 45, 45, 45, 44, 44, 44, 43, 43, 43, 43, 42, 42, 42, 41, 41, 41, 41, 40, 40, 40, 39, 39,
    39, 39, 38, 38, 38, 38, 37, 37, 37, 36, 36, 36, 36, 35, 35, 35, 35, 34, 34, 34, 34, 33, 33, 33,
    33, 32, 32, 32, 32, 31, 31, 31, 30, 30, 30, 30, 29, 29, 29, 29, 29, 28, 28, 28, 28, 27, 27, 27,
    27, 26, 26, 26, 26, 25, 25, 25, 25, 24, 24, 24, 24, 23, 23, 23, 23, 23, 22, 22, 22, 22, 21, 21,
    21, 21, 21, 20, 20, 20, 20, 19, 19, 19, 19, 19, 18, 18, 18, 18, 17, 17, 17, 17, 17, 16, 16, 16,
    16, 15, 15, 15, 15, 15, 14, 14, 14, 14, 14, 13, 13, 13, 13, 13, 12, 12, 12, 12, 12, 11, 11, 11,
    11, 10, 10, 10, 10, 10, 9, 9, 9, 9, 9, 8, 8, 8, 8, 8, 8, 7, 7, 7, 7, 7, 6, 6,
    6, 6, 6, 5, 5, 5, 5, 5, 4, 4, 4, 4, 4, 3, 3, 3, 3, 3, 3, 2, 2, 2, 2, 2,
    1, 1, 1, 1, 1, 1, 0, 0,
};
enum { PM_920 = 0, PM_SDK4 = 1, PM_LOG512 = 2 };
static void price_table(lze *e, int pm)
{
    if (pm == PM_LOG512) {
        for (uint32_t p = 0; p < 2048; ++p) { e->pt[0][p] = LOG512[p >> 2]; e->pt[1][p] = LOG512[((2048u - p) & 2047u) >> 2]; }
        e->pshift = 6;
    } else if (pm == PM_SDK4) {
        uint32_t t[512] = { 0 };
        for (int i = 8; i >= 0; --i) {
            const uint32_t start = 1u << (8 - i), end = 1u << (9 - i);
            for (uint32_t j = start; j < end; ++j) t[j] = ((uint32_t)i << 6) + (((end - j) << 6) >> (8 - i));
        }
        for (uint32_t p = 0; p < 2048; ++p) { e->pt[0][p] = t[p >> 2]; e->pt[1][p] = t[((2048u - p) & 2047u) >> 2]; }
        e->pshift = 6;
    } else {
        for (uint32_t p = 0; p < 2048; ++p) { e->pt[0][p] = PRICES[p >> 4]; e->pt[1][p] = PRICES[(p ^ 2047u) >> 4]; }
        e->pshift = 4;
    }
}

static lze *lze_make(int flavor, uint32_t dict, unsigned lc, unsigned lp, unsigned pb, uint32_t nice, int fast, int mfkind,
                     int hash_bytes, uint32_t cut, int mt, int wmode, uint32_t before, uint32_t after)
{
    lze *e = (lze *)calloc(1, sizeof *e);
    if (!e) return NULL;
    price_table(e, PM_920);
    e->mix = CRC_TABLE;
    e->h3_mask = 0xFFFFu;
    e->flavor = flavor;
    e->dict = dict; e->lc = lc; e->lp = lp; e->pb = pb; e->nice = nice; e->fast = (uint32_t)fast;
    e->mfkind = mfkind; e->hash_bytes = hash_bytes; e->cut = cut; e->mt = mt; e->wmode = wmode;
    uint32_t i = 0;
    while (i < 31 && dict > (1u << i)) i++;
    e->dist_table_size = i * 2;
    e->lit = (prob *)malloc(((size_t)0x300 << (lc + lp)) * sizeof(prob));
    e->saved_lit = (prob *)malloc(((size_t)0x300 << (lc + lp)) * sizeof(prob));
    /* the window: dictionary + before behind, the longest match + after ahead, and room to read into */
    uint64_t kb = before, ka = after;
    if (mt) { kb += (uint64_t)(MT_HASH_BUFS + MT_BT_BUFS); ka += MT_HASH_BLOCK; }
    uint64_t reserve = dict > (2u << 30) ? dict >> 2 : dict >> 1;
    reserve += (kb + nice + ka) / 2 + (1u << 19);
    e->keep_before = (uint32_t)(dict + kb + 1);
    e->keep_after = (uint32_t)(nice + ka);
    e->wsize = (size_t)e->keep_before + e->keep_after + (size_t)reserve;
    if (wmode != WIN_DIRECT) { e->wbuf = (uint8_t *)malloc(e->wsize); e->wown = 1; }
    e->cyc_size = dict + 1;
    e->hash_mask = hash_mask_for(dict, hash_bytes);
    e->fixed = (hash_bytes > 2 ? 1024u : 0) + (hash_bytes > 3 ? 65536u : 0);
    e->hash_count = e->hash_mask + 1 + e->fixed;
    e->son_count = (mfkind == MF_HC4 || mfkind == MF_HC3) ? e->cyc_size : e->cyc_size * 2;
    e->hash = (uint32_t *)calloc(e->hash_count, sizeof(uint32_t));
    e->son = (uint32_t *)calloc(e->son_count, sizeof(uint32_t));
    e->big_hash = dict > (1u << 24);
    if (mt) {
        e->heads = (uint32_t *)malloc(MT_HASH_BLOCK * sizeof(uint32_t));
        e->btbuf = (uint32_t *)malloc(MT_BT_BLOCK * sizeof(uint32_t));
    }
    if (!e->lit || !e->saved_lit || (wmode != WIN_DIRECT && !e->wbuf) || !e->hash || !e->son || (mt && (!e->heads || !e->btbuf))) {
        lze_free(e);
        return NULL;
    }
    if (mt) {
        e->f_avail = mt_avail; e->f_find = mt_find; e->f_skip = mt_skip;
    } else {
        e->f_avail = st_avail;
        switch (mfkind) {
        case MF_HC4: e->f_find = st_find_hc4; e->f_skip = st_skip_hc4; break;
        case MF_HC3: e->f_find = st_find_hc3; e->f_skip = st_skip_hc3; break;
        case MF_BT2: e->f_find = st_find_bt2; e->f_skip = st_skip_bt2; break;
        case MF_BT3: e->f_find = st_find_bt3; e->f_skip = st_skip_bt3; break;
        default: e->f_find = st_find_bt4; e->f_skip = st_skip_bt4; break;
        }
    }
    model_reset(e);
    return e;
}

/* the finder's start: its window read (or handed over) */
static void lze_start(lze *e, const uint8_t *direct, size_t n)
{
    e->pos = e->cyc_size;
    e->cyc_pos = 0;
    if (e->wmode == WIN_DIRECT) {
        e->wbuf = e->wp = (uint8_t *)direct;
        e->avail = (uint32_t)n;
        e->eof = 1;
    } else {
        e->wp = e->wbuf;
        e->avail = 0;
        if (e->wmode == WIN_PULL) win_read(e);
    }
    if (e->mt) {
        e->hb_pos = e->hb_lim = 0;
        e->bb_pos = e->bb_lim = 0;
        e->bt_num_avail = 0;
        e->ep = e->wp;
        e->lz_pos = e->dict + 1;
        e->bt_pos = e->pos;
        e->bt_p = e->wp;
        e->bt_cyc_pos = 0;
    }
}

/* ---- SDK920: one block of symbols (LzmaEnc_CodeOneBlock) ------------------------------------------------------------ */

#define LZ2_PACK_MAX 65536u
#define LZ2_UNPACK_MAX (1u << 21)

/* codes until the input ends, or (limits 1) the sub-block's limits, or (limits 2) a piece of Lzma1Step's; 0 or -1 (the
 * input did not read) */
#define STEP1_UNPACK (1u << 20)
static int sdk_block(lze *e, int limits)
{
    uint32_t now32 = (uint32_t)e->now;
    const uint32_t start = now32;
    if (e->now == 0) {
        if (e->f_avail(e) == 0) return e->rerr ? -1 : 0;
        uint32_t np;
        read_matches(e, &np);
        rc_bit(&e->rc, &e->m.is_match[e->m.state][0], 0);
        e->m.state = LIT_NEXT[e->m.state];
        rc_tree(&e->rc, e->lit, 8, *(mf_cur(e) - e->ahead));
        e->ahead--;
        now32++;
        if (e->max_mode == 2) e->match_price_count++;   /* (7Z230MAX: the first byte counts as every other byte coded) */
    }
    if (e->f_avail(e) != 0) for (;;) {
        uint32_t back, len;
        len = e->fast ? optimum_fast(e, &back) : e->max_mode ? optimum_max(e, now32, &back) : optimum(e, now32, &back);
        code_symbol(e, len, back, now32);
        e->ahead -= len;
        now32 += len;
        if (e->max_mode) {
            /* SDK4MAX: after every symbol, the distance prices once 512 bytes are coded, the align prices after 16 */
            if (e->match_price_count >= 512) fill_dist_prices(e);
            if (e->align_price_count >= ALIGN_SIZE) fill_align_prices(e);
        }
        if (e->ahead == 0) {
            if (!e->fast && !e->max_mode) {
                if (e->match_price_count >= 128) fill_dist_prices(e);
                if (e->align_price_count >= ALIGN_SIZE) fill_align_prices(e);
            }
            if (e->f_avail(e) == 0) break;
            if (limits == 1 && (now32 - start + OPTS + 300 >= LZ2_UNPACK_MAX || 1 + e->rc.shifts + OPTS * 2 >= LZ2_PACK_MAX)) break;
            if (limits == 2 && now32 - start >= STEP1_UNPACK) break;   /* (Lzma1Step: a piece) */
        }
    }
    e->now += now32 - start;
    return e->rerr ? -1 : 0;
}

/* ---- SDK920: LZMA2 a sub-block at a time ------------------------------------------------------------------------------- */

struct Lzma2Step {
    lze *e;
    int started, need_state, need_prop, done, ended;
    uint64_t src_pos;
    uint8_t props;
    uint8_t *out;
    size_t on, ocap;
};

static int step_put(Lzma2Step *s, const uint8_t *p, size_t n)
{
    if (s->on + n > s->ocap) {
        size_t c = s->ocap ? s->ocap : (1u << 17);
        while (c < s->on + n) c *= 2;
        uint8_t *q = (uint8_t *)realloc(s->out, c);
        if (!q) return -1;
        s->out = q; s->ocap = c;
    }
    memcpy(s->out + s->on, p, n);
    s->on += n;
    return 0;
}

/* SDK settings as LzmaEnc_SetProps takes them; 0 when they are ones it takes */
static int sdk_settings(uint32_t *dict, int lc, int lp, int pb, int *fb, int algo, int bt, int *hb, uint32_t *mc)
{
    if (*dict == 0) *dict = 1u << 24;
    if (lc < 0 || lp < 0 || pb < 0 || lc > 8 || lp > 4 || pb > 4 || *dict > (1u << 30)) return -1;
    *mc = (uint32_t)((16 + (*fb >> 1)) >> (bt ? 0 : 1));
    if (*fb < 5) *fb = 5;
    if (*fb > MATCH_MAX) *fb = MATCH_MAX;
    if (bt) *hb = *hb < 2 ? 2 : *hb < 4 ? *hb : 4;
    else *hb = 4;
    (void)algo;
    return 0;
}

static int sdk_mfkind(int bt, int hb) { return !bt ? MF_HC4 : hb == 2 ? MF_BT2 : hb == 3 ? MF_BT3 : MF_BT4; }

Lzma2Step *Lzma2StepNew2(uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt, int hashBytes, int mfThreads,
                         Lzma2StepRead read, void *arg, uint64_t size)
{
    if (mfThreads != 1 && mfThreads != 2) return NULL;
    uint32_t mc;
    int hb = hashBytes;
    if (sdk_settings(&dict, lc, lp, pb, &fb, algo, bt, &hb, &mc)) return NULL;
    const int mt = mfThreads > 1 && algo != 0 && bt;
    /* (LZMA2 keeps 2 MiB behind the finder: a sub-block that goes out as copies is read back from the window) */
    uint32_t before = OPTS;
    if (before + dict < LZ2_UNPACK_MAX) before = LZ2_UNPACK_MAX - dict;
    Lzma2Step *s = (Lzma2Step *)calloc(1, sizeof *s);
    if (!s) return NULL;
    s->e = lze_make(FLAVOR_SDK, dict, (unsigned)lc, (unsigned)lp, (unsigned)pb, (uint32_t)fb, algo == 0, sdk_mfkind(bt, hb), hb, mc, mt,
                    WIN_PULL, before, MATCH_MAX);
    if (!s->e) { free(s); return NULL; }
    s->e->read = read; s->e->rarg = arg; s->e->rsize = size;
    s->props = (uint8_t)((pb * 5 + lp) * 9 + lc);
    s->need_state = s->need_prop = 1;
    return s;
}

Lzma2Step *Lzma2StepNew(uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt, int hashBytes, Lzma2StepRead read, void *arg, uint64_t size)
{
    return Lzma2StepNew2(dict, lc, lp, pb, fb, algo, bt, hashBytes, 1, read, arg, size);
}

int Lzma2StepNext(Lzma2Step *s, const uint8_t **out, size_t *n, int *end)
{
    *out = NULL; *n = 0; *end = 0;
    static const uint8_t kEnd = 0;
    if (s->ended) { *end = 1; return 0; }
    lze *e = s->e;
    s->on = 0;
    if (!s->done) {
        if (!s->started) { lze_start(e, NULL, 0); s->started = 1; }
        e->saved = e->m;
        memcpy(e->saved_lit, e->lit, ((size_t)0x300 << (e->lc + e->lp)) * sizeof(prob));
        if (s->need_state) model_reset(e);
        init_prices(e);
        rc_start(&e->rc);
        const uint64_t before = e->now;
        if (sdk_block(e, 1)) return -1;
        rc_flush(&e->rc);
        if (e->rc.oom) return -1;
        const uint32_t unpack = (uint32_t)(e->now - before);
        if (unpack) {
            const size_t hdr = 5 + (s->need_prop ? 1 : 0), pack = e->rc.n;
            const int overflow = pack > 65536 + 16 - hdr;
            if (overflow || pack + 2 >= unpack || pack > LZ2_PACK_MAX) {
                /* copies of at most 64 KiB, the model as it was before */
                const uint8_t *src = mf_cur(e) - e->ahead - unpack;
                for (uint32_t left = unpack; left;) {
                    const uint32_t u = left < LZ2_PACK_MAX ? left : LZ2_PACK_MAX;
                    const uint8_t h[3] = { (uint8_t)(s->src_pos == 0 ? 1 : 2), (uint8_t)((u - 1) >> 8), (uint8_t)(u - 1) };
                    if (step_put(s, h, 3) || step_put(s, src, u)) return -1;
                    src += u; left -= u; s->src_pos += u;
                }
                e->m = e->saved;
                memcpy(e->lit, e->saved_lit, ((size_t)0x300 << (e->lc + e->lp)) * sizeof(prob));
            } else {
                const uint32_t u = unpack - 1, pm = (uint32_t)pack - 1;
                const unsigned mode = s->src_pos == 0 ? 3 : s->need_state ? (s->need_prop ? 2 : 1) : 0;
                uint8_t h[6] = { (uint8_t)(0x80 | (mode << 5) | ((u >> 16) & 0x1F)), (uint8_t)(u >> 8), (uint8_t)u, (uint8_t)(pm >> 8), (uint8_t)pm, s->props };
                if (step_put(s, h, hdr) || step_put(s, e->rc.out, pack)) return -1;
                s->need_prop = s->need_state = 0;
                s->src_pos += unpack;
            }
            *out = s->out; *n = s->on;
            return 0;
        }
        s->done = 1;
    }
    s->ended = 1;
    *out = &kEnd; *n = 1; *end = 1;
    return 0;
}

void Lzma2StepFree(Lzma2Step *s)
{
    if (!s) return;
    lze_free(s->e);
    free(s->out);
    free(s);
}

/* ---- SDK920: one LZMA stream in memory --------------------------------------------------------------------------------- */

/* (SDK4MAX) the encoder made into the LZMA SDK 4.x's max mode: a 3-byte hash of 18 bits, the length prices refreshed
 * after the fast bytes' number of codings, the max-mode parser; 0 ok, -1 out of memory */
static int lze_max_mode(lze *e, int variant)
{
    e->max_mode = variant;
    if (variant == 2) { e->cut = 255; price_table(e, PM_LOG512); }
    e->h3_mask = (1u << 18) - 1;
    e->fixed = 1024u + e->h3_mask + 1u;
    e->hash_count = e->hash_mask + 1 + e->fixed;
    free(e->hash);
    e->hash = (uint32_t *)calloc(e->hash_count, sizeof(uint32_t));
    e->m.len.refresh = e->m.replen.refresh = e->nice;
    return e->hash ? 0 : -1;
}

static int sdk_encode(int pmodel, const uint32_t *mix, int maxmode, const uint8_t *src, size_t n, uint32_t dict, int lc, int lp,
                      int pb, int fb, int algo, int bt, int hashBytes, int endMark, uint8_t props[5], uint8_t *out, size_t *outlen)
{
    uint32_t mc;
    int hb = hashBytes;
    if (sdk_settings(&dict, lc, lp, pb, &fb, algo, bt, &hb, &mc)) return -1;
    if ((uint64_t)n > 0xFFFFFFFFu - (uint64_t)dict - 1) return -1;
    lze *e = lze_make(FLAVOR_SDK, dict, (unsigned)lc, (unsigned)lp, (unsigned)pb, (uint32_t)fb, algo == 0, sdk_mfkind(bt, hb), hb, mc, 0,
                      WIN_DIRECT, OPTS, MATCH_MAX);
    if (!e) return -1;
    price_table(e, pmodel);
    e->mix = mix;
    if (maxmode < 0) e->h2_lone = 1;   /* (SDK443: the normal mode with the LZMA SDK 4.43's finder rule) */
    else if (maxmode && lze_max_mode(e, maxmode)) { lze_free(e); return -1; }
    /* the properties: lc lp pb, and the dictionary rounded up to 2^i or 3 * 2^i */
    props[0] = (uint8_t)((pb * 5 + lp) * 9 + lc);
    uint32_t d = dict;
    for (int i = 11; i <= 30; ++i) {
        if (d <= (2u << i)) { d = 2u << i; break; }
        if (d <= (3u << i)) { d = 3u << i; break; }
    }
    for (int i = 0; i < 4; ++i) props[1 + i] = (uint8_t)(d >> (8 * i));
    lze_start(e, src, n);
    init_prices(e);
    rc_start(&e->rc);
    sdk_block(e, 0);
    if (endMark) code_end_mark(e, (uint32_t)e->now & ((1u << e->pb) - 1));
    rc_flush(&e->rc);
    int rc = -1;
    if (!e->rc.oom && e->rc.n <= *outlen) { memcpy(out, e->rc.out, e->rc.n); *outlen = e->rc.n; rc = 0; }
    lze_free(e);
    return rc;
}

int lzma_sdk920_encode(const uint8_t *src, size_t n, uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt,
                       int hashBytes, int endMark, uint8_t props[5], uint8_t *out, size_t *outlen)
{
    return sdk_encode(PM_920, CRC_TABLE, 0, src, n, dict, lc, lp, pb, fb, algo, bt, hashBytes, endMark, props, out, outlen);
}

int lzma_sdk920z_encode(const uint8_t *src, size_t n, uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt,
                        int hashBytes, int endMark, uint8_t props[5], uint8_t *out, size_t *outlen)
{
    return sdk_encode(PM_920, ZERO_MIX, 0, src, n, dict, lc, lp, pb, fb, algo, bt, hashBytes, endMark, props, out, outlen);
}

int lzma_sdk4_encode(const uint8_t *src, size_t n, uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt,
                     int hashBytes, int endMark, uint8_t props[5], uint8_t *out, size_t *outlen)
{
    return sdk_encode(PM_SDK4, CRC_TABLE, 0, src, n, dict, lc, lp, pb, fb, algo, bt, hashBytes, endMark, props, out, outlen);
}

int lzma_sdk4max_encode(const uint8_t *src, size_t n, uint32_t dict, int lc, int lp, int pb, int fb, int endMark, uint8_t props[5],
                        uint8_t *out, size_t *outlen)
{
    return sdk_encode(PM_SDK4, CRC_TABLE, 1, src, n, dict, lc, lp, pb, fb, 1, 1, 4, endMark, props, out, outlen);
}

int lzma_7z230max_encode(const uint8_t *src, size_t n, uint32_t dict, int lc, int lp, int pb, int fb, int endMark, uint8_t props[5],
                         uint8_t *out, size_t *outlen)
{
    return sdk_encode(PM_SDK4, CRC_TABLE, 2, src, n, dict, lc, lp, pb, fb, 1, 1, 4, endMark, props, out, outlen);
}

int lzma_sdk443_encode(const uint8_t *src, size_t n, uint32_t dict, int lc, int lp, int pb, int fb, int endMark, uint8_t props[5],
                       uint8_t *out, size_t *outlen)
{
    return sdk_encode(PM_SDK4, CRC_TABLE, -1, src, n, dict, lc, lp, pb, fb, 1, 1, 4, endMark, props, out, outlen);
}

/* ---- SDK920 / SDK4: one LZMA stream a piece at a time ----------------------------------------------------------------- */

/* The stream lzma_sdk920_encode (or lzma_sdk4_encode) makes, made from an input read through `read` into a window of the
 * SDK's own size (the SDK's stream mode: the finder always sees more than the fast bytes and the longest match ahead
 * until the input ends, so every decision is the one-shot encoder's), and handed out as it is made: neither the input
 * nor the stream is ever whole in memory. A piece is what sdk_block codes up to a symbol boundary after STEP1_UNPACK
 * input bytes (it stops only where its loop would go on unchanged: between two optimum runs, prices refreshed). */

struct Lzma1Step {
    lze *e;
    int started, done, ended, end_mark;
    uint64_t out;                    /* stream bytes handed out */
};

Lzma1Step *Lzma1StepNew(int sdk4, uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt, int hashBytes, int endMark,
                        Lzma2StepRead read, void *arg, uint64_t size)
{
    return Lzma1StepNew2(sdk4, dict, lc, lp, pb, fb, algo, bt, hashBytes, 1, endMark, read, arg, size);
}

Lzma1Step *Lzma1StepNew2(int sdk4, uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt, int hashBytes, int mfThreads,
                         int endMark, Lzma2StepRead read, void *arg, uint64_t size)
{
    uint32_t mc;
    int hb = hashBytes;
    if (mfThreads != 1 && mfThreads != 2) return NULL;
    if (sdk4 < 0 || sdk4 > 4 || (sdk4 >= 2 && (mfThreads != 1 || algo != 1 || !bt || hashBytes != 4))) return NULL;   /* (the max modes and SDK443: BT4, one thread) */
    if (sdk_settings(&dict, lc, lp, pb, &fb, algo, bt, &hb, &mc)) return NULL;
    /* (the two-thread finder, as LzmaEnc runs it for a binary tree in normal mode; the window as the one-thread one's) */
    const int mt = mfThreads > 1 && algo != 0 && bt;
    Lzma1Step *s = (Lzma1Step *)calloc(1, sizeof *s);
    if (!s) return NULL;
    s->e = lze_make(FLAVOR_SDK, dict, (unsigned)lc, (unsigned)lp, (unsigned)pb, (uint32_t)fb, algo == 0, sdk_mfkind(bt, hb), hb, mc, mt,
                    WIN_PULL, OPTS, MATCH_MAX);
    if (!s->e) { free(s); return NULL; }
    price_table(s->e, sdk4 ? PM_SDK4 : PM_920);
    if (sdk4 == 4) s->e->h2_lone = 1;   /* (SDK443) */
    else if (sdk4 >= 2 && lze_max_mode(s->e, sdk4 - 1)) { lze_free(s->e); free(s); return NULL; }
    s->e->read = read; s->e->rarg = arg; s->e->rsize = size;
    s->end_mark = endMark != 0;
    return s;
}

int Lzma1StepNext(Lzma1Step *s, const uint8_t **out, size_t *n, int *end)
{
    *out = NULL; *n = 0; *end = 0;
    if (s->ended) { *end = 1; return 0; }
    lze *e = s->e;
    if (!s->started) {
        lze_start(e, NULL, 0);
        if (e->rerr) return -1;
        init_prices(e);
        rc_start(&e->rc);
        s->started = 1;
    }
    e->rc.n = 0;                     /* (what it held was handed out) */
    if (!s->done) {
        if (sdk_block(e, 2)) return -1;
        if (e->f_avail(e) == 0) {
            if (s->end_mark) code_end_mark(e, (uint32_t)e->now & ((1u << e->pb) - 1));
            rc_flush(&e->rc);
            s->done = 1;
        }
    }
    if (e->rc.oom) return -1;
    if (s->done && e->rc.n == 0) s->ended = 1;
    *out = e->rc.out; *n = e->rc.n; *end = s->ended;
    s->out += e->rc.n;
    return 0;
}

uint64_t Lzma1StepOut(const Lzma1Step *s) { return s->out; }

Lzma1Step *Lzma1StepClone(const Lzma1Step *s)
{
    const lze *a = s->e;
    if (a->mt || a->wmode != WIN_PULL) return NULL;
    Lzma1Step *t = (Lzma1Step *)malloc(sizeof *t);
    lze *b = (lze *)malloc(sizeof *b);
    if (!t || !b) { free(t); free(b); return NULL; }
    *t = *s;
    *b = *a;
    t->e = b;
    const size_t nlit = ((size_t)0x300 << (a->lc + a->lp)) * sizeof(prob);
    b->lit = (prob *)malloc(nlit);
    b->saved_lit = (prob *)malloc(nlit);
    b->wbuf = (uint8_t *)malloc(a->wsize);
    b->hash = (uint32_t *)malloc((size_t)a->hash_count * sizeof(uint32_t));
    b->son = (uint32_t *)malloc((size_t)a->son_count * sizeof(uint32_t));
    b->heads = NULL; b->btbuf = NULL; b->ep = NULL; b->bt_p = NULL;
    b->rc.out = NULL; b->rc.n = 0; b->rc.cap = 0;
    b->wown = 1;
    if (!b->lit || !b->saved_lit || !b->wbuf || !b->hash || !b->son) { lze_free(b); free(t); return NULL; }
    memcpy(b->lit, a->lit, nlit);
    memcpy(b->saved_lit, a->saved_lit, nlit);
    memcpy(b->wbuf, a->wbuf, a->wsize);
    b->wp = b->wbuf + (a->wp - a->wbuf);
    memcpy(b->hash, a->hash, (size_t)a->hash_count * sizeof(uint32_t));
    memcpy(b->son, a->son, (size_t)a->son_count * sizeof(uint32_t));
    return t;
}

size_t Lzma1StepMemory(const Lzma1Step *s)
{
    const lze *e = s->e;
    return sizeof *s + sizeof *e + 2 * ((size_t)0x300 << (e->lc + e->lp)) * sizeof(prob) + e->wsize +
           ((size_t)e->hash_count + e->son_count) * sizeof(uint32_t) + e->rc.cap;
}

void Lzma1StepFree(Lzma1Step *s)
{
    if (!s) return;
    lze_free(s->e);
    free(s);
}

/* ---- XZ545: raw LZMA2 at a preset (liblzma 5.4.5's lzma2_encoder.c and lzma_encoder.c, public domain, adapted) ------ */

#define XZ_AHEAD (OPTS + 1 + MATCH_MAX)   /* liblzma starts a symbol only with more than this ahead (until the end) */
#define XZ_CHUNK_OUT (65536u - (OPTS + 1))

struct xz545_lzma2 {
    lze *e;
    int seq, initialized, need_props, need_state, need_dict;
    uint64_t chunk_start;
    uint8_t *q;                      /* chunks made, not yet handed out */
    size_t qn, qpos, qcap;
};
enum { XS_INIT, XS_ENCODE, XS_DONE };

static const uint8_t XZ_DICT_POW2[10] = { 18, 20, 21, 22, 22, 23, 23, 24, 25, 26 };

uint32_t xz545_preset_dict(unsigned preset)
{
    const unsigned level = preset & 15;
    if (level > 9 || (preset & ~(15u | XZ545_EXTREME))) return 0;
    return 1u << XZ_DICT_POW2[level];
}

static void xz_reset(lze *e)
{
    model_reset(e);
    if (!e->fast) for (uint32_t ps = 0; ps < (1u << e->pb); ++ps) { len_prices(e->pt, &e->m.len, ps); len_prices(e->pt, &e->m.replen, ps); }
    e->match_price_count = e->align_price_count = 0xFFFFFFFFu / 2;
}

xz545_lzma2 *xz545_lzma2_new(unsigned preset) { return xz545_lzma2_new2(preset, 0, 3, 0, 2); }

/* (arc-lzmazoo) a preset with its dictionary and lc lp pb given, as xz's --lzma2=preset=P,dict=D,lc=..,lp=..,pb=.. sets
 * them: the preset's mode, finder, nice length and depth, the rest replaced (liblzma's lzma_lzma_preset, then the
 * options; lzma_lzma_lclppb_encoder_valid: lc + lp <= 4, pb <= 4; a dictionary of 4 KiB to 1.5 GiB) */
xz545_lzma2 *xz545_lzma2_new2(unsigned preset, uint32_t dict_or_0, int lc, int lp, int pb)
{
    uint32_t dict = xz545_preset_dict(preset);
    if (!dict) return NULL;
    if (dict_or_0) dict = dict_or_0;
    if (dict < 4096u || dict > (UINT32_C(1) << 30) + (UINT32_C(1) << 29) || lc < 0 || lp < 0 || pb < 0 || lc + lp > 4 || pb > 4) return NULL;
    const unsigned level = preset & 15;
    int fast = 0, mf = MF_BT4, hb = 4;
    uint32_t nice, depth;
    if (level <= 3) {
        static const uint8_t DEPTHS[4] = { 4, 8, 24, 48 };
        fast = 1;
        mf = level == 0 ? MF_HC3 : MF_HC4;
        hb = level == 0 ? 3 : 4;
        nice = level <= 1 ? 128 : 273;
        depth = DEPTHS[level];
    } else {
        nice = level == 4 ? 16 : level == 5 ? 32 : 64;
        depth = 0;
    }
    if (preset & XZ545_EXTREME) {
        fast = 0; mf = MF_BT4; hb = 4;
        if (level == 3 || level == 5) { nice = 192; depth = 0; }
        else { nice = 273; depth = 512; }
    }
    if (nice < (uint32_t)hb) nice = (uint32_t)hb;
    if (depth == 0) depth = mf == MF_BT4 ? 16 + nice / 2 : 4 + nice / 4;
    xz545_lzma2 *x = (xz545_lzma2 *)calloc(1, sizeof *x);
    if (!x) return NULL;
    x->e = lze_make(FLAVOR_XZ, dict, (unsigned)lc, (unsigned)lp, (unsigned)pb, nice, fast, mf, hb, depth, 0, WIN_PUSH, 65536 + OPTS, XZ_AHEAD);
    if (!x->e) { free(x); return NULL; }
    x->e->m.len.table_size = x->e->m.replen.table_size = nice + 1 - MATCH_MIN;
    xz_reset(x->e);
    lze_start(x->e, NULL, 0);
    x->need_props = x->need_dict = 1;
    return x;
}

void xz545_lzma2_free(xz545_lzma2 *x)
{
    if (!x) return;
    lze_free(x->e);
    free(x->q);
    free(x);
}

static int xq_put(xz545_lzma2 *x, const uint8_t *p, size_t n)
{
    if (x->qpos == x->qn) x->qpos = x->qn = 0;
    if (x->qn + n > x->qcap) {
        size_t c = x->qcap ? x->qcap : (1u << 17);
        while (c < x->qn + n) c *= 2;
        uint8_t *q = (uint8_t *)realloc(x->q, c);
        if (!q) return -1;
        x->q = q; x->qcap = c;
    }
    memcpy(x->q + x->qn, p, n);
    x->qn += n;
    return 0;
}

/* encodes as far as the input lets: 0 (wants input, or done), -1 out of memory */
static int xz_run(xz545_lzma2 *x, int finish)
{
    lze *e = x->e;
    for (;;) {
        if (x->seq == XS_DONE) return 0;
        if (x->seq == XS_INIT) {
            if (e->avail + e->ahead == 0) {
                if (!finish) return 0;
                static const uint8_t z = 0;
                if (xq_put(x, &z, 1)) return -1;
                x->seq = XS_DONE;
                return 0;
            }
            if (x->need_state) xz_reset(e);
            x->chunk_start = e->now;
            rc_start(&e->rc);
            x->seq = XS_ENCODE;
        }
        if (!x->initialized) {
            if (!finish && e->avail <= XZ_AHEAD) return 0;
            if (e->avail) {
                e->f_skip(e, 1);
                e->ahead = 0;
                rc_bit(&e->rc, &e->m.is_match[0][0], 0);
                rc_tree(&e->rc, e->lit, 8, *(mf_cur(e) - 1));
                e->now = 1;
            }
            x->initialized = 1;
        }
        for (;;) {
            if (e->now - x->chunk_start >= LZ2_UNPACK_MAX - MATCH_MAX || 1 + (e->rc.shifts - (uint64_t)e->rc.last_shift) + 4 >= XZ_CHUNK_OUT) break;
            if (!finish) { if (e->avail <= XZ_AHEAD) return 0; }
            else if (e->avail == 0 && e->ahead == 0) break;
            uint32_t back, len;
            if (e->fast) len = optimum_fast(e, &back);
            else {
                if (e->ahead == 0 && e->opt_end == e->opt_cur) {
                    if (e->match_price_count >= 128) fill_dist_prices(e);
                    if (e->align_price_count >= ALIGN_SIZE) fill_align_prices(e);
                }
                len = optimum(e, (uint32_t)e->now, &back);
            }
            code_symbol(e, len, back, (uint32_t)e->now);
            e->ahead -= len;
            e->now += len;
        }
        rc_flush(&e->rc);
        if (e->rc.oom) return -1;
        uint32_t unc = (uint32_t)(e->now - x->chunk_start);
        const size_t comp = e->rc.n;
        if (comp >= unc) {
            /* uncompressed, with the bytes the parser had looked ahead at; the model starts again after it */
            unc += e->ahead;
            e->ahead = 0;
            const uint8_t h[3] = { (uint8_t)(x->need_dict ? 1 : 2), (uint8_t)((unc - 1) >> 8), (uint8_t)(unc - 1) };
            if (xq_put(x, h, 3) || xq_put(x, mf_cur(e) - unc, unc)) return -1;
            x->need_dict = 0;
            x->need_state = 1;
        } else {
            const uint32_t u = unc - 1, pm = (uint32_t)comp - 1;
            uint8_t h[6];
            size_t hn;
            if (x->need_props) h[0] = x->need_dict ? 0xE0 : 0xC0;
            else h[0] = x->need_state ? 0xA0 : 0x80;
            h[0] = (uint8_t)(h[0] + (u >> 16));
            h[1] = (uint8_t)(u >> 8); h[2] = (uint8_t)u; h[3] = (uint8_t)(pm >> 8); h[4] = (uint8_t)pm;
            hn = 5;
            if (x->need_props) h[hn++] = (uint8_t)((e->pb * 5 + e->lp) * 9 + e->lc);
            if (xq_put(x, h, hn) || xq_put(x, e->rc.out, comp)) return -1;
            x->need_props = x->need_state = x->need_dict = 0;
        }
        x->seq = XS_INIT;
    }
}

/* the input appended to the window as far as it has room (the oldest bytes moved out first) */
static size_t win_push(lze *e, const uint8_t *in, size_t n)
{
    size_t room = (size_t)(e->wbuf + e->wsize - (e->wp + e->avail));
    if (room < n && (size_t)(e->wp - e->wbuf) > e->keep_before + (size_t)e->ahead) { win_move(e); room = (size_t)(e->wbuf + e->wsize - (e->wp + e->avail)); }
    const size_t k = n < room ? n : room;
    memcpy(e->wp + e->avail, in, k);
    e->avail += (uint32_t)k;
    return k;
}

int xz545_lzma2_code(xz545_lzma2 *x, const uint8_t *in, size_t *inlen, uint8_t *out, size_t *outlen, int finish)
{
    size_t ip = 0, op = 0;
    const size_t ia = *inlen, oa = *outlen;
    int r = 0;
    for (;;) {
        /* hand out what is made */
        if (x->qpos < x->qn && op < oa) {
            size_t k = x->qn - x->qpos;
            if (k > oa - op) k = oa - op;
            memcpy(out + op, x->q + x->qpos, k);
            x->qpos += k; op += k;
        }
        if (x->qpos < x->qn) break;                       /* (no room left) */
        if (x->seq == XS_DONE) { r = 1; break; }
        const size_t took = ip < ia ? win_push(x->e, in + ip, ia - ip) : 0;
        ip += took;
        const size_t before = x->qn;
        if (xz_run(x, finish && ip == ia)) { r = -1; break; }
        if (x->qn == before && !took && x->seq != XS_DONE) break;   /* wants input */
    }
    *inlen = ip;
    *outlen = op;
    return r;
}
