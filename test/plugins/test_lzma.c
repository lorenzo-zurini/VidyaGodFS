/* test_lzma.c - our LZMA family (lzmadec.c, lzmaenc.c): the decoders, and the encoders held to the bytes the reference
 * encoders made.
 *
 * KNOWN ANSWERS: the lengths and CRC-32s below (but ONES4's: see there) are of the bytes the LZMA SDK 9.20 (Lzma2Enc driven one sub-block at a
 * time, its single- and two-thread match finders; LzmaEncode) and liblzma 5.4.5 (its raw LZMA2 encoder at xz presets)
 * made from the inputs kat_make() makes (text, noise, structured bytes, long repeats; copy chunks at the start and
 * between chunks that keep their state; copies at exactly the distances the fast parsers compare with; a stream whose
 * last 3 bytes were seen just before, where the two-thread finder stops looking), measured once with those libraries built apart (they are not in the
 * repository). Every one must be made again exactly; each is decoded back by our decoders too.
 *
 * LZMA1STEP (one LZMA stream a piece at a time): every SDK920 and SDK4 one-shot answer made again by it, whole and from
 * a copy of the encoder taken after its first piece; an empty input; settings it refuses; an input that does not read.
 *
 * DECODERS: round trips, an LZMA stream with and without an end mark, an LZMA2 stream cut anywhere and fed a byte at a
 * time, and refusals: a damaged chunk, a truncated stream, an LZMA2 stream that does not reset its dictionary first or
 * whose first LZMA chunk has no properties, lc + lp above 4, a distance before the stream's start. None may crash. */
#include "ptest.h"
#include "lzmadec.h"
#include "lzmaenc.h"

#include <stdint.h>
#include <zlib.h>

/* the known-answer inputs: deterministic, a mix of text, structured binary, noise and long repeats */
static uint32_t kat_rng;
static uint32_t kat_rnd(void) { kat_rng = kat_rng * 1664525u + 1013904223u; return kat_rng >> 8; }
/* noise from the generator's top bits (its low ones repeat every 2^16) */
static unsigned char kat_noise(void) { return (unsigned char)(kat_rnd() >> 16); }
/* text-ish bytes with copies from exactly 513 or 32769 back and short re-uses of the last distance (the fast parsers
 * compare distances with 2^9 and 2^15) */
static void kat_dist_input(unsigned char *d, size_t n, uint32_t seed)
{
    kat_rng = seed;
    size_t i = 0, last = 1;
    while (i < n) {
        const unsigned k = kat_rnd() % 10;
        if (k < 4 || i < 40000) d[i++] = (unsigned char)('a' + kat_rnd() % 20);
        else if (k < 7) {
            const size_t back = (kat_rnd() & 1) ? 513 : 32769, l = 3 + kat_rnd() % 6;
            if (back > i) continue;
            last = back;
            for (size_t j = 0; j < l && i < n; ++j, ++i) d[i] = d[i - back];
        } else {
            const size_t l = 2 + kat_rnd() % 4;
            if (last > i) continue;
            for (size_t j = 0; j < l && i < n; ++j, ++i) d[i] = d[i - last];
            if (i < n) d[i++] = 'Z';
        }
    }
}
static void kat_input(unsigned char *d, size_t n, uint32_t seed)
{
    static const char *W[] = { "the ", "lzma ", "range ", "coder ", "match ", "finder ", "of ", "a ", "binary ", "tree\n", "and ", "chunk " };
    kat_rng = seed;
    size_t i = 0;
    while (i < n) {
        const unsigned mode = (unsigned)(i / 40000) % 4;
        if (mode == 0) { const char *w = W[kat_rnd() % 12]; for (size_t j = 0; w[j] && i < n; ++j) d[i++] = (unsigned char)w[j]; }
        else if (mode == 1) d[i++] = (unsigned char)kat_rnd();
        else if (mode == 2) { uint32_t v = (uint32_t)(i * 7 + (kat_rnd() & 3)); for (int j = 0; j < 4 && i < n; ++j) d[i++] = (unsigned char)(v >> (8 * j)); }
        else if (i > 1000) { size_t back = 1 + kat_rnd() % (i < 300000 ? i : 300000), l = 1 + kat_rnd() % 600; for (size_t j = 0; j < l && i < n; ++j, ++i) d[i] = d[i - back]; }
        else d[i++] = 'x';
    }
}

/* the known-answer inputs, by number */
#define KAT_INPUTS 6
static const size_t KAT_N[KAT_INPUTS] = { 1500000, 300000, 500000, 300000, 500000, 30000 };
static void kat_make(int k, unsigned char *d)
{
    switch (k) {
    case 0: kat_input(d, KAT_N[0], 77); break;
    case 1: kat_input(d, KAT_N[1], 78); break;
    case 2: /* 200 KB of the generator's low bits (they repeat every 64 KiB: one copy chunk), then the second input */
        kat_rng = 5;
        for (size_t i = 0; i < 200000; ++i) d[i] = (unsigned char)kat_rnd();
        kat_input(d + 200000, 300000, 78);
        break;
    case 3: kat_dist_input(d, KAT_N[3], 1); break;
    case 4: /* text, 200 KB of noise (copy chunks between LZMA chunks that keep their state), text */
        kat_input(d, 100000, 79);
        kat_rng = 9;
        for (size_t i = 0; i < 200000; ++i) d[100000 + i] = kat_noise();
        kat_input(d + 300000, 200000, 80);
        break;
    default: /* text whose last 3 bytes were seen 37 bytes before (the two-thread finder's end) */
        kat_input(d, KAT_N[5], 82);
        memcpy(d + KAT_N[5] - 40, "\x01\x02\x03", 3);
        memcpy(d + KAT_N[5] - 3, "\x01\x02\x03", 3);
        break;
    }
}

typedef struct { int input; unsigned prop; int fb, algo, bt, hb, mt, pad; size_t len; uint32_t crc; } kat_step;
static const kat_step STEPS[] = {
{ 0, 16, 64, 1, 1, 4, 1, 0, 215958, 0x3B2ADBBBu },
    { 0, 12, 5, 1, 1, 4, 2, 0, 314321, 0x79DA0C23u },
    { 0, 16, 32, 0, 0, 4, 1, 0, 255096, 0x6EF26595u },
    { 0, 12, 273, 1, 1, 2, 2, 0, 262525, 0x401B7574u },
    { 0, 14, 40, 1, 1, 3, 1, 0, 252708, 0x0A47F444u },
    { 0, 14, 40, 1, 1, 3, 2, 0, 252708, 0x0A47F444u },
    { 0, 18, 64, 1, 1, 4, 2, 0, 215883, 0x4A4C0B02u },
    { 0, 16, 64, 1, 1, 4, 2, 0, 215958, 0x3B2ADBBBu },
    { 1, 16, 64, 1, 1, 4, 1, 0, 80829, 0x8F423B47u },
    { 1, 12, 5, 1, 1, 4, 2, 0, 90582, 0x84A2FEC5u },
    { 1, 16, 32, 0, 0, 4, 1, 0, 87700, 0xFCDC781Du },
    { 1, 12, 273, 1, 1, 2, 2, 0, 80994, 0xDB9D7ED4u },
    { 1, 14, 40, 1, 1, 3, 1, 0, 80808, 0x6704F0EBu },
    { 1, 14, 40, 1, 1, 3, 2, 0, 80808, 0x6704F0EBu },
    { 1, 18, 64, 1, 1, 4, 2, 0, 80829, 0x8F423B47u },
    { 1, 16, 64, 1, 1, 4, 2, 0, 80829, 0x8F423B47u },
    { 2, 16, 64, 1, 1, 4, 1, 0, 98340, 0x55A1D5EBu },
    { 2, 12, 5, 1, 1, 4, 2, 0, 115768, 0xFB1FE178u },
    { 2, 16, 32, 0, 0, 4, 1, 0, 105028, 0x0EE04766u },
    { 2, 12, 273, 1, 1, 2, 2, 0, 106089, 0x082A87B2u },
    { 2, 14, 40, 1, 1, 3, 1, 0, 98313, 0x93C60354u },
    { 2, 14, 40, 1, 1, 3, 2, 0, 98313, 0x93C60354u },
    { 2, 18, 64, 1, 1, 4, 2, 0, 98340, 0x55A1D5EBu },
    { 2, 16, 64, 1, 1, 4, 2, 0, 98340, 0x55A1D5EBu },
    { 3, 16, 32, 0, 0, 4, 1, 0, 88397, 0x5638259Au },
    { 3, 14, 64, 0, 1, 4, 1, 0, 88958, 0x768E004Cu },
    { 4, 16, 64, 1, 1, 4, 1, 0, 292639, 0x4F14E5DCu },
    { 4, 16, 32, 1, 1, 4, 2, 0, 292647, 0xF763E56Fu },
    { 5, 16, 64, 1, 1, 4, 2, 0, 4386, 0xFFE6B266u },
    { 5, 16, 64, 1, 1, 4, 1, 0, 4386, 0xFFE6B266u },
};
typedef struct { int input, fb, em, dictlog; size_t len; uint32_t crc; } kat_one;
static const kat_one ONES[] = {
    { 0, 64, 1, 19, 252779, 0x420480C2u },
    { 0, 32, 0, 16, 641077, 0xB72793CDu },
    { 0, 273, 1, 20, 216006, 0x43781939u },
    { 1, 64, 1, 19, 80822, 0x30AF5403u },
    { 1, 32, 0, 16, 128844, 0x0585E992u },
    { 1, 273, 1, 20, 80906, 0xE427D688u },
    { 2, 64, 1, 19, 99248, 0x0549B82Cu },
    { 2, 32, 0, 16, 196352, 0x42614A71u },
    { 2, 273, 1, 20, 99311, 0xE7F1CC85u },
};
/* SDK4: LzmaEncode's decisions with the LZMA SDK 4.x's price table (lzma_sdk4_encode), dictionary 8 MiB as Unity 3.x's
 * web bundles have it. These answers were made by a second, separate build of the encoder (9.20's source with only its
 * table swapped for CPriceTables'), the one that made Zineth's octo.unity3d (Unity 3.5.0f1, 433,320 coded bytes) again
 * bit for bit; the two agree on every one. */
static const kat_one ONES4[] = {
    { 0, 273, 0, 23, 216074, 0xCCE1C840u },
    { 0, 273, 1, 23, 216081, 0x44009422u },
    { 0, 64, 0, 23, 216032, 0x8B471DF4u },
    { 0, 32, 1, 23, 217325, 0x5AB8AAF7u },
    { 1, 273, 0, 23, 80936, 0x0AD4459Fu },
    { 1, 64, 1, 23, 80834, 0xE7DDB966u },
    { 1, 32, 0, 23, 80822, 0x442BA134u },
};
typedef struct { int input; unsigned preset; size_t len; uint32_t crc; } kat_xz;
static const kat_xz XZS[] = {
    { 0, 0, 314262, 0x203ED3DBu },
    { 0, 1, 262180, 0xE1F23DEEu },
    { 0, 3, 242157, 0xD538F771u },
    { 0, 6, 215952, 0xAB83FDBDu },
    { 0, 25, 215966, 0x1BC0EEC3u },
    { 0, 21, 215914, 0xC97355D5u },
    { 1, 0, 90621, 0xE7877754u },
    { 1, 1, 89058, 0xE7610388u },
    { 1, 3, 84711, 0xA7F3A9BAu },
    { 1, 6, 80868, 0x048E9C4Fu },
    { 1, 25, 80913, 0x59FD1F27u },
    { 1, 21, 80938, 0x60DD6780u },
    { 2, 0, 115617, 0x7BDC3537u },
    { 2, 1, 106317, 0x019FC134u },
    { 2, 3, 101993, 0xF551141Eu },
    { 2, 6, 98233, 0xB05379B3u },
    { 2, 25, 98314, 0xA3F447F9u },
    { 2, 21, 98312, 0x3AE4802Eu },
    { 3, 0, 87795, 0xB243401Cu },
    { 3, 1, 88095, 0xB17A2765u },
    { 3, 2, 88467, 0x4E4BBE24u },
    { 3, 3, 88596, 0x6E8B346Fu },
    { 4, 6, 292596, 0x8A74E9A3u },
};

static unsigned char *IN[KAT_INPUTS];

typedef struct { const unsigned char *p; size_t n; } src;
static size_t src_read(void *a, uint64_t o, uint8_t *b, size_t n)
{
    const src *s = a;
    if (o >= s->n) return 0;
    if (n > s->n - o) n = (size_t)(s->n - o);
    memcpy(b, s->p + o, n);
    return n;
}

static unsigned char *step_encode(const unsigned char *d, size_t n, uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt, int hb, int mt, size_t *len)
{
    src s = { d, n };
    ptest_buf b = { 0 };
    Lzma2Step *e = Lzma2StepNew2(dict, lc, lp, pb, fb, algo, bt, hb, mt, src_read, &s, n);
    if (!e) return NULL;
    for (;;) {
        const uint8_t *o; size_t k; int end;
        if (Lzma2StepNext(e, &o, &k, &end)) { free(b.p); Lzma2StepFree(e); return NULL; }
        ptest_buf_write(&b, o, k);
        if (end) break;
    }
    Lzma2StepFree(e);
    *len = b.n;
    return b.p;
}

/* LZMA2 data decoded in pieces of `piece` input bytes and `opiece` output bytes; 1 when it gives d[0, n) back exactly
 * and ends where the data ends */
static int lz2_back(const unsigned char *c, size_t cn, uint32_t dict, const unsigned char *d, size_t n, size_t piece, size_t opiece)
{
    lz2dec *z = lz2dec_new(dict);
    if (!z) return 0;
    unsigned char *o = malloc(n + 1);
    size_t ip = 0, op = 0;
    int r = LZ2_MORE, ok = 0;
    for (int guard = 0; guard < 100000000 && r == LZ2_MORE; ++guard) {
        size_t il = cn - ip < piece ? cn - ip : piece, ol = n + 1 - op < opiece ? n + 1 - op : opiece;
        r = lz2dec_run(z, c + ip, &il, o + op, &ol);
        ip += il; op += ol;
        if (r == LZ2_MORE && il == 0 && ol == 0 && ip == cn) break;
    }
    ok = r == LZ2_END && ip == cn && op == n && !memcmp(o, d, n) && lz2dec_in(z) == cn && lz2dec_out(z) == n;
    free(o);
    lz2dec_free(z);
    return ok;
}

/* 1 when LZMA2 data is refused (or, damaged in a way no check sees, decodes to other bytes), never a crash */
static int lz2_refused(const unsigned char *c, size_t cn, uint32_t dict, const unsigned char *d, size_t n)
{
    lz2dec *z = lz2dec_new(dict);
    unsigned char *o = malloc(n + 65536);
    size_t il = cn, ol = n + 65536;
    const int r = lz2dec_run(z, c, &il, o, &ol);
    const int same = r == LZ2_END && ol == n && !memcmp(o, d, n);
    free(o);
    lz2dec_free(z);
    return !same;
}

/* 1 when LZMA2 data is refused outright */
static int lz2_err(const unsigned char *c, size_t cn, uint32_t dict)
{
    lz2dec *z = lz2dec_new(dict);
    unsigned char *o = malloc(4u << 20);
    int r = LZ2_MORE;
    size_t ip = 0;
    while (r == LZ2_MORE && ip < cn) {
        size_t il = cn - ip, ol = 4u << 20;
        r = lz2dec_run(z, c + ip, &il, o, &ol);
        ip += il;
        if (!il && !ol) break;
    }
    free(o);
    lz2dec_free(z);
    return r == LZ2_ERR;
}

/* a tiny range coder for hand-made streams whose every bit has its own fresh probability (1/2) */
typedef struct { uint64_t low; uint32_t range; unsigned char cache; uint64_t csize; unsigned char *o; size_t n; } hrc;
static void hrc_shift(hrc *r)
{
    if ((uint32_t)r->low < 0xFF000000u || (r->low >> 32)) {
        unsigned char t = r->cache;
        do { r->o[r->n++] = (unsigned char)(t + (r->low >> 32)); t = 0xFF; } while (--r->csize);
        r->cache = (unsigned char)(r->low >> 24);
    }
    r->csize++;
    r->low = (r->low & 0xFFFFFF) << 8;
}
static void hrc_bits(hrc *r, uint32_t v, int nbits)
{
    while (nbits--) {
        const uint32_t bound = (r->range >> 11) * 1024;
        if ((v >> nbits) & 1) { r->low += bound; r->range -= bound; } else r->range = bound;
        while (r->range < (1u << 24)) { r->range <<= 8; hrc_shift(r); }
    }
}

static void test_known_answers(void)
{
    for (size_t i = 0; i < sizeof STEPS / sizeof STEPS[0]; ++i) {
        const kat_step *k = &STEPS[i];
        const uint32_t dict = (2u | (k->prop & 1)) << (k->prop / 2 + 11);
        size_t len = 0;
        unsigned char *c = step_encode(IN[k->input], KAT_N[k->input], dict, 3, 0, 2, k->fb, k->algo, k->bt, k->hb, k->mt, &len);
        CHECK(c != NULL);
        if (!c) continue;
        const uint32_t crc = (uint32_t)crc32(0, c, (uInt)len);
        CHECK(len == k->len && crc == k->crc);
        if (len != k->len || crc != k->crc)
            fprintf(stderr, "  SDK920 LZMA2 input %d prop %u fb %d algo %d bt %d hb %d threads %d: %zu bytes %08X, want %zu %08X\n", k->input, k->prop,
                    k->fb, k->algo, k->bt, k->hb, k->mt, len, crc, k->len, k->crc);
        CHECK(lz2_back(c, len, dict, IN[k->input], KAT_N[k->input], 1u << 30, 1u << 30));
        free(c);
    }
    for (size_t i = 0; i < sizeof ONES / sizeof ONES[0]; ++i) {
        const kat_one *k = &ONES[i];
        const size_t n = KAT_N[k->input], cap = n * 2 + 65536;
        unsigned char *c = malloc(cap + 5), *o = malloc(n + 1);
        size_t len = cap, ol = 0, used = 0;
        int st = 0;
        CHECK(lzma_sdk920_encode(IN[k->input], n, 1u << k->dictlog, 3, 0, 2, k->fb, 1, 1, 4, k->em, c, c + 5, &len) == 0);
        const uint32_t crc = (uint32_t)crc32(0, c, (uInt)(len + 5));
        CHECK(len + 5 == k->len && crc == k->crc);
        if (len + 5 != k->len || crc != k->crc) fprintf(stderr, "  SDK920 LZMA input %d fb %d mark %d: %zu bytes %08X, want %zu %08X\n", k->input, k->fb, k->em, len + 5, crc, k->len, k->crc);
        CHECK(lzma1_decode_mem(c, c + 5, len, o, n, LZ1_EXACT, &ol, &used, &st) == 0 && ol == n && used == len && !memcmp(o, IN[k->input], n) &&
              st == (k->em ? LZ1_STATUS_MARK : LZ1_STATUS_NOMARK));
        /* UNTIL (as Inno reads its setup blocks): the same bytes; with a mark it stops at the mark */
        CHECK(lzma1_decode_mem(c, c + 5, len, o, n + 1, LZ1_UNTIL, &ol, &used, &st) == 0 && ol == n && !memcmp(o, IN[k->input], n) &&
              st == (k->em ? LZ1_STATUS_MARK : LZ1_STATUS_NOMARK));
        /* one byte short of room: EXACT refuses a stream that goes on */
        CHECK(lzma1_decode_mem(c, c + 5, len, o, n - 1, LZ1_EXACT, &ol, &used, &st) != 0);
        /* truncated: refused */
        CHECK(lzma1_decode_mem(c, c + 5, len - 7, o, n, LZ1_EXACT, &ol, &used, &st) != 0);
        free(c); free(o);
    }
    for (size_t i = 0; i < sizeof ONES4 / sizeof ONES4[0]; ++i) {
        const kat_one *k = &ONES4[i];
        const size_t n = KAT_N[k->input], cap = n * 2 + 65536;
        unsigned char *c = malloc(cap + 5), *o = malloc(n + 1);
        size_t len = cap, ol = 0, used = 0;
        int st = 0;
        CHECK(lzma_sdk4_encode(IN[k->input], n, 1u << k->dictlog, 3, 0, 2, k->fb, 1, 1, 4, k->em, c, c + 5, &len) == 0);
        const uint32_t crc = (uint32_t)crc32(0, c, (uInt)(len + 5));
        CHECK(len + 5 == k->len && crc == k->crc);
        if (len + 5 != k->len || crc != k->crc) fprintf(stderr, "  SDK4 LZMA input %d fb %d mark %d: %zu bytes %08X, want %zu %08X\n", k->input, k->fb, k->em, len + 5, crc, k->len, k->crc);
        CHECK(lzma1_decode_mem(c, c + 5, len, o, n, LZ1_EXACT, &ol, &used, &st) == 0 && ol == n && used == len && !memcmp(o, IN[k->input], n));
        free(c); free(o);
    }
    /* Lzma1Step: the one-shot answers, a piece at a time, and from a copy taken after the first piece */
    for (int set = 0; set < 2; ++set) {
        const kat_one *ks = set ? ONES4 : ONES;
        const size_t nk = set ? sizeof ONES4 / sizeof ONES4[0] : sizeof ONES / sizeof ONES[0];
        for (size_t i = 0; i < nk; ++i) {
            const kat_one *k = &ks[i];
            src s = { IN[k->input], KAT_N[k->input] };
            Lzma1Step *e = Lzma1StepNew(set, 1u << k->dictlog, 3, 0, 2, k->fb, 1, 1, 4, k->em, src_read, &s, s.n);
            CHECK(e != NULL);
            if (!e) continue;
            const unsigned char props[5] = { 93, 0, 0, (unsigned char)((1u << k->dictlog) >> 16), (unsigned char)((1u << k->dictlog) >> 24) };
            ptest_buf b = { 0 }, b2 = { 0 };
            ptest_buf_write(&b, props, 5);
            Lzma1Step *copy = NULL;
            size_t copy_at = 0;
            int end = 0, pieces = 0, bad = 0;
            while (!end) {
                const uint8_t *o; size_t q;
                if (Lzma1StepNext(e, &o, &q, &end)) { bad = 1; break; }
                ptest_buf_write(&b, o, q);
                if (++pieces == 1 && !end) { copy = Lzma1StepClone(e); copy_at = b.n; CHECK(copy != NULL && Lzma1StepMemory(copy) > (1u << k->dictlog)); }
            }
            CHECK(!bad && Lzma1StepOut(e) + 5 == b.n);
            const uint32_t crc = (uint32_t)crc32(0, b.p, (uInt)b.n);
            CHECK(b.n == k->len && crc == k->crc);
            if (b.n != k->len || crc != k->crc) fprintf(stderr, "  Lzma1Step %s input %d fb %d mark %d: %zu bytes %08X, want %zu %08X\n", set ? "SDK4" : "SDK920", k->input, k->fb, k->em, b.n, crc, k->len, k->crc);
            if (copy) {
                ptest_buf_write(&b2, b.p, copy_at);
                for (end = 0; !end;) {
                    const uint8_t *o; size_t q;
                    if (Lzma1StepNext(copy, &o, &q, &end)) { bad = 1; break; }
                    ptest_buf_write(&b2, o, q);
                }
                CHECK(!bad && b2.n == b.n && memcmp(b2.p, b.p, b.n) == 0);
                Lzma1StepFree(copy);
            }
            CHECK(pieces > 1 || KAT_N[k->input] < (1u << 20));
            Lzma1StepFree(e);
            free(b.p); free(b2.p);
        }
    }
    {
        /* an empty input: the one-shot's bytes (the coder's flush, and the end mark when asked) */
        for (int em = 0; em < 2; ++em) {
            unsigned char c[64], pr[5];
            size_t len = sizeof c;
            CHECK(lzma_sdk920_encode((const unsigned char *)"", 0, 1u << 16, 3, 0, 2, 64, 1, 1, 4, em, pr, c, &len) == 0);
            src s = { (const unsigned char *)"", 0 };
            Lzma1Step *e = Lzma1StepNew(0, 1u << 16, 3, 0, 2, 64, 1, 1, 4, em, src_read, &s, 0);
            ptest_buf b = { 0 };
            int end = 0, bad = 0;
            while (e && !end) { const uint8_t *o; size_t q; if (Lzma1StepNext(e, &o, &q, &end)) { bad = 1; break; } ptest_buf_write(&b, o, q); }
            CHECK(e && !bad && b.n == len && memcmp(b.p, c, len) == 0);
            /* once ended, it stays ended */
            const uint8_t *o; size_t q;
            CHECK(e && Lzma1StepNext(e, &o, &q, &end) == 0 && end && q == 0);
            Lzma1StepFree(e);
            free(b.p);
        }
        /* settings the SDK refuses */
        CHECK(Lzma1StepNew(0, 1u << 16, 9, 0, 2, 64, 1, 1, 4, 0, src_read, NULL, 0) == NULL);
        CHECK(Lzma1StepNew(0, 1u << 31, 3, 0, 2, 64, 1, 1, 4, 0, src_read, NULL, 0) == NULL);
        /* an input that is shorter than it says: an error, not a crash */
        src s = { IN[0], 300000 };
        Lzma1Step *e = Lzma1StepNew(0, 1u << 16, 3, 0, 2, 64, 1, 1, 4, 0, src_read, &s, 3000000);
        int end = 0, r = 0;
        for (int guard = 0; e && !end && guard < 100 && r == 0; ++guard) { const uint8_t *o; size_t q; r = Lzma1StepNext(e, &o, &q, &end); }
        CHECK(e && r != 0);
        Lzma1StepFree(e);
    }
    for (size_t i = 0; i < sizeof XZS / sizeof XZS[0]; ++i) {
        const kat_xz *k = &XZS[i];
        const size_t n = KAT_N[k->input];
        xz545_lzma2 *x = xz545_lzma2_new(k->preset);
        CHECK(x != NULL);
        if (!x) continue;
        ptest_buf b = { 0 };
        unsigned char ob[3001];
        size_t ip = 0;
        /* fed in odd pieces and drained in small ones: the bytes do not depend on either */
        for (int guard = 0; guard < 10000000; ++guard) {
            size_t il = n - ip < 77777 ? n - ip : 77777, ol = sizeof ob;
            const int r = xz545_lzma2_code(x, IN[k->input] + ip, &il, ob, &ol, ip + il == n);
            ip += il;
            ptest_buf_write(&b, ob, ol);
            if (r != 0) { CHECK(r == 1); break; }
        }
        xz545_lzma2_free(x);
        const uint32_t crc = (uint32_t)crc32(0, b.p, (uInt)b.n);
        CHECK(b.n == k->len && crc == k->crc);
        if (b.n != k->len || crc != k->crc) fprintf(stderr, "  XZ545 input %d preset %u: %zu bytes %08X, want %zu %08X\n", k->input, k->preset, b.n, crc, k->len, k->crc);
        CHECK(lz2_back(b.p, b.n, xz545_preset_dict(k->preset), IN[k->input], n, 1u << 30, 1u << 30));
        free(b.p);
    }
}

static void test_decoders(void)
{
    /* an LZMA2 stream with uncompressed and LZMA chunks (200 KB of noise, then 300 KB of the second input), decoded in
     * every piece size */
    const size_t n = KAT_N[2];
    const unsigned char *d = IN[2];
    size_t len = 0;
    unsigned char *c = step_encode(d, n, 1u << 16, 3, 0, 2, 32, 1, 1, 4, 1, &len);
    CHECK(c && len > 100);
    int copies = 0, lzmas = 0;
    for (size_t i = 0; c && i < len && c[i];) {
        if (c[i] < 3) { copies++; i += 3 + ((size_t)c[i + 1] << 8 | c[i + 2]) + 1; }
        else { lzmas++; i += (c[i] >= 0xC0 ? 6 : 5) + ((size_t)c[i + 3] << 8 | c[i + 4]) + 1; }
    }
    CHECK(copies > 0 && lzmas > 1);
    static const size_t P[][2] = { { 1, 1u << 30 }, { 7, 13 }, { 4096, 1 }, { 65536 + 3, 65536 }, { 1u << 30, 100003 } };
    for (size_t i = 0; c && i < sizeof P / sizeof P[0]; ++i) CHECK(lz2_back(c, len, 1u << 16, d, n, P[i][0], P[i][1]));
    /* a dictionary smaller than the data: the window wraps */
    size_t len2 = 0;
    unsigned char *c2 = step_encode(d, n, 4096, 3, 0, 2, 32, 1, 1, 4, 1, &len2);
    CHECK(c2 && lz2_back(c2, len2, 4096, d, n, 1000, 999));
    free(c2);
    if (c) {
        /* damaged anywhere: refused or other bytes, never a crash */
        unsigned char *m = malloc(len);
        int refused = 0;
        for (size_t at = 0; at < len; at += 997) {
            memcpy(m, c, len);
            m[at] ^= 0x5A;
            refused += lz2_refused(m, len, 1u << 16, d, n);
        }
        CHECK(refused >= (int)(len / 997));
        /* truncated: refused */
        CHECK(lz2_refused(c, len / 2, 1u << 16, d, n));
        CHECK(lz2_refused(c, len - 1, 1u << 16, d, n));
        /* the first chunk must reset the dictionary; the first LZMA chunk must give properties */
        memcpy(m, c, len);
        if (m[0] >= 0xE0) { m[0] = (unsigned char)(m[0] - 0x20); CHECK(lz2_refused(m, len, 1u << 16, d, n)); m[0] = (unsigned char)(m[0] - 0x40); CHECK(lz2_refused(m, len, 1u << 16, d, n)); }
        else if (m[0] == 1) { m[0] = 2; CHECK(lz2_refused(m, len, 1u << 16, d, n)); }
        /* lc + lp above 4 */
        memcpy(m, c, len);
        if (m[0] >= 0xC0) { m[5] = 4 + 9 * 1; CHECK(lz2_refused(m, len, 1u << 16, d, n)); }
        free(m);
    }
    free(c);
    /* an LZMA stream whose first match reaches before its start, and one whose first symbol is a rep: refused */
    {
        unsigned char props[5] = { 93, 0, 0, 1, 0 }, out[64];
        static const unsigned char bad1[] = { 0, 0xFF, 0xFF, 0xFF, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        size_t ol, used; int st;
        CHECK(lzma1_decode_mem(props, bad1, sizeof bad1, out, sizeof out, LZ1_EXACT, &ol, &used, &st) != 0);
        CHECK(lzma1_decode_mem(props, bad1, sizeof bad1, out, sizeof out, LZ1_UNTIL, &ol, &used, &st) != 0 || ol == 0);
        unsigned char badp[5] = { 225, 0, 0, 1, 0 };
        CHECK(lzma1_decode_mem(badp, bad1, sizeof bad1, out, sizeof out, LZ1_EXACT, &ol, &used, &st) != 0);
        static const unsigned char notzero[] = { 1, 0, 0, 0, 0, 0, 0, 0 };
        CHECK(lzma1_decode_mem(props, notzero, sizeof notzero, out, sizeof out, LZ1_UNTIL, &ol, &used, &st) != 0);
    }
    /* hand-made LZMA: the literal 'a', then a match of 2 at distance 4 (only 1 byte before it): refused */
    {
        unsigned char st[64], out[8], props[5] = { 93, 0, 0, 1, 0 };
        hrc r = { 0, 0xFFFFFFFFu, 0, 1, st, 0 };
        hrc_bits(&r, 0, 1); hrc_bits(&r, 'a', 8);                       /* is_match 0, the literal */
        hrc_bits(&r, 1, 1); hrc_bits(&r, 0, 1); hrc_bits(&r, 0, 1);     /* is_match 1, is_rep 0, length choice 0 */
        hrc_bits(&r, 0, 3); hrc_bits(&r, 3, 6);                         /* length 2, distance slot 3 */
        for (int i = 0; i < 5; ++i) hrc_shift(&r);
        size_t ol, used; int sts;
        CHECK(lzma1_decode_mem(props, st, r.n, out, 3, LZ1_EXACT, &ol, &used, &sts) != 0);
        CHECK(lzma1_decode_mem(props, st, r.n, out, sizeof out, LZ1_UNTIL, &ol, &used, &sts) != 0);
        /* the same with the match at distance 1 (slot 0): it decodes, "aaa" */
        hrc r2 = { 0, 0xFFFFFFFFu, 0, 1, st, 0 };
        hrc_bits(&r2, 0, 1); hrc_bits(&r2, 'a', 8); hrc_bits(&r2, 1, 1); hrc_bits(&r2, 0, 1); hrc_bits(&r2, 0, 1);
        hrc_bits(&r2, 0, 3); hrc_bits(&r2, 0, 6);
        for (int i = 0; i < 5; ++i) hrc_shift(&r2);
        CHECK(lzma1_decode_mem(props, st, r2.n, out, 3, LZ1_EXACT, &ol, &used, &sts) == 0 && ol == 3 && !memcmp(out, "aaa", 3));
    }
    /* LZMA2 streams that must be refused outright: a chunk that claims one coded byte more than it uses, a first LZMA
     * chunk that does not reset the dictionary */
    {
        size_t len = 0;
        unsigned char *c = step_encode(IN[1], 20000, 1u << 16, 3, 0, 2, 32, 1, 1, 4, 1, &len);
        CHECK(c && c[0] >= 0xE0 && len > 10);
        if (c) {
            const size_t pk = ((size_t)c[3] << 8 | c[4]) + 1, end = 6 + pk;
            CHECK(!lz2_err(c, len, 1u << 16));
            unsigned char *m = malloc(len + 1);
            memcpy(m, c, end);
            m[3] = (unsigned char)(pk >> 8); m[4] = (unsigned char)pk;           /* pk + 1 - 1 */
            m[end] = 0;
            memcpy(m + end + 1, c + end, len - end);
            CHECK(lz2_err(m, len + 1, 1u << 16));
            memcpy(m, c, len);
            m[0] = (unsigned char)(m[0] - 0x20);                                 /* properties, no dictionary reset */
            CHECK(lz2_err(m, len, 1u << 16));
            free(m);
        }
        free(c);
    }
    /* empty inputs */
    {
        size_t len0 = 0;
        unsigned char *c0 = step_encode((const unsigned char *)"", 0, 1u << 16, 3, 0, 2, 64, 1, 1, 4, 2, &len0);
        CHECK(c0 && len0 == 1 && c0[0] == 0);
        free(c0);
        xz545_lzma2 *x = xz545_lzma2_new(6);
        unsigned char o[16]; size_t il = 0, ol = sizeof o;
        CHECK(x && xz545_lzma2_code(x, NULL, &il, o, &ol, 1) == 1 && ol == 1 && o[0] == 0);
        xz545_lzma2_free(x);
        CHECK(xz545_lzma2_new(10) == NULL && xz545_lzma2_new(6 | 32) == NULL && xz545_preset_dict(6) == (8u << 20));
        CHECK(Lzma2StepNew(1u << 16, 9, 0, 2, 64, 1, 1, 4, src_read, NULL, 0) == NULL);
        CHECK(Lzma2StepNew2(1u << 16, 3, 0, 2, 64, 1, 1, 4, 3, src_read, NULL, 0) == NULL);
    }
}

int main(void)
{
    for (int k = 0; k < KAT_INPUTS; ++k) { IN[k] = malloc(KAT_N[k]); kat_make(k, IN[k]); }
    test_known_answers();
    test_decoders();
    for (int k = 0; k < KAT_INPUTS; ++k) free(IN[k]);
    return PTEST_DONE();
}
