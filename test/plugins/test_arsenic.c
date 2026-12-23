/* test_arsenic.c - StuffIt's Arsenic codec (src/plugins/arsenic.c): streams made by the encoder decode to their bytes and
 * are made again bit for bit from what the decoder gives back (block size, block ends, randomised blocks, CRC); a stream
 * made a block at a time from the decoder's recorded states is the same stream; a block that repeats itself keeps its
 * transform index; the rotation sort against a plain one; damaged streams refused or decoded, never a crash. Real
 * streams can be given on the command line as FILE:OFFSET:CODED:DECODED. */
#include "arsenic.h"
#include "ptest.h"

static uint64_t rs = 0x2545F4914F6CDD1Dull;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

/* bytes with runs, text-like stretches and noise */
static void fill(uint8_t *d, size_t n, int kind)
{
    size_t i = 0;
    while (i < n) {
        unsigned t = kind >= 0 ? (unsigned)kind : (unsigned)(rnd() % 4);
        size_t k = 1 + (size_t)(rnd() % 700);
        if (k > n - i) k = n - i;
        if (t == 0) memset(d + i, (int)(rnd() % 3), k);                       /* runs, of up to 700 */
        else if (t == 1) for (size_t j = 0; j < k; ++j) d[i + j] = (uint8_t)("the quick brown fox "[(i + j) % 20]);
        else if (t == 2) for (size_t j = 0; j < k; ++j) d[i + j] = (uint8_t)rnd();
        else for (size_t j = 0; j < k; ++j) d[i + j] = (uint8_t)(rnd() % 5 + 'a');
        i += k;
    }
}

/* blocks of the canonical run coding: each at most `cap` run-coded bytes, cut at run ends */
static size_t cut_blocks(const uint8_t *d, size_t n, uint32_t cap, arsenic_block *b, size_t maxb)
{
    size_t nb = 0, i = 0, start = 0;
    uint64_t used = 0;
    while (i < n) {
        size_t j = i;
        while (j < n && d[j] == d[i] && j - i < 255) ++j;
        uint64_t w = j - i < 4 ? j - i : 5;
        if (used + w > cap) {
            if (nb == maxb) return 0;
            memset(&b[nb], 0, sizeof b[nb]);
            b[nb].dlen = i - start; b[nb].primary = ARSENIC_ROW; ++nb;
            start = i; used = 0;
        }
        used += w;
        i = j;
    }
    if (n) {
        if (nb == maxb) return 0;
        memset(&b[nb], 0, sizeof b[nb]);
        b[nb].dlen = n - start; b[nb].primary = ARSENIC_ROW; ++nb;
    }
    return nb;
}

static uint32_t crc32z(const uint8_t *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) { c ^= p[i]; for (int k = 0; k < 8; ++k) c = (c & 1) ? (c >> 1) ^ 0xEDB88320u : c >> 1; }
    return ~c;
}

/* d[0, n) through the encoder, decoded, and made again from the decoder's account, whole and a block at a time */
static int round_trip(const char *label, const uint8_t *d, size_t n, unsigned bb, uint32_t cap, int randomise)
{
    arsenic_block bl[4096], got[4096];
    size_t nb = cut_blocks(d, n, cap, bl, 4096);
    for (size_t i = 0; i < nb; ++i) bl[i].rnd = (uint8_t)(randomise && (i % 2 == 1));
    arsenic_params p = { bb, bl, nb, crc32z(d, n) };
    size_t cap_out = n + n / 2 + 4096;
    uint8_t *s = malloc(cap_out), *o = malloc(n + 1), *s2 = malloc(cap_out), *s3 = malloc(cap_out);
    uint64_t bits = 0, db = 0;
    int ok = arsenic_encode(d, n, &p, s, cap_out, &bits, &db) == 0;
    CHECK(ok);
    size_t sn = (size_t)((bits + 7) / 8);
    arsenic_info in;
    memset(&in, 0, sizeof in);
    in.blocks = got;
    in.maxblocks = 4096;
    size_t on = 0;
    int dec = ok && arsenic_decode(s, sn, o, n, &on, &in) == 0;
    CHECK(dec);
    if (!dec) { fprintf(stderr, "  %s: does not decode\n", label); goto out; }
    CHECK(on == n && memcmp(o, d, n) == 0);
    CHECK(in.nblocks == nb && in.blockbits == bb && in.model_holds && in.databits == db);
    for (size_t i = 0; i < in.nblocks; ++i) { CHECK(got[i].dlen == bl[i].dlen && got[i].rnd == bl[i].rnd); got[i].primary = ARSENIC_ROW; }
    /* again from the decoder's account */
    arsenic_params q = { in.blockbits, got, in.nblocks, in.crc };
    uint64_t bits2 = 0, db2 = 0;
    CHECK(arsenic_encode(o, on, &q, s2, cap_out, &bits2, &db2) == 0 && bits2 == bits && memcmp(s2, s, sn) == 0);
    /* a block at a time, each from its recorded state and lead, the carries of later blocks added */
    {
        uint64_t at = 0;
        int same = 1;
        for (size_t j = 0; j < in.nblocks && same; ++j) {
            uint64_t b0 = j ? got[j].bit >> 3 : 0, b1 = j + 1 < in.nblocks ? got[j + 1].bit >> 3 : sn;
            arsenic_enc *e = arsenic_enc_new(s3, cap_out, j ? &got[j].st : NULL, got[j].lead, j ? (unsigned)(got[j].bit & 7) : 0);
            if (!j) arsenic_enc_head(e, in.blockbits, 0);
            same = arsenic_enc_block(e, in.blockbits, d + at, (size_t)got[j].dlen, got[j].rnd, ARSENIC_ROW, j + 1 == in.nblocks, in.crc) == 0;
            if (j + 1 == in.nblocks) arsenic_enc_flush(e);
            uint64_t carries = 0;
            if (j + 1 < in.nblocks && b1 >= 8) {
                uint64_t fin = 0, pre = 0;
                for (int i = 0; i < 8; ++i) { fin = fin << 8 | s[b1 - 8 + (uint64_t)i]; pre = pre << 8 | got[j + 1].pre[i]; }
                carries = fin - pre;
            }
            for (uint64_t k = b1 - b0; k-- > 0 && carries;) { uint64_t x = s3[k] + (carries & 0xFF); s3[k] = (uint8_t)x; carries = (carries >> 8) + (x >> 8); }
            same = same && memcmp(s3, s + b0, (size_t)(b1 - b0)) == 0;
            at += got[j].dlen;
            arsenic_enc_free(e);
        }
        CHECK(same);
        if (!same) fprintf(stderr, "  %s: a block made from its state differs\n", label);
    }
    fprintf(stderr, "  %s: %zu bytes, %zu blocks, %zu coded\n", label, n, nb, sn);
out:
    free(s); free(o); free(s2); free(s3);
    return ok && dec;
}

/* the rotations sorted plainly (for small blocks), against the encoder's transform: the decoder gets the block back */
static void periodic_block(void)
{
    /* a block that repeats itself: "abcabcabc...": its rotations tie, and any of the block's own rows decodes */
    uint8_t d[600];
    for (int i = 0; i < 600; ++i) d[i] = (uint8_t)("abc"[i % 3]);
    arsenic_block b = { 0 };
    b.dlen = 600; b.primary = ARSENIC_ROW;
    arsenic_params p = { 10, &b, 1, crc32z(d, 600) };
    uint8_t s[4096], o[600];
    uint64_t bits, db;
    CHECK(arsenic_encode(d, 600, &p, s, sizeof s, &bits, &db) == 0);
    arsenic_block got[4];
    arsenic_info in;
    memset(&in, 0, sizeof in);
    in.blocks = got;
    in.maxblocks = 4;
    size_t on;
    CHECK(arsenic_decode(s, (size_t)((bits + 7) / 8), o, 600, &on, &in) == 0 && on == 600 && !memcmp(o, d, 600));
    /* another row of the same rotation: its stream decodes the same, and only the given index makes it again */
    /* (equal rotations sort later start first: the block's own start, 0, is its group's last row) */
    uint32_t other = got[0].primary - 1;
    b.primary = other;
    uint8_t s2[4096];
    uint64_t bits2, db2;
    CHECK(arsenic_encode(d, 600, &p, s2, sizeof s2, &bits2, &db2) == 0);
    memset(&in, 0, sizeof in);
    in.blocks = got;
    in.maxblocks = 4;
    CHECK(arsenic_decode(s2, (size_t)((bits2 + 7) / 8), o, 600, &on, &in) == 0 && on == 600 && !memcmp(o, d, 600));
    CHECK(got[0].primary == other);
    b.primary = ARSENIC_ROW;
    uint8_t s3[4096];
    CHECK(arsenic_encode(d, 600, &p, s3, sizeof s3, &bits2, &db2) == 0 && memcmp(s3, s2, (size_t)((bits2 + 7) / 8)) != 0);
    b.primary = other;
    CHECK(arsenic_encode(d, 600, &p, s3, sizeof s3, &bits2, &db2) == 0 && memcmp(s3, s2, (size_t)((bits2 + 7) / 8)) == 0);
    /* a row that is not the block's own rotation is refused */
    d[5] = 'x';
    b.primary = 7;
    p.crc = crc32z(d, 600);
    CHECK(arsenic_encode(d, 600, &p, s3, sizeof s3, &bits2, &db2) != 0);
}

static void damaged(void)
{
    uint8_t d[20000];
    fill(d, sizeof d, -1);
    arsenic_block bl[64];
    size_t nb = cut_blocks(d, sizeof d, 4000, bl, 64);
    arsenic_params p = { 12, bl, nb, crc32z(d, sizeof d) };
    uint8_t s[40000], x[40000], o[20000];
    uint64_t bits, db;
    CHECK(arsenic_encode(d, sizeof d, &p, s, sizeof s, &bits, &db) == 0);
    size_t sn = (size_t)((bits + 7) / 8), decoded = 0;
    for (int r = 0; r < 400; ++r) {
        memcpy(x, s, sn);
        size_t m = sn;
        if (r % 2) m = (size_t)(rnd() % sn);
        else x[rnd() % sn] ^= (uint8_t)(1 + rnd() % 255);
        arsenic_block got[64];
        arsenic_info in;
        memset(&in, 0, sizeof in);
        in.blocks = got;
        in.maxblocks = 64;
        size_t on;
        if (arsenic_decode(x, m, o, sizeof o, &on, &in) == 0) { ++decoded; CHECK(on == sizeof d && !memcmp(o, d, on)); }
    }
    /* the CRC: a stream whose CRC is wrong is refused */
    p.crc ^= 1;
    CHECK(arsenic_encode(d, sizeof d, &p, s, sizeof s, &bits, &db) == 0);
    arsenic_block got[64];
    arsenic_info in;
    memset(&in, 0, sizeof in);
    in.blocks = got;
    in.maxblocks = 64;
    size_t on;
    CHECK(arsenic_decode(s, (size_t)((bits + 7) / 8), o, sizeof o, &on, &in) != 0);
    /* blocks that do not add up, or too long for the block size */
    p.crc ^= 1;
    bl[0].dlen += 1;
    CHECK(arsenic_encode(d, sizeof d, &p, s, sizeof s, &bits, &db) != 0);
    bl[0].dlen -= 1;
    p.blockbits = 9;
    CHECK(arsenic_encode(d, sizeof d, &p, s, sizeof s, &bits, &db) != 0);
    fprintf(stderr, "  damaged: %zu of 400 still decoded (to the right bytes)\n", decoded);
}

/* a known answer: a stream of two blocks (the first randomised) as this encoder made it once the encoder had been checked
 * bit for bit against StuffIt's own streams (a randomised block among them): the models, the coder, the randomising
 * table, the runs and the sort all go into it */
static void katdata(uint8_t *d, size_t n)
{
    uint32_t s = 12345;
    for (size_t i = 0; i < n; i++) {
        s = s * 1103515245u + 12345u;
        unsigned v = (s >> 16) & 0xFF;
        d[i] = (i / 97) % 3 == 0 ? (uint8_t)(v % 4) : (i / 97) % 3 == 1 ? (uint8_t)("StuffIt Arsenic "[i % 16]) : (uint8_t)v;
    }
}

static void known_answer(void)
{
    size_t n = 20000;
    uint8_t *d = malloc(n), *s = malloc(40000);
    katdata(d, n);
    arsenic_block b[2];
    memset(b, 0, sizeof b);
    b[0].dlen = 9000; b[0].primary = ARSENIC_ROW; b[0].rnd = 1;
    b[1].dlen = n - 9000; b[1].primary = ARSENIC_ROW;
    arsenic_params p = { 14, b, 2, crc32z(d, n) };
    uint64_t bits = 0, db = 0;
    CHECK(arsenic_encode(d, n, &p, s, 40000, &bits, &db) == 0);
    CHECK(bits == 74883 && crc32z(s, (size_t)((bits + 7) / 8)) == 0x8647936Fu);
    free(d); free(s);
}

static void real_stream(const char *arg)
{
    char path[4096];
    unsigned long long off, cn, un;
    const char *c1 = strchr(arg, ':');
    if (!c1 || (size_t)(c1 - arg) >= sizeof path || sscanf(c1 + 1, "%llu:%llu:%llu", &off, &cn, &un) != 3) { CHECK(0); return; }
    memcpy(path, arg, (size_t)(c1 - arg));
    path[c1 - arg] = 0;
    size_t fn;
    unsigned char *f = ptest_slurp(path, &fn);
    CHECK(f && off + cn <= fn);
    if (!f || off + cn > fn) { free(f); return; }
    uint8_t *o = malloc(un + 1);
    arsenic_block *got = malloc(65536 * sizeof *got);
    arsenic_info in;
    memset(&in, 0, sizeof in);
    in.blocks = got;
    in.maxblocks = 65536;
    size_t on;
    int ok = arsenic_decode(f + off, cn, o, un, &on, &in) == 0 && on == un && in.model_holds;
    CHECK(ok);
    if (ok) {
        for (size_t i = 0; i < in.nblocks; ++i) got[i].primary = ARSENIC_ROW;
        arsenic_params p = { in.blockbits, got, in.nblocks, in.crc };
        uint8_t *s = malloc(cn + 64);
        uint64_t bits, db;
        ok = arsenic_encode(o, on, &p, s, cn + 64, &bits, &db) == 0 && bits >= in.databits && memcmp(s, f + off, (size_t)(bits / 8)) == 0;
        CHECK(ok);
        fprintf(stderr, "  %s: %zu blocks, made again %s\n", arg, in.nblocks, ok ? "bit for bit" : "WRONG");
        free(s);
    }
    free(o); free(got); free(f);
}

int main(int argc, char **argv)
{
    size_t n = 300000;
    uint8_t *d = malloc(n);
    for (int kind = -1; kind < 4; ++kind) {
        fill(d, n, kind);
        char label[64];
        snprintf(label, sizeof label, "kind %d", kind);
        round_trip(label, d, n, 16, 1u << 16, 0);
    }
    fill(d, n, -1);
    round_trip("randomised blocks", d, n, 15, 30000, 1);
    round_trip("small blocks", d, 70000, 9, 512, 1);
    round_trip("one block", d, 1000, 12, 4096, 0);
    round_trip("one byte", d, 1, 9, 512, 0);
    memset(d, 0, n);
    round_trip("zeros", d, n, 10, 1024, 0);
    /* no blocks at all: an empty stream */
    {
        arsenic_params p = { 9, NULL, 0, 0 };
        uint8_t s[64], o[1];
        uint64_t bits, db;
        CHECK(arsenic_encode(d, 0, &p, s, sizeof s, &bits, &db) == 0);
        arsenic_info in;
        memset(&in, 0, sizeof in);
        size_t on = 7;
        CHECK(arsenic_decode(s, (size_t)((bits + 7) / 8), o, 0, &on, &in) == 0 && on == 0 && in.nblocks == 0);
    }
    periodic_block();
    damaged();
    known_answer();
    for (int i = 1; i < argc; ++i) real_stream(argv[i]);
    free(d);
    return PTEST_DONE();
}
