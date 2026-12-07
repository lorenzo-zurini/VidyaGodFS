/* test_flacx.c - FLAC (src/plugins/flacx*.c): frames made at every level the family takes, over many settings and kinds
 * of signal, against the bytes libFLAC 1.5.0 made of the same blocks (known answers recorded once from the vendored
 * libFLAC 1.5.0, built as the reference build was, as a test oracle: each frame's size and FNV-1a 64), every frame decoded
 * back to its samples, settings and samples the family refuses, damaged frames refused, a frame with an escaped partition
 * decoded, and the CRCs' and the reference libm's known answers.
 * (Built with -DFLACX_RECORD and linked with the oracle's FlacStepFrame instead of flacxenc.c, it prints the table.) */
#include "flacx.h"
#include "ptest.h"

#include <math.h>
#include <stdint.h>

/* settings, block, signal; the frame libFLAC made */
typedef struct { unsigned level, bs; int min_po, max_po; unsigned ch, bps, rate, n; uint32_t k; int kind; uint32_t seed; size_t len; uint64_t hash; } Kat;

static const Kat KATS[] = {
#include "test_flacx_kats.inc"
};

static uint32_t X;
static uint32_t rnd(void) { X ^= X << 13; X ^= X >> 17; X ^= X << 5; return X; }

/* kind's signal for every channel, integers only (the same on every machine), within bps bits */
static void make(int32_t *pcm, unsigned n, unsigned ch, unsigned bps, int kind, uint32_t seed) {
    const int64_t mx = ((int64_t)1 << (bps - 1)) - 1, mn = -((int64_t)1 << (bps - 1));
    X = seed * 2654435761u + 1;
    const int64_t amp = mx / (1 + (int64_t)(rnd() % 7));
    for (unsigned c = 0; c < ch; ++c) {
        const unsigned per = 20 + rnd() % 900 + c * 7;
        int64_t walk = 0;
        for (unsigned i = 0; i < n; ++i) {
            const unsigned ph = i % per;
            const int64_t tri = (int64_t)(ph < per / 2 ? ph : per - ph) * 2 * amp / per - amp / 2;
            const int64_t noise = amp ? (int64_t)(rnd() % (uint32_t)(amp / 8 + 1)) - amp / 16 : 0;
            int64_t v;
            switch (kind) {
                case 0: v = tri + noise; break;                                         /* a tone and noise */
                case 1: v = mn + (int64_t)(((uint64_t)rnd() << 32 | rnd()) % (uint64_t)(mx - mn + 1)); break;   /* white noise */
                case 2: v = 0; break;                                                   /* silence */
                case 3: v = mx / 3 - (int64_t)c; break;                                 /* a constant */
                case 4: v = (i / (per / 4 + 1)) & 1 ? amp : -amp; break;                /* a square wave */
                case 5: walk += (int64_t)(rnd() % 2001) - 1000; v = walk * (amp / 4096 + 1) / 8; break;   /* a random walk */
                case 6: v = i % 97 == 0 ? amp : 0; break;                               /* impulses */
                case 7: v = rnd() & 1 ? mx : mn; break;                                 /* the extremes */
                case 8: v = (int64_t)(i % per) * amp / per; break;                      /* the same on every channel */
                case 9: v = (c & 1 ? -1 : 1) * tri; break;                              /* channels inverted */
                case 10: v = (int64_t)(rnd() % 7) - 3; break;                           /* very quiet */
                case 11: v = (tri + noise) & ~(int64_t)7; break;                        /* wasted bits */
                default: v = (int64_t)(i * 3 % per) * 2 * mx / per - mx + noise; break; /* a saw near full scale */
            }
            if (kind == 8) v = (int64_t)(i % 331) * amp / 331;
            if (v > mx) v = mx;
            if (v < mn) v = mn;
            pcm[(size_t)i * ch + c] = (int32_t)v;
        }
    }
}

static uint64_t fnv(const uint8_t *p, size_t n) {
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 1099511628211ull; }
    return h;
}


/* ---- the encoder's decisions, one at a time, against libFLAC's own routines (hashes recorded from the oracle) ------- */
#ifdef FLACX_RECORD
void FLAC__window_tukey(float *window, const int32_t L, const float p);
void FLAC__lpc_compute_autocorrelation_intrin_fma_lag_8(const float data[], uint32_t data_len, uint32_t lag, double autoc[]);
void FLAC__lpc_compute_autocorrelation_intrin_fma_lag_12(const float data[], uint32_t data_len, uint32_t lag, double autoc[]);
void FLAC__lpc_compute_autocorrelation_intrin_fma_lag_16(const float data[], uint32_t data_len, uint32_t lag, double autoc[]);
void FLAC__lpc_compute_lp_coefficients(const double autoc[], uint32_t *max_order, float lp_coeff[][32], double error[]);
int FLAC__lpc_quantize_coefficients(const float lp_coeff[], uint32_t order, uint32_t precision, int32_t qlp_coeff[], int *shift);
double FLAC__lpc_compute_expected_bits_per_residual_sample(double lpc_error, uint32_t total_samples);
uint32_t FLAC__lpc_compute_best_order(const double lpc_error[], uint32_t max_order, uint32_t total_samples, uint32_t overhead_bits_per_order);
uint32_t FLAC__fixed_compute_best_predictor_intrin_ssse3(const int32_t data[], uint32_t data_len, float rbps[5]);
uint32_t FLAC__fixed_compute_best_predictor_wide_intrin_avx2(const int32_t data[], uint32_t data_len, float rbps[5]);
uint32_t FLAC__fixed_compute_best_predictor_limit_residual_intrin_avx2(const int32_t data[], uint32_t data_len, float rbps[5]);
uint32_t FLAC__fixed_compute_best_predictor_limit_residual_33bit(const int64_t data[], uint32_t data_len, float rbps[5]);
#define T_WINDOW(w, L, p) FLAC__window_tukey(w, L, p)
#define T_AUTOC(d, n, lag, a) ((lag) <= 8 ? FLAC__lpc_compute_autocorrelation_intrin_fma_lag_8(d, n, lag, a) : (lag) <= 12 ? \
    FLAC__lpc_compute_autocorrelation_intrin_fma_lag_12(d, n, lag, a) : FLAC__lpc_compute_autocorrelation_intrin_fma_lag_16(d, n, lag, a))
#define T_LPC(a, m, lp, e) FLAC__lpc_compute_lp_coefficients(a, m, lp, e)
#define T_QUANT(lp, o, pr, q, sh) FLAC__lpc_quantize_coefficients(lp, o, pr, q, sh)
#define T_EXPECT(e, n) FLAC__lpc_compute_expected_bits_per_residual_sample(e, n)
#define T_BEST(e, m, n, o) FLAC__lpc_compute_best_order(e, m, n, o)
static uint32_t T_FIXED(int which, const void *d, uint32_t len, float *r) {
    switch (which) {
        case 0: return FLAC__fixed_compute_best_predictor_intrin_ssse3((const int32_t *)d, len, r);
        case 1: return FLAC__fixed_compute_best_predictor_wide_intrin_avx2((const int32_t *)d, len, r);
        case 2: return FLAC__fixed_compute_best_predictor_limit_residual_intrin_avx2((const int32_t *)d, len, r);
        default: return FLAC__fixed_compute_best_predictor_limit_residual_33bit((const int64_t *)d, len, r);
    }
}
#else
#define T_WINDOW(w, L, p) flacx_t_window(w, L, p)
#define T_AUTOC(d, n, lag, a) flacx_t_autocorrelation(d, n, lag, a)
#define T_LPC(a, m, lp, e) flacx_t_lp_coefficients(a, m, lp, e)
#define T_QUANT(lp, o, pr, q, sh) flacx_t_quantize(lp, o, pr, q, sh)
#define T_EXPECT(e, n) flacx_t_expected_bits(e, n)
#define T_BEST(e, m, n, o) flacx_t_best_order(e, m, n, o)
#define T_FIXED(which, d, len, r) flacx_t_fixed_guess(which, d, len, r)
#endif

static void hmix(uint64_t *h, const void *p, size_t n) {
    const uint8_t *b = (const uint8_t *)p;
    for (size_t i = 0; i < n; ++i) { *h ^= b[i]; *h *= 1099511628211ull; }
}
/* h[0] windows, h[1] autocorrelations, h[2] Levinson-Durbin, h[3] quantization, h[4] estimates and best orders,
 * h[5] the fixed predictors' guesses */
static void decisions(uint64_t h[6]) {
    static float win[20000], x[20000];
    static int32_t sig[20000 + 8];
    static int64_t sig64[8000 + 8];
    static const float ps[3] = { 0.5f, 0.25f, 0.5f / 3.0f };
    for (int i = 0; i < 6; ++i) h[i] = 1469598103934665603ull;
    X = 4242;
    for (unsigned t = 0; t < 2500; ++t) {
        const int32_t L = t < 60 ? (int32_t)(16 + t * 331) : (int32_t)(33 + rnd() % 4064);
        const float p = ps[rnd() % 3];
        T_WINDOW(win, L, p);
        hmix(&h[0], win, sizeof(float) * (size_t)L);
        /* a signal through the window (as the encoder windows its samples), its autocorrelation */
        const int amp = 1 + (int)(rnd() % 30000), per = 7 + (int)(rnd() % 300);
        for (int32_t i = 0; i < L; ++i) {
            const int ph = (int)(i % per), v = (ph < per / 2 ? ph : per - ph) * 2 * amp / per - amp / 2 + (int)(rnd() % (uint32_t)(amp / 4 + 1));
            x[i] = (float)(t % 5 == 4 ? v * 512 : v) * win[i];
        }
        const uint32_t lag = 2 + rnd() % 12;
        double ac[33] = { 0 };
        T_AUTOC(x, (uint32_t)L, lag, ac);
        hmix(&h[1], ac, sizeof(double) * lag);
        if (ac[0] == 0.0) continue;
        if (t % 7 == 3) ac[lag - 1] = ac[0] * 0.999999;                  /* (near-singular: errors near 0) */
        uint32_t mo = lag - 1;
        float lp[32][32]; double err[32];
        memset(lp, 0, sizeof lp); memset(err, 0, sizeof err);
        T_LPC(ac, &mo, lp, err);
        hmix(&h[2], &mo, sizeof mo); hmix(&h[2], err, sizeof(double) * mo);
        for (uint32_t o = 0; o < mo; ++o) hmix(&h[2], lp[o], sizeof(float) * (o + 1));
        for (uint32_t o = 1; o <= mo; ++o) {
            int32_t q[32] = { 0 }; int sh = 0;
            const uint32_t prec = 5 + rnd() % 11;
            const int r = T_QUANT(lp[o - 1], o, prec, q, &sh);
            hmix(&h[3], &r, sizeof r); hmix(&h[3], &sh, sizeof sh); hmix(&h[3], q, sizeof(int32_t) * o);
            const double e = T_EXPECT(err[o - 1], (uint32_t)L - o);
            hmix(&h[4], &e, sizeof e);
        }
        const uint32_t best = T_BEST(err, mo, (uint32_t)L, 16 + rnd() % 15);
        hmix(&h[4], &best, sizeof best);
    }
    for (unsigned t = 0; t < 4000; ++t) {
        const int which = (int)(t % 4);
        const uint32_t len = 1 + rnd() % (which == 3 ? 7999 : 4999);
        const int64_t amp = which == 0 ? 1 + rnd() % 16000 : which == 1 ? 1 + rnd() % 900000 : which == 2 ? 1 + (int64_t)(rnd() % 0x7FFFFFFF) : 1 + (int64_t)(rnd() % 0xFFFFFFFFu);
        const uint32_t per = 3 + rnd() % 500, kind = rnd() % 4;
        for (uint32_t i = 0; i < len + 4; ++i) {
            const uint32_t ph = i % per;
            int64_t v = kind == 0 ? (int64_t)(ph < per / 2 ? ph : per - ph) * 2 * amp / per - amp / 2
                      : kind == 1 ? (int64_t)(rnd() % (uint32_t)((amp > 0x7FFFFFFF ? 0x7FFFFFFF : amp) + 1)) - amp / 2
                      : kind == 2 ? (i % 2 ? amp / 2 : -amp / 2) : (int64_t)(i / (per / 8 + 1)) * 3;
            if (which < 3) { if (v > 0x7FFFFFFF) v = 0x7FFFFFFF; if (v < -0x7FFFFFFF) v = -0x7FFFFFFF; sig[i] = (int32_t)v; }
            else sig64[i] = v;
        }
        float rb[5];
        const uint32_t o = which < 3 ? T_FIXED(which, sig + 4, len, rb) : T_FIXED(which, sig64 + 4, len, rb);
        hmix(&h[5], &o, sizeof o); hmix(&h[5], rb, sizeof rb);
    }
}
#ifdef FLACX_RECORD
/* the cases, in the order the table holds them */
static void record(unsigned from, unsigned count) {
    static const unsigned levels[] = { 0, 2, 3, 5, 6, 7, 8 };
    static const unsigned bss[] = { 16, 33, 192, 576, 1000, 1152, 4096, 4097, 4610, 4608 };
    static const unsigned bpss[] = { 4, 8, 12, 16, 16, 17, 20, 24, 28, 31, 32 };
    static const unsigned rates[] = { 44100, 48000, 8000, 22050, 37800, 96000, 655350, 1234, 255000 };
    static const unsigned chans[] = { 1, 2, 2, 2, 3, 6, 8 };
    int32_t *pcm = malloc(sizeof(int32_t) * 4610 * 8);
    X = 99;
    for (unsigned t = from; t < from + count; ++t) {
        uint32_t s = 1000 + t;
        X = s * 7919u + 3;
        Kat c; memset(&c, 0, sizeof c);
        c.level = levels[t % 7]; c.bs = bss[rnd() % 10]; c.bps = bpss[rnd() % 11]; c.ch = chans[rnd() % 7];
        c.rate = rates[rnd() % 9]; c.min_po = c.max_po = -1;
        if (rnd() % 5 == 0) { c.min_po = (int)(rnd() % 4); c.max_po = c.min_po + (int)(rnd() % 10); }
        if (t < 40) { c.bs = 4096; c.bps = 16; c.ch = 2; c.rate = 44100; c.level = t % 2 ? 8 : 5; if (t % 8 == 3) c.min_po = c.max_po = 3; }
        if (t >= 1000) {                                                 /* (candidates for targeted cases) */
            static const unsigned bigs[] = { 4096, 4608, 4609, 8192, 6000 };
            if (t % 3 == 0) { c.bs = 4096; c.bps = 16; c.ch = 2; c.rate = 44100; c.level = 8; c.min_po = c.max_po = -1; }
            else if (t % 3 == 1) { c.bs = bigs[rnd() % 5]; c.bps = 12 + rnd() % 6; c.ch = 2; c.level = 6 + rnd() % 3; }
            else { c.bps = 32; c.ch = 2; c.level = 2 + rnd() % 7; if (c.level == 4) c.level = 5; }
        }
        c.n = rnd() % 5 == 0 ? 1 + rnd() % c.bs : c.bs;
        c.k = rnd() % 4 == 0 ? rnd() % 0x7FFFFFFF : rnd() % 4000;
        c.kind = (int)(t % 13); c.seed = s;
        make(pcm, c.n, c.ch, c.bps, c.kind, c.seed);
        const FlacStepCfg C = { c.level, c.bs, c.min_po, c.max_po, c.ch, c.bps, c.rate };
        uint8_t *o = NULL; size_t on = 0;
        if (FlacStepFrame(&C, pcm, c.n, c.k, &o, &on) != 0) { fprintf(stderr, "case %u refused\n", t); continue; }
        printf("    { %u, %u, %d, %d, %u, %u, %u, %u, %uu, %d, %uu, %zu, 0x%016llxull },\n", c.level, c.bs, c.min_po, c.max_po, c.ch,
               c.bps, c.rate, c.n, c.k, c.kind, c.seed, on, (unsigned long long)fnv(o, on));
        free(o);
    }
    free(pcm);
}
int main(int argc, char **argv) {
    (void)ptest_reader; (void)ptest_writer; (void)ptest_slurp; (void)argv;
    if (argc == 2) { uint64_t h[6]; decisions(h); for (int i = 0; i < 6; ++i) printf("0x%016llxull,\n", (unsigned long long)h[i]); return 0; }
    record(argc > 2 ? (unsigned)atoi(argv[1]) : 0, argc > 2 ? (unsigned)atoi(argv[2]) : 260); return 0;
}
#else

/* every known answer: the same bytes, and they decode to the block */
static void test_known_answers(void) {
    int32_t *pcm = malloc(sizeof(int32_t) * 65536 * 8), *back = malloc(sizeof(int32_t) * 65536 * 8);
    unsigned same = 0, decoded = 0;
    const unsigned total = (unsigned)(sizeof KATS / sizeof KATS[0]);
    for (unsigned t = 0; t < total; ++t) {
        const Kat *c = &KATS[t];
        make(pcm, c->n, c->ch, c->bps, c->kind, c->seed);
        const FlacStepCfg C = { c->level, c->bs, c->min_po, c->max_po, c->ch, c->bps, c->rate };
        uint8_t *o = NULL; size_t on = 0;
        CHECK(FlacStepFrame(&C, pcm, c->n, c->k, &o, &on) == 0);
        if (o && on == c->len && fnv(o, on) == c->hash) same++;
        else fprintf(stderr, "  case %u (level %u, %u bits, %u channels, block %u of %u): %zu bytes, not libFLAC's %zu\n", t, c->level, c->bps, c->ch, c->n, c->bs, on, c->len);
        FlacxFrame f;
        if (o && flacx_decode_frame(o, on, c->bps, c->rate, back, (size_t)c->n * c->ch, &f) == 0 && f.bytes == on && f.blocksize == c->n
            && f.channels == c->ch && f.bps == c->bps && f.rate == c->rate && f.number == c->k && !f.variable
            && memcmp(back, pcm, sizeof(int32_t) * c->n * c->ch) == 0) decoded++;
        free(o);
    }
    CHECK(total >= 250);
    CHECK(same == total);
    CHECK(decoded == total);
    fprintf(stderr, "  %u of %u frames libFLAC's, %u decoded back\n", same, total, decoded);
    free(pcm); free(back);
}

/* the whole stream is its frames one after another, and the pinned stream is the reference's */
static void test_stream_and_machine(void) {
    CHECK(FlacStepMachine() == 1);
    int32_t *pcm = malloc(sizeof(int32_t) * 10000 * 2);
    make(pcm, 10000, 2, 16, 0, 5);
    const FlacStepCfg C = { 8, 4096, -1, -1, 2, 16, 44100 };
    uint8_t *s = NULL; size_t sn = 0;
    CHECK(FlacStepStream(&C, pcm, 10000, &s, &sn) == 0);
    size_t at = 0; uint32_t k = 0;
    for (; k * 4096u < 10000; ++k) {
        uint8_t *f = NULL; size_t fn = 0;
        const unsigned cnt = 10000 - k * 4096u < 4096u ? 10000 - k * 4096u : 4096u;
        CHECK(FlacStepFrame(&C, pcm + (size_t)k * 4096 * 2, cnt, k, &f, &fn) == 0);
        CHECK(f && at + fn <= sn && memcmp(s + at, f, fn) == 0);
        at += fn; free(f);
    }
    CHECK(k == 3 && at == sn);
    free(s); free(pcm);
}

/* what the family does not take */
static void test_refusals(void) {
    int32_t pcm[64 * 2] = { 0 };
    uint8_t *o = (uint8_t *)1; size_t on = 1;
    FlacStepCfg C = { 5, 64, -1, -1, 2, 16, 44100 };
    CHECK(FlacStepValid(&C) == 1);
    C.level = 1; CHECK(!FlacStepValid(&C)); C.level = 4; CHECK(!FlacStepValid(&C)); C.level = 9; CHECK(!FlacStepValid(&C)); C.level = 5;
    C.blocksize = 15; CHECK(!FlacStepValid(&C)); C.blocksize = 65536; CHECK(!FlacStepValid(&C)); C.blocksize = 64;
    C.bps = 3; CHECK(!FlacStepValid(&C)); C.bps = 33; CHECK(!FlacStepValid(&C)); C.bps = 16;
    C.channels = 0; CHECK(!FlacStepValid(&C)); C.channels = 9; CHECK(!FlacStepValid(&C)); C.channels = 2;
    C.rate = 0; CHECK(!FlacStepValid(&C)); C.rate = 655351; CHECK(!FlacStepValid(&C)); C.rate = 44100;
    C.min_po = 3; CHECK(!FlacStepValid(&C)); C.max_po = 2; CHECK(!FlacStepValid(&C)); C.max_po = 16; CHECK(!FlacStepValid(&C));
    C.min_po = C.max_po = -1;
    CHECK(FlacStepFrame(&C, pcm, 0, 0, &o, &on) == -1 && o == NULL && on == 0);
    CHECK(FlacStepFrame(&C, pcm, 65, 0, &o, &on) == -1);
    CHECK(FlacStepFrame(&C, pcm, 64, 0x80000000u, &o, &on) == -1);                 /* a frame number UTF-8 cannot hold */
    pcm[17] = 32768;                                                                 /* a sample out of 16 bits */
    CHECK(FlacStepFrame(&C, pcm, 64, 0, &o, &on) == -1);
    pcm[17] = -32769; CHECK(FlacStepFrame(&C, pcm, 64, 0, &o, &on) == -1);
    pcm[17] = -32768; CHECK(FlacStepFrame(&C, pcm, 64, 0, &o, &on) == 0 && o); free(o);
}

/* a damaged frame is refused, whichever part is hit */
static void test_damage(void) {
    int32_t pcm[1152 * 2], back[1152 * 2];
    make(pcm, 1152, 2, 16, 0, 77);
    const FlacStepCfg C = { 8, 1152, -1, -1, 2, 16, 44100 };
    uint8_t *o = NULL; size_t on = 0;
    CHECK(FlacStepFrame(&C, pcm, 1152, 300, &o, &on) == 0);
    FlacxFrame f;
    CHECK(o && flacx_decode_frame(o, on, 16, 44100, back, 1152 * 2, &f) == 0 && f.number == 300 && f.bytes == on);
    uint8_t *d = malloc(on);
    for (size_t at = 0; at < on; at += on / 37 + 1)                                 /* any one bit flipped */
        for (int bit = 0; bit < 8; bit += 3) {
            memcpy(d, o, on); d[at] ^= (uint8_t)(1u << bit);
            CHECK(flacx_decode_frame(d, on, 16, 44100, back, 1152 * 2, &f) == -1);
        }
    CHECK(flacx_decode_frame(o, on - 1, 16, 44100, back, 1152 * 2, &f) == -1);      /* cut short */
    CHECK(flacx_decode_frame(o, on, 16, 44100, back, 1152 * 2 - 1, &f) == -1);      /* no room */
    CHECK(flacx_decode_frame(o, 3, 16, 44100, back, 1152 * 2, &f) == -1);
    free(d); free(o);
}

/* a frame libFLAC's encoder never makes (an escaped partition, a constant, a verbatim subframe, a block size and a rate
 * written at the end of the header, left/side stereo), written bit by bit */
typedef struct { uint8_t b[256]; size_t bits; } Bits;
static void put(Bits *w, uint32_t v, unsigned n) { while (n--) { if ((v >> n) & 1) w->b[w->bits >> 3] |= (uint8_t)(0x80 >> (w->bits & 7)); w->bits++; } }
static void test_handmade_frame(void) {
    Bits w; memset(&w, 0, sizeof w);
    put(&w, 0x3FFE, 14); put(&w, 0, 2);
    put(&w, 6, 4);                    /* block size: 8 bits at the end */
    put(&w, 12, 4);                   /* rate: kHz in 8 bits at the end */
    put(&w, 8, 4);                    /* left/side */
    put(&w, 1, 3); put(&w, 0, 1);     /* 8 bits */
    put(&w, 5, 8);                    /* frame 5 */
    put(&w, 15, 8);                   /* 16 samples */
    put(&w, 32, 8);                   /* 32 kHz */
    put(&w, flacx_crc8(w.b, w.bits / 8), 8);
    /* left: FIXED order 0, Rice order 0, escaped: 5-bit raw samples */
    put(&w, 0x10, 8); put(&w, 0, 2); put(&w, 0, 4); put(&w, 15, 4); put(&w, 5, 5);
    static const int L[16] = { 0, 1, -1, 15, -16, 3, 7, -8, 2, 2, 2, 2, -3, 11, 0, 5 };
    for (int i = 0; i < 16; ++i) put(&w, (uint32_t)L[i] & 31, 5);
    /* side (9 bits): CONSTANT 7 */
    put(&w, 0x00, 8); put(&w, 7, 9);
    if (w.bits & 7) put(&w, 0, 8 - (unsigned)(w.bits & 7));
    const uint16_t crc = flacx_crc16(w.b, w.bits / 8);
    put(&w, crc, 16);
    int32_t pcm[32]; FlacxFrame f;
    CHECK(flacx_decode_frame(w.b, w.bits / 8, 0, 0, pcm, 32, &f) == 0);
    CHECK(f.blocksize == 16 && f.rate == 32000 && f.channels == 2 && f.bps == 8 && f.assignment == 1 && f.number == 5 && f.bytes == w.bits / 8);
    int ok = 1;
    for (int i = 0; i < 16; ++i) if (pcm[2 * i] != L[i] || pcm[2 * i + 1] != L[i] - 7) ok = 0;
    CHECK(ok);
}

static void test_streaminfo_and_crcs(void) {
    static const uint8_t si[34] = { 0x10, 0x00, 0x10, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x3b, 0x26, 0x0a, 0xc4, 0x42, 0xf0, 0x00, 0x01,
                                    0x53, 0xff, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    FlacxInfo I;
    CHECK(flacx_streaminfo(si, &I) == 0 && I.min_blocksize == 4096 && I.max_blocksize == 4096 && I.min_framesize == 14
          && I.max_framesize == 15142 && I.rate == 44100 && I.channels == 2 && I.bps == 16 && I.total_samples == 87039 && I.md5[15] == 16);
    uint8_t bad[34]; memcpy(bad, si, 34); bad[1] = 15; bad[0] = 0;
    CHECK(flacx_streaminfo(bad, &I) == -1);
    CHECK(flacx_crc8((const uint8_t *)"123456789", 9) == 0xF4);                    /* CRC-8 (0x07), CRC-16/UMTS (0x8005) */
    CHECK(flacx_crc16((const uint8_t *)"123456789", 9) == 0xFEE8);
    /* glibc 2.44's FMA cosf and log, bit for bit (values recorded from it) */
    uint32_t u; float c = flacx_cosf(1.0f); memcpy(&u, &c, 4); CHECK(u == 0x3f0a5140);
    c = flacx_cosf(0.0039061f); memcpy(&u, &c, 4); CHECK(u == 0x3f7fff80);
    c = flacx_cosf(3.1415927f); memcpy(&u, &c, 4); CHECK(u == 0xbf800000);
    c = flacx_cosf(1000.5f); memcpy(&u, &c, 4); CHECK(u == 0x3dc6dffc);
    uint64_t q; double l = flacx_log(1.0234); memcpy(&q, &l, 8); CHECK(q == 0x3f97af8008e96e41ull);
    l = flacx_log(12345.678); memcpy(&q, &l, 8); CHECK(q == 0x4022d79559791e31ull);
    l = flacx_log(1.0); CHECK(l == 0.0);
}

/* cosf and log over 2^20 values each (the windows' angles and wider; the bit estimates' arguments, values near 1, and
 * any positive double), hashed: the hashes glibc 2.44's FMA builds give (recorded from it) */
static void test_libm_hashes(void) {
    uint64_t h = 1469598103934665603ull, g = 1469598103934665603ull;
    for (uint32_t i = 0; i < (1u << 20); ++i) {
        const float x = (float)((double)i * 3.14159265358979323846 / 131072.0) * (i & 1 ? 1.0f : -3.7f);
        const float c = flacx_cosf(x); uint32_t u; memcpy(&u, &c, 4);
        for (int b = 0; b < 4; ++b) { h ^= (u >> (8 * b)) & 255; h *= 1099511628211ull; }
    }
    uint64_t s = 88172645463325252ull;
    for (uint32_t i = 0; i < (1u << 20); ++i) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        const double x = i % 3 == 0 ? (double)(s % 4000000000ull + 1) * 0x1.62e42fefa39efp-1 / (double)(s % 65535 + 1)
                       : i % 3 == 1 ? 1.0 + ((double)(int64_t)(s >> 11) / 9007199254740992.0 - 0.5) * 0.2
                       : ldexp((double)(s >> 11), (int)(s % 300) - 200);
        const double l = flacx_log(x); uint64_t u; memcpy(&u, &l, 8);
        for (int b = 0; b < 8; ++b) { g ^= (u >> (8 * b)) & 255; g *= 1099511628211ull; }
    }
    CHECK(h == 0xb654d1f5b1b50fe9ull);
    CHECK(g == 0x0c8fcd06464960d6ull);
}

/* each decision as libFLAC's routines make it, over thousands of inputs each: a rounding the reference build does not
 * make (a sum reassociated, a division where it multiplies, a lane cut otherwise) changes a hash */
static void test_decisions(void) {
    static const uint64_t want[6] = {
#include "test_flacx_decisions.inc"
    };
    static const char *what[6] = { "windows", "autocorrelation", "Levinson-Durbin", "quantization", "estimates", "fixed guesses" };
    uint64_t h[6];
    decisions(h);
    for (int i = 0; i < 6; ++i) { CHECK(h[i] == want[i]); if (h[i] != want[i]) fprintf(stderr, "  %s differ from libFLAC's\n", what[i]); }
}

int main(void) {
    (void)ptest_reader; (void)ptest_writer; (void)ptest_slurp;
    test_decisions();
    test_libm_hashes();
    test_streaminfo_and_crcs();
    test_refusals();
    test_handmade_frame();
    test_damage();
    test_stream_and_machine();
    test_known_answers();
    return PTEST_DONE();
}
#endif
