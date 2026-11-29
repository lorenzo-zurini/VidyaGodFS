/* libFLAC 1.5.0's encoder, one frame at a time (flacstep.h). stream_encoder.c is included, not changed: a fresh encoder
 * a frame, its frame number set before the frame is made (the only state a frame takes from those before it). */
#include "stream_encoder.c"
#include "public/flacstep.h"

typedef struct { uint8_t *b; size_t n, cap; int bad; } FlacOut;

static FLAC__StreamEncoderWriteStatus flacstep_write_(const FLAC__StreamEncoder *e, const FLAC__byte buffer[], size_t bytes,
                                                      uint32_t samples, uint32_t frame, void *client) {
    FlacOut *o = (FlacOut *)client;
    (void)e; (void)frame;
    if (!samples) return FLAC__STREAM_ENCODER_WRITE_STATUS_OK;          /* the stream's metadata: not a frame */
    if (o->n + bytes > o->cap) {
        size_t cap = o->cap ? o->cap : 65536;
        while (cap < o->n + bytes) cap *= 2;
        uint8_t *b = (uint8_t *)realloc(o->b, cap);
        if (!b) { o->bad = 1; return FLAC__STREAM_ENCODER_WRITE_STATUS_FATAL_ERROR; }
        o->b = b; o->cap = cap;
    }
    memcpy(o->b + o->n, buffer, bytes); o->n += bytes;
    return FLAC__STREAM_ENCODER_WRITE_STATUS_OK;
}

static int flacstep_frame_(const FlacStepCfg *c, const int32_t *pcm, unsigned n, uint32_t k, uint8_t **out, size_t *outn);

/* Does this build, on this machine, make the reference frames? Its libm (flacmath.h) runs FMA instructions, and what a
 * compiler fuses and reorders decides the last bits of its sums: so once a process, a pinned stream (100,000 stereo
 * samples of a tone and noise, integers only) is made at level 8, frame by frame, and compared with what the reference
 * encoder made of it (`flac -8 --blocksize=4096`, libFLAC 1.5.0 on glibc 2.44: 25 frames, 224,077 bytes, FNV-1a 64 below).
 * Any other machine or build makes no frame at all, never a different one. */
static int flacstep_selftest_(void) {
    enum { NS = 100000 };
    int32_t *p = (int32_t *)malloc(sizeof(int32_t) * NS * 2);
    if (!p) return 0;
    uint32_t X = 7;
    for (unsigned i = 0; i < NS; ++i) for (int c = 0; c < 2; ++c) {
        X = X * 1664525u + 1013904223u;
        const int per = c ? 203 : 370, ph = (int)(i % per), tri = (ph < per / 2 ? ph : per - ph) * 36000 / per - 9000;
        p[i * 2 + c] = tri + (int)((X >> 20) & 255) - 128;
    }
    const FlacStepCfg C = { 8, 4096, -1, -1, 2, 16, 44100 };
    uint64_t h = 1469598103934665603ull, total = 0; int ok = 1;
    for (uint32_t k = 0; ok && k * 4096u < NS; ++k) {
        const unsigned cnt = NS - k * 4096u < 4096u ? NS - k * 4096u : 4096u;
        uint8_t *o = NULL; size_t n = 0;
        if (flacstep_frame_(&C, p + (size_t)k * 4096u * 2, cnt, k, &o, &n) != 0) { ok = 0; break; }
        for (size_t i = 0; i < n; ++i) { h ^= o[i]; h *= 1099511628211ull; }
        total += n; free(o);
    }
    free(p);
    return ok && total == 224077 && h == 4537299673526506200ull;
}
static int flacstep_machine_(void) {
#if defined(__x86_64__) || defined(__i386__)
    static int known = -1;                                               /* (-1 not yet; a race only tests twice) */
    int k = __atomic_load_n(&known, __ATOMIC_ACQUIRE);
    if (k < 0) {
        __builtin_cpu_init();
        //(AVX2 and FMA: the paths libFLAC chose where the reference frames were made; another machine's choice can differ)
        k = __builtin_cpu_supports("fma") && __builtin_cpu_supports("avx2") && flacstep_selftest_() ? 1 : 0;
        __atomic_store_n(&known, k, __ATOMIC_RELEASE);
    }
    return k;
#else
    return 0;      /* (no other machine's build is checked against the reference yet) */
#endif
}

int FlacStepMachine(void) { return flacstep_machine_(); }

int FlacStepValid(const FlacStepCfg *c) {
    if (!c || c->level > 8 || c->level == 1 || c->level == 4) return 0;
    if (c->blocksize < 16 || c->blocksize > 65535 || c->channels < 1 || c->channels > 8 || c->bps < 4 || c->bps > 32) return 0;
    if (c->rate < 1 || c->rate > 655350) return 0;
    if (c->min_po < -1 || c->max_po < -1 || c->min_po > 15 || c->max_po > 15 || (c->min_po >= 0 && c->max_po >= 0 && c->min_po > c->max_po)) return 0;
    if ((c->min_po < 0) != (c->max_po < 0)) return 0;
    return 1;
}

int FlacStepFrame(const FlacStepCfg *c, const int32_t *pcm, unsigned n, uint32_t k, uint8_t **out, size_t *outn) {
    *out = NULL; *outn = 0;
    if (!flacstep_machine_()) return -1;
    return flacstep_frame_(c, pcm, n, k, out, outn);
}

static int flacstep_frame_(const FlacStepCfg *c, const int32_t *pcm, unsigned n, uint32_t k, uint8_t **out, size_t *outn) {
    *out = NULL; *outn = 0;
    if (!FlacStepValid(c) || !pcm || n < 1 || n > c->blocksize) return -1;
    FLAC__StreamEncoder *e = FLAC__stream_encoder_new();
    if (!e) return -1;
    FlacOut o = { NULL, 0, 0, 0 };
    int ok = FLAC__stream_encoder_set_compression_level(e, c->level)
          && FLAC__stream_encoder_set_channels(e, c->channels)
          && FLAC__stream_encoder_set_bits_per_sample(e, c->bps)
          && FLAC__stream_encoder_set_sample_rate(e, c->rate)
          && FLAC__stream_encoder_set_blocksize(e, c->blocksize)
          && FLAC__stream_encoder_set_verify(e, false)
          && FLAC__stream_encoder_set_do_md5(e, false)
          && FLAC__stream_encoder_set_streamable_subset(e, false);   /* (only checks settings; never changes a frame's bytes) */
    if (ok && c->min_po >= 0)
        ok = FLAC__stream_encoder_set_min_residual_partition_order(e, (uint32_t)c->min_po) && FLAC__stream_encoder_set_max_residual_partition_order(e, (uint32_t)c->max_po);
    if (ok) ok = FLAC__stream_encoder_init_stream(e, flacstep_write_, NULL, NULL, NULL, &o) == FLAC__STREAM_ENCODER_INIT_STATUS_OK;
    if (ok) {
        e->private_->current_frame_number = k;                           /* the frame this block is */
        ok = FLAC__stream_encoder_process_interleaved(e, (const FLAC__int32 *)pcm, n);
    }
    ok = FLAC__stream_encoder_finish(e) && ok && !o.bad;                 /* the block: one frame, made by finish */
    FLAC__stream_encoder_delete(e);
    if (!ok || !o.n) { free(o.b); return -1; }
    *out = o.b; *outn = o.n;
    return 0;
}

int FlacStepStream(const FlacStepCfg *c, const int32_t *pcm, unsigned n, uint8_t **out, size_t *outn) {
    *out = NULL; *outn = 0;
    if (!flacstep_machine_() || !FlacStepValid(c) || !pcm || n < 1) return -1;
    FLAC__StreamEncoder *e = FLAC__stream_encoder_new();
    if (!e) return -1;
    FlacOut o = { NULL, 0, 0, 0 };
    int ok = FLAC__stream_encoder_set_compression_level(e, c->level) && FLAC__stream_encoder_set_channels(e, c->channels)
          && FLAC__stream_encoder_set_bits_per_sample(e, c->bps) && FLAC__stream_encoder_set_sample_rate(e, c->rate)
          && FLAC__stream_encoder_set_blocksize(e, c->blocksize) && FLAC__stream_encoder_set_verify(e, false)
          && FLAC__stream_encoder_set_do_md5(e, false) && FLAC__stream_encoder_set_streamable_subset(e, false);
    if (ok && c->min_po >= 0)
        ok = FLAC__stream_encoder_set_min_residual_partition_order(e, (uint32_t)c->min_po) && FLAC__stream_encoder_set_max_residual_partition_order(e, (uint32_t)c->max_po);
    if (ok) ok = FLAC__stream_encoder_init_stream(e, flacstep_write_, NULL, NULL, NULL, &o) == FLAC__STREAM_ENCODER_INIT_STATUS_OK;
    if (ok) ok = FLAC__stream_encoder_process_interleaved(e, (const FLAC__int32 *)pcm, n);
    ok = FLAC__stream_encoder_finish(e) && ok && !o.bad;
    FLAC__stream_encoder_delete(e);
    if (!ok || !o.n) { free(o.b); return -1; }
    *out = o.b; *outn = o.n;
    return 0;
}
