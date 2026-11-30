/* LZMA SDK 9.20's LZMA2 encoder, driven one sub-block at a time (lzma2step.h). Lzma2Enc.c is included, not changed: its
 * sub-block encoder is static, and this file makes exactly its calls, in its order (Lzma2Enc_EncodeMt1 with one thread). */
/* (built with _7ZIP_ST defined: one block thread; LzmaEnc.c is built without it, for the match finder of two threads,
 * which seqmt/lzfindmt_seq.c runs on one) */
#include "Lzma2Enc.c"
#include "lzma2step.h"
#include <stdlib.h>

static void *StepAlloc(void *p, size_t s) { (void)p; return malloc(s); }
static void StepFree(void *p, void *a) { (void)p; free(a); }
static ISzAlloc kAlloc = { StepAlloc, StepFree };

typedef struct { ISeqInStream s; Lzma2StepRead read; void *arg; uint64_t at, size; } StepIn;
static SRes StepInRead(void *pp, void *buf, size_t *size) {
    StepIn *in = (StepIn *)pp;
    size_t want = *size;
    if ((uint64_t)want > in->size - in->at) want = (size_t)(in->size - in->at);
    const size_t got = want ? in->read(in->arg, in->at, (uint8_t *)buf, want) : 0;
    in->at += got; *size = got;
    return got == want ? SZ_OK : SZ_ERROR_READ;
}
typedef struct { ISeqOutStream s; Byte *p; size_t n, cap; } StepOut;
static size_t StepOutWrite(void *pp, const void *buf, size_t size) {
    StepOut *o = (StepOut *)pp;
    if (o->n + size > o->cap) { size_t c = (o->n + size) * 2; Byte *q = (Byte *)realloc(o->p, c); if (!q) return 0; o->p = q; o->cap = c; }
    memcpy(o->p + o->n, buf, size); o->n += size; return size;
}
struct Lzma2Step { CLzma2EncInt c; CLzma2EncProps props; Byte *buf; StepIn in; StepOut out; int done, ended; };

Lzma2Step *Lzma2StepNew(uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt, int hashBytes, Lzma2StepRead read, void *arg, uint64_t size) {
    return Lzma2StepNew2(dict, lc, lp, pb, fb, algo, bt, hashBytes, 1, read, arg, size);
}

Lzma2Step *Lzma2StepNew2(uint32_t dict, int lc, int lp, int pb, int fb, int algo, int bt, int hashBytes, int mfThreads, Lzma2StepRead read, void *arg, uint64_t size) {
    if (mfThreads != 1 && mfThreads != 2) return NULL;
    Lzma2Step *s = (Lzma2Step *)calloc(1, sizeof *s);
    if (!s) return NULL;
    Lzma2EncProps_Init(&s->props);
    s->props.lzmaProps.dictSize = dict; s->props.lzmaProps.lc = lc; s->props.lzmaProps.lp = lp; s->props.lzmaProps.pb = pb;
    s->props.lzmaProps.fb = fb; s->props.lzmaProps.algo = algo; s->props.lzmaProps.btMode = bt; s->props.lzmaProps.numHashBytes = hashBytes;
    s->props.lzmaProps.numThreads = mfThreads; s->props.numBlockThreads = 1; s->props.numTotalThreads = mfThreads;
    Lzma2EncProps_Normalize(&s->props);
    s->in.s.Read = StepInRead; s->in.read = read; s->in.arg = arg; s->in.size = size;
    s->out.s.Write = StepOutWrite;
    s->c.enc = LzmaEnc_Create(&kAlloc);
    s->buf = (Byte *)malloc(LZMA2_CHUNK_SIZE_COMPRESSED_MAX);
    if (!s->c.enc || !s->buf || Lzma2EncInt_Init(&s->c, &s->props) != SZ_OK ||
        LzmaEnc_PrepareForLzma2(s->c.enc, &s->in.s, LZMA2_KEEP_WINDOW_SIZE, &kAlloc, &kAlloc) != SZ_OK) { Lzma2StepFree(s); return NULL; }
    return s;
}

int Lzma2StepNext(Lzma2Step *s, const uint8_t **out, size_t *n, int *end) {
    *out = NULL; *n = 0; *end = 0;
    if (s->ended) { *end = 1; return 0; }
    s->out.n = 0;
    if (!s->done) {
        size_t packSize = LZMA2_CHUNK_SIZE_COMPRESSED_MAX;
        const SRes r = Lzma2EncInt_EncodeSubblock(&s->c, s->buf, &packSize, &s->out.s);
        if (r != SZ_OK) return (int)r;
        if (packSize) { *out = s->out.p; *n = s->out.n; return 0; }
        s->done = 1;
        LzmaEnc_Finish(s->c.enc);
    }
    static const uint8_t kEnd = 0;
    s->ended = 1; *out = &kEnd; *n = 1; *end = 1;
    return 0;
}

void Lzma2StepFree(Lzma2Step *s) {
    if (!s) return;
    if (s->c.enc) LzmaEnc_Destroy(s->c.enc, &kAlloc, &kAlloc);
    free(s->buf); free(s->out.p); free(s);
}
