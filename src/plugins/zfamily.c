/* zfamily.c - the zlib family (zfamily.h says what it is, how it is searched for and how it is kept).
 *
 * Everything here calls zlib through one path, the RUN: a deflate state, the call pattern of zfamily.h (pieces of
 * VGZ_PIECE content bytes ending at every flush point, the last one with Z_FINISH, an output buffer of VGZ_OBUF bytes),
 * and a function that receives the output with its offset. The known-answer check, the search, decode's check of a
 * stream and the encoder all run streams this way, so what decode checked is what the encoder makes.
 *
 * zlib keeps a pointer back to its z_stream inside its state, so a z_stream is never moved once it is made: runs live
 * inside the objects that own them, and checkpoints (deflateCopy's copies) are each allocated on their own.
 */
#include "zfamily.h"
#include "zold.h"
#include "dmodel.h"

#include <zlib.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void st32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

static size_t put_v(unsigned char *p, uint64_t v)
{
    size_t n = 0;
    do { p[n] = (unsigned char)(v & 0x7f); v >>= 7; if (v) p[n] |= 0x80; n++; } while (v);
    return n;
}

/* a varint at p[*i] (p has n bytes); -1 when it runs past them or past 64 bits */
static int get_v(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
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

/* ---- settings ----------------------------------------------------------------------------------------------------- */

int vgz_setting_valid(const vgz_setting *s)
{
    if (s->level < 1 || s->level > 9 || s->wbits < 9 || s->wbits > 15 || s->memlevel < 1 || s->memlevel > 9) return 0;
    if (s->strategy > 4 || s->flush > VGZ_FULL || s->flush_end > 1 || s->dict > 1 || s->engine > VGZ_ENGINE_ZLIB11T) return 0;
    if (s->flush == VGZ_FINISH) return s->every == 0 && s->flush_end == 0;
    if (s->every == VGZ_EVERY_END) return s->flush_end == 1;
    return s->every >= 1 && s->every < VGZ_EVERY_END;
}

static int same_setting(const vgz_setting *a, const vgz_setting *b)
{
    return a->level == b->level && a->wbits == b->wbits && a->memlevel == b->memlevel && a->strategy == b->strategy &&
           a->flush == b->flush && a->flush_end == b->flush_end && a->dict == b->dict && a->every == b->every &&
           a->engine == b->engine;
}

void vgz_describe(const vgz_setting *s, char *buf, size_t n)
{
    static const char *const st[5] = { "default", "filtered", "Huffman-only", "RLE", "fixed" };
    char fl[96] = "";
    if (s->flush != VGZ_FINISH && s->every == VGZ_EVERY_END)
        snprintf(fl, sizeof fl, ", a %s flush at the end only", s->flush == VGZ_SYNC ? "sync" : "full");
    else if (s->flush != VGZ_FINISH)
        snprintf(fl, sizeof fl, ", a %s flush every %llu bytes%s", s->flush == VGZ_SYNC ? "sync" : "full",
                 (unsigned long long)s->every, s->flush_end ? " (the end's too)" : "");
    snprintf(buf, n, "level %u, windowBits %u, memLevel %u, %s strategy%s%s%s", s->level, s->wbits, s->memlevel,
             s->strategy < 5 ? st[s->strategy] : "?", fl, s->dict ? ", its history as the dictionary" : "",
             s->engine == VGZ_ENGINE_ZLIB10 ? ", zlib 1.0's decisions" : s->engine == VGZ_ENGINE_ZLIB10_CAP ?
             ", zlib 1.0's block truncation with the later cap at the input's end" : s->engine == VGZ_ENGINE_MSO ?
             ", Microsoft's (index 0 matchable)" : s->engine == VGZ_ENGINE_ZLIB11 ? ", zlib 1.1's decisions (no carried insert)" :
             s->engine == VGZ_ENGINE_ZLIB11T ? ", zlib 1.1's decisions with the block truncation every 8192 symbols" : "");
}

/* ---- the run: one deflate state under the call pattern ------------------------------------------------------------ */

typedef int (*out_fn)(void *user, const unsigned char *p, size_t n, uint64_t at);

typedef struct run {
    z_stream z;
    int live;                 /* z holds a deflate state (the system zlib's) */
    vgzold *oz;               /* or this one does (engine 1, zold.c) */
    int w, m;                 /* the windowBits and memLevel it was made with */
    vgz_setting s;
    uint64_t total;           /* the content's bytes */
    uint64_t cpos, opos;      /* content given, output made */
    int done;                 /* Z_STREAM_END */
    unsigned char *obuf;
} run;

static void run_end(run *r)
{
    if (r->live) deflateEnd(&r->z);
    r->live = 0;
    vgzold_free(r->oz);
    r->oz = NULL;
}

static void run_free(run *r)
{
    run_end(r);
    free(r->obuf);
    r->obuf = NULL;
}

/* Starts a run. Decode's check, the encoder and the known-answer check always make a fresh state (deflateInit2). The
 * search's token tries may instead reset the one they have when its window and memLevel are the same (deflateReset, then
 * deflateParams before anything is deflated), which is faster but not quite the same state: zlib zeroes the window past
 * its input only once per state, and its match search may look at those bytes near the input's end (to break a tie
 * between two matches whose length is then cut to what is left), so a reset state can choose another distance there.
 * The token tries never compare tokens that close to their end; every try that compares bytes starts fresh. */
static int run_start(run *r, const vgz_setting *s, const unsigned char *dict, size_t ndict, uint64_t total, int reuse)
{
    if (!r->obuf && !(r->obuf = malloc(VGZ_OBUF))) return -1;
    if (s->engine != VGZ_ENGINE_ZLIB) {
        /* (always a fresh state: the search's reuse is for the system zlib's tries only) */
        run_end(r);
        if (!(r->oz = s->engine == VGZ_ENGINE_MSO ? vgzold_new_ex(s->level, s->wbits, s->memlevel, s->strategy, 1, 1, 1)
                    : s->engine == VGZ_ENGINE_ZLIB11 ? vgzold_new_ex2(s->level, s->wbits, s->memlevel, s->strategy, 1, 0, 0, 1)
                    : s->engine == VGZ_ENGINE_ZLIB11T ? vgzold_new_ex3(s->level, s->wbits, s->memlevel, s->strategy, 1, 0, 0, 1, 1)
                                                  : vgzold_new(s->level, s->wbits, s->memlevel, s->strategy,
                                                               s->engine == VGZ_ENGINE_ZLIB10_CAP))) return -1;
        if (s->dict && ndict) {
            size_t k = ndict < 32768 ? ndict : 32768;
            if (vgzold_dict(r->oz, dict + ndict - k, (unsigned)k) != Z_OK) { run_end(r); return -1; }
        }
        r->s = *s;
        r->total = total;
        r->cpos = r->opos = 0;
        r->done = 0;
        return 0;
    }
    if (reuse && r->live && r->w == s->wbits && r->m == s->memlevel) {
        if (deflateReset(&r->z) != Z_OK || deflateParams(&r->z, s->level, s->strategy) != Z_OK) { run_end(r); return -1; }
    } else {
        run_end(r);
        memset(&r->z, 0, sizeof r->z);
        if (deflateInit2(&r->z, s->level, Z_DEFLATED, -(int)s->wbits, s->memlevel, s->strategy) != Z_OK) return -1;
        r->live = 1;
        r->w = s->wbits;
        r->m = s->memlevel;
    }
    if (s->dict && ndict) {
        size_t k = ndict < 32768 ? ndict : 32768;
        if (deflateSetDictionary(&r->z, dict + ndict - k, (uInt)k) != Z_OK) { run_end(r); return -1; }
    }
    r->s = *s;
    r->total = total;
    r->cpos = r->opos = 0;
    r->done = 0;
    return 0;
}

/* where the next piece ends */
static uint64_t run_next(const run *r)
{
    uint64_t e = (r->cpos / VGZ_PIECE + 1) * VGZ_PIECE;
    if (r->s.flush != VGZ_FINISH) {
        uint64_t f = (r->cpos / r->s.every + 1) * r->s.every;
        if (f < e) e = f;
    }
    return e < r->total ? e : r->total;
}

/* one deflate() of the run's engine: input from *in, the output buffer refilled; *out_left: its room left after */
static int run_deflate(run *r, const unsigned char **in, unsigned *in_n, unsigned *out_left, int flush)
{
    if (r->oz) {
        unsigned char *o = r->obuf;
        *out_left = VGZ_OBUF;
        return vgzold_deflate(r->oz, in, in_n, &o, out_left, flush);
    }
    r->z.next_in = (Bytef *)(uintptr_t)*in;
    r->z.avail_in = *in_n;
    r->z.next_out = r->obuf;
    r->z.avail_out = VGZ_OBUF;
    int rc = deflate(&r->z, flush);
    *in = r->z.next_in;
    *in_n = r->z.avail_in;
    *out_left = r->z.avail_out;
    return rc;
}

static int run_call(run *r, const unsigned char *p, size_t n, int flush, out_fn out, void *user)
{
    const unsigned char *in = p;
    unsigned in_n = (unsigned)n, left;
    for (;;) {
        int rc = run_deflate(r, &in, &in_n, &left, flush);
        if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) return -1;
        size_t k = VGZ_OBUF - left;
        if (k) {
            if (out(user, r->obuf, k, r->opos)) return -1;
            r->opos += k;
        }
        if (rc == Z_STREAM_END) { r->done = 1; break; }
        if (left) break;
    }
    return in_n ? -1 : 0;
}

/* The next piece: exactly run_next(r) - r->cpos content bytes at p. */
static int run_piece(run *r, const unsigned char *p, size_t n, out_fn out, void *user)
{
    if (r->done || r->cpos + n != run_next(r)) return -1;
    uint64_t end = r->cpos + n;
    int last = end == r->total;
    int at_flush = r->s.flush != VGZ_FINISH && end > 0 &&
                   (r->s.every == VGZ_EVERY_END ? end == r->total : end % r->s.every == 0 && (end < r->total || r->s.flush_end));
    int f = at_flush ? (r->s.flush == VGZ_SYNC ? Z_SYNC_FLUSH : Z_FULL_FLUSH) : last ? Z_FINISH : Z_NO_FLUSH;
    if (run_call(r, p, n, f, out, user)) return -1;
    r->cpos = end;
    if (last && at_flush && run_call(r, NULL, 0, Z_FINISH, out, user)) return -1;
    return 0;
}

/* the whole content from memory */
static int run_mem(run *r, const unsigned char *p, out_fn out, void *user)
{
    do {
        uint64_t e = run_next(r);
        if (run_piece(r, p + r->cpos, (size_t)(e - r->cpos), out, user)) return -1;
    } while (r->cpos < r->total);
    return r->done ? 0 : -1;
}

/* ---- the known-answer check --------------------------------------------------------------------------------------- */

#define KAT_N (96u << 10)

/* The built-in text, the same forever: words (many matches), noise (literals), runs (distance 1) and long copies from
 * 16 to 32 KiB back (the far end of a 32 KiB window, and slides of every smaller one). */
static void kat_text(unsigned char *t)
{
    static const char *const w[18] = { "the ", "zlib ", "family ", "deflate ", "stream ", "record ", "of ", "and ", "window ",
                                       "block ", "match ", "literal ", "\r\n", "0123 ", "VidyaGod ", "known ", "answer ", "check " };
    uint64_t x = 0x9E3779B97F4A7C15ull;
    size_t i = 0;
    while (i < KAT_N) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        unsigned r = (unsigned)((x >> 40) % 100);
        if (r < 3 && i > 40000) {
            size_t back = 16000 + (size_t)((x >> 8) % 16000), len = 40 + (size_t)((x >> 20) % 300);
            for (size_t k = 0; k < len && i < KAT_N; k++, i++) t[i] = t[i - back];
        } else if (r < 6) {
            size_t len = 1 + (size_t)((x >> 12) % 64);
            for (size_t k = 0; k < len && i < KAT_N; k++, i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; t[i] = (unsigned char)(x >> 32); }
        } else if (r < 8) {
            size_t len = 3 + (size_t)((x >> 12) % 400);
            unsigned char c = (unsigned char)(x >> 50);
            for (size_t k = 0; k < len && i < KAT_N; k++, i++) t[i] = c;
        } else {
            for (const char *s = w[(x >> 20) % 18]; *s && i < KAT_N; s++) t[i++] = (unsigned char)*s;
        }
    }
}

/* For zlib 1.0's engines the text goes on with an ending where the cap at the input's end decides: the marker "vgzEN"
 * once followed by zeros, once (more recently) by 'q', and once as the input's last bytes (after a 'Q' nothing else
 * follows, so the last match starts at the marker). The capped search takes the recent copy; the uncapped one goes on
 * past the input's end into the window's zeros and takes the old one. */
static const unsigned char KAT_TAIL[] = "\nvgzEN\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"
                                        " the zlib family's known answer vgzENq and so it ends QvgzEN";
#define KAT_TAIL_N (sizeof KAT_TAIL - 1)
#define KAT_SHORT 20000u

static int kat_out(void *user, const unsigned char *p, size_t n, uint64_t at)
{
    (void)at;
    *(uint32_t *)user = (uint32_t)crc32(*(uint32_t *)user, p, (uInt)n);
    return 0;
}

int vgz_kat(const vgz_setting *s, uint32_t *crc)
{
    if (!vgz_setting_valid(s)) return VG_ERR;
    unsigned char *t = malloc(KAT_N), *t2 = malloc(32768 + KAT_SHORT + KAT_TAIL_N);
    run *r = calloc(1, sizeof *r);
    int rc = VG_ERR;
    if (t && t2 && r) {
        kat_text(t);
        /* a flush every 4099 bytes, whatever the record's distance between them: the flush is what is checked */
        vgz_setting k = *s;
        if (k.flush != VGZ_FINISH) k.every = 4099;
        const unsigned char *in = t, *dict = NULL;
        size_t n = KAT_N, nd = 0;
        if (k.dict) { dict = t; nd = 32768; in = t + 32768; n = KAT_N - 32768; }
        uint32_t c = (uint32_t)crc32(0, NULL, 0);
        if (run_start(r, &k, dict, nd, n, 0) == 0 && run_mem(r, in, kat_out, &c) == 0) rc = VG_OK;
        if (rc == VG_OK && s->engine != VGZ_ENGINE_ZLIB) {
            /* zlib 1.0's engines: a second, short stream (no window slides, so the window past its input is zeros) of
             * the text's first bytes and the ending where the cap decides, its output's CRC going on from the first's */
            size_t nd2 = k.dict ? 32768 : 0;   /* (with a dictionary: the text's first 32 KiB, as in the first stream) */
            memcpy(t2, t, nd2 + KAT_SHORT);
            /* (engine 3: the short stream starts with a run, the string at index 0 matched where there is no dictionary) */
            if (s->engine == VGZ_ENGINE_MSO) memset(t2 + nd2, 'v', 16);
            memcpy(t2 + nd2 + KAT_SHORT, KAT_TAIL, KAT_TAIL_N);
            n = KAT_SHORT + KAT_TAIL_N;
            rc = run_start(r, &k, t2, nd2, n, 0) == 0 && run_mem(r, t2 + nd2, kat_out, &c) == 0 ? VG_OK : VG_ERR;
        }
        if (rc == VG_OK) *crc = c;
        run_free(r);
    }
    free(t);
    free(t2);
    free(r);
    return rc;
}

/* ---- the search --------------------------------------------------------------------------------------------------- */

#define X1 2048u                  /* the first try: this much content */
#define X2 16000u                 /* the second: this much (it fits a 2^14 window: 16000 <= 16384 - 262) */
#define X3 (256u << 10)           /* the third: the setting itself over this much, its bytes against the stream's */
#define SAFE 600u                 /* tokens that start this close to a try's end are not compared */
#define ORIG_CAP (320u << 10)     /* the stream's first bytes kept for the tries to compare with */
#define CAND_CAP (256u << 10)     /* a try's output at most */
#define MAX_VERIFY 6              /* settings checked over a whole stream at most */
#define FULL_SEARCHES 16          /* streams per decode that get every setting tried */
#define MAX_CAND 4800
#define NHIT 8
#define NKAT 16

static const uint8_t LEVELS[9] = { 6, 9, 1, 5, 4, 7, 8, 3, 2 };
static const uint8_t MEMS[9] = { 8, 9, 7, 6, 5, 4, 3, 2, 1 };

struct vgz_search {
    unsigned flags;               /* VGZ_OLD_ZLIB, VGZ_END_FLUSH, VGZ_MSO_ZLIB */
    vgz_setting hit[NHIT];        /* settings that made earlier streams, the latest first */
    int nhit;
    int full_left;
    run r;                        /* the tries' deflate */
    vgd_survey *sv, *sc;          /* the stream's survey, and a try's */
    unsigned char *pre;           /* the stream's first X3 content bytes */
    size_t npre;
    unsigned char *orig;          /* its first ORIG_CAP bytes */
    size_t norig;
    unsigned char *cand;          /* a try's output */
    size_t ncand, capc;
    int cand_over;
    vgz_setting *cands;
    struct { vgz_setting s; uint32_t kat; } kc[NKAT];
    int nkc;
    run fr;                       /* the latest hit's check, run along the survey (vgz_decode) */
    unsigned char *fpiece, *fcmp;
    uint64_t nfast, ntries, nchecks;   /* vgz_search_counts */
    vgm_memory mem;               /* the model's (dmodel.h), across the decode's streams */
};

vgm_memory *vgz_search_memory(vgz_search *s) { return &s->mem; }

vgz_search *vgz_search_new(void) { return vgz_search_new_flags(0); }

vgz_search *vgz_search_new_flags(unsigned flags)
{
    vgz_search *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->flags = flags & (VGZ_OLD_ZLIB | VGZ_END_FLUSH | VGZ_MSO_ZLIB | VGZ_ZLIB11 | VGZ_ZLIB11T);
    s->full_left = FULL_SEARCHES;
    s->sv = malloc(sizeof *s->sv);
    s->sc = malloc(sizeof *s->sc);
    s->pre = malloc(X3);
    s->orig = malloc(ORIG_CAP);
    s->cands = malloc(MAX_CAND * sizeof *s->cands);
    s->fpiece = malloc(VGZ_PIECE);
    s->fcmp = malloc(VGZ_OBUF);
    if (!s->sv || !s->sc || !s->pre || !s->orig || !s->cands || !s->fpiece || !s->fcmp) { vgz_search_free(s); return NULL; }
    return s;
}

void vgz_search_counts(const vgz_search *s, uint64_t *fast, uint64_t *tries, uint64_t *checks)
{
    *fast = s->nfast;
    *tries = s->ntries;
    *checks = s->nchecks;
}

void vgz_search_free(vgz_search *s)
{
    if (!s) return;
    run_free(&s->r);
    run_free(&s->fr);
    free(s->sv); free(s->sc); free(s->pre); free(s->orig); free(s->cand); free(s->cands); free(s->fpiece); free(s->fcmp);
    free(s);
}

static void survey_reset(vgd_survey *v, uint64_t upto)
{
    v->upto = upto;
    v->nm = 0;
    v->overflow = 0;
    v->nmatch = 0;
    v->maxdist = 0;
    v->reaches_back = 0;
    v->dist1_only = 1;
    v->any_fixed = v->any_dynamic = v->any_stored = 0;
    v->blocks = 0;
    v->first_type = -1;
    v->first_final = 0;
    v->first_syms = v->first_end = v->max_syms = 0;
    v->first_stored = UINT64_MAX;
    v->sync[0] = v->sync[1] = 0;
    v->nsync = v->last_sync = 0;
    v->bad_pad = 0;
    v->far3 = v->short_match = 0;
}

struct vstate;
static void f_feed(struct vstate *V, const unsigned char *p, size_t n);

/* the survey's writer: the first X3 content bytes kept; with the fast check (vgz_decode), the content also written and
 * given to the latest hit's deflate */
typedef struct capw { vgz_search *S; uint64_t n; vg_writer *content; struct vstate *fast; int werr; } capw;
static int cap_write(void *ctx, const void *b, size_t n)
{
    capw *c = ctx;
    if (c->n < X3) {
        size_t k = X3 - (size_t)c->n < n ? X3 - (size_t)c->n : n;
        memcpy(c->S->pre + c->n, b, k);
        c->S->npre = (size_t)c->n + k;
    }
    if (c->content && c->content->write(c->content->ctx, b, n) != VG_OK) { c->werr = 1; return VG_ERR; }
    if (c->fast) f_feed(c->fast, b, n);
    c->n += n;
    return VG_OK;
}

static int count_write(void *ctx, const void *b, size_t n) { (void)b; *(uint64_t *)ctx += n; return VG_OK; }

typedef struct memr { const unsigned char *p; } memr;
static int memr_read(void *ctx, uint64_t at, void *b, size_t n) { memcpy(b, ((const memr *)ctx)->p + at, n); return VG_OK; }

static void add_cand(vgz_setting *out, size_t *n, size_t cap, const vgz_setting *s, const vgz_setting *hits, int nhit)
{
    for (int i = 0; i < nhit; i++) if (same_setting(&hits[i], s)) return;
    if (*n < cap) out[(*n)++] = *s;
}

/* Whether zlib's deflate at the setting's level can have chosen the stream's matches (every engine decides alike here):
 * at levels 4 to 9 (deflate_slow) it drops a match of 3 bytes that reaches more than TOO_FAR (4096) bytes back, and
 * with the filtered strategy every match of 5 bytes or fewer. Levels 1 to 3 (deflate_fast) drop neither; Huffman-only
 * and RLE do not look at the level. */
static int level_fits(const vgd_survey *v, const vgz_setting *s)
{
    if (s->strategy == Z_HUFFMAN_ONLY || s->strategy == Z_RLE || s->level < 4) return 1;
    if (v->far3) return 0;
    if (s->strategy == Z_FILTERED && v->short_match) return 0;
    return 1;
}

/* The settings that could have made the stream its survey describes, the likely ones first; *first_new: where the
 * settings that are not earlier hits begin. */
static size_t candidates(vgz_search *S, const vgd_survey *v, uint64_t produced, int have_hist, int full, size_t *first_new)
{
    vgz_setting *out = S->cands;
    size_t n = 0;
    *first_new = 0;
    /* the flush patterns: none, or a flush after every K content bytes, K being where the first sync marker is */
    vgz_setting base[2];
    int nb = 0;
    memset(base, 0, sizeof base);
    uint64_t K = 0;
    if (v->nsync == 0) nb = 1;
    else {
        K = v->sync[0];
        if (K == 0) return 0;
        int fe = v->last_sync == produced && produced % K == 0;
        base[0].flush = VGZ_SYNC; base[0].every = K; base[0].flush_end = (uint8_t)fe;
        /* one flush, at the end: with VGZ_END_FLUSH, the setting that says so whatever the stream's size */
        if ((S->flags & VGZ_END_FLUSH) && v->nsync == 1 && fe && K == produced) base[0].every = VGZ_EVERY_END;
        base[1] = base[0];
        base[1].flush = VGZ_FULL;
        nb = 2;
    }
    /* the windows that can reach its longest distance, one per class of windows the stream cannot tell apart (all
     * those at least as large as the stream itself, plus 262, make the same bytes) */
    int wmin = 0;
    for (int w = 9; w <= 15; w++) if ((1u << w) - 262 >= v->maxdist) { wmin = w; break; }
    if (!wmin) return 0;
    uint8_t wl[7];
    int nw = 0;
    wl[nw++] = 15;
    if (!have_hist)
        for (int w = 14; w >= wmin; w--) if ((uint64_t)(1u << w) - 262 < produced) wl[nw++] = (uint8_t)w;
    /* no block holds more symbols than the buffer: memLevel is at least the one whose buffer the largest one fits */
    int mmin = 1;
    while (mmin <= 9 && (1ull << (mmin + 6)) - 1 < v->max_syms) mmin++;
    if (mmin > 9) return 0;
    uint8_t dl[2];
    int nd = 0;
    if (have_hist) dl[nd++] = 1;
    if (!have_hist || !v->reaches_back) dl[nd++] = 0;
    /* per engine: the memLevels, the strategies (the engines the search asks for: 0 always, 1 and 2 with VGZ_OLD_ZLIB, 3
     * with VGZ_MSO_ZLIB, 4 with VGZ_ZLIB11, 5 with VGZ_ZLIB11T) */
    int on_e[6] = { 1, !!(S->flags & VGZ_OLD_ZLIB), !!(S->flags & VGZ_OLD_ZLIB), !!(S->flags & VGZ_MSO_ZLIB), !!(S->flags & VGZ_ZLIB11),
                    !!(S->flags & VGZ_ZLIB11T) };
    int ok_e[6] = { 0, 0, 0, 0, 0, 0 }, mfix_e[6] = { 0, 0, 0, 0, 0, 0 }, nm_e[6] = { 0, 0, 0, 0, 0, 0 }, ns_e[6] = { 0, 0, 0, 0, 0, 0 };
    uint8_t ml_e[6][9], sl_e[6][5];
    for (int e = 0; e < 6; e++) {
        if (!on_e[e]) continue;
        int modern = e == VGZ_ENGINE_ZLIB || e == VGZ_ENGINE_MSO;   /* (zlib 1.2 and later's block ends and strategies) */
        /* a first block that is not the last one ended when zlib's symbol buffer filled, 2^(memLevel+6) - 1 symbols
         * (unless a flush ended it); zlib 1.0's (engine 1) may also have ended it early, after a multiple of 4096 */
        int mfix = 0, mhint = 0, ok = 1;
        if (!v->first_final && v->blocks > 1) {
            int m = 0;
            for (int mm = 1; mm <= 9; mm++) if (v->first_syms + 1 == 1ull << (mm + 6)) m = mm;
            int by_flush = K && v->first_end == K;
            int truncated = !modern && v->first_syms && v->first_syms % 4096 == 0;
            if (v->first_type == 0) {
                /* a stored first block covers the buffer's symbols, matches among them: the largest buffer it holds */
                for (int mm = 1; mm <= 9; mm++) if ((1ull << (mm + 6)) - 1 <= v->first_syms) mhint = mm;
            } else if (!by_flush && !truncated) {
                if (!m || m < mmin) ok = 0;
                mfix = m;
            }
        }
        int nm = 0;
        if (mfix) ml_e[e][nm++] = (uint8_t)mfix;
        else {
            if (mhint >= mmin) ml_e[e][nm++] = (uint8_t)mhint;
            for (int i = 0; i < 9; i++) if (MEMS[i] != mhint && MEMS[i] >= mmin) ml_e[e][nm++] = MEMS[i];
        }
        /* the strategies (zlib 1.0 had no RLE and no fixed strategy) */
        int ns = 0;
        if (v->nmatch == 0) sl_e[e][ns++] = Z_HUFFMAN_ONLY;
        else if (v->dist1_only && modern) sl_e[e][ns++] = Z_RLE;
        sl_e[e][ns++] = Z_DEFAULT_STRATEGY;
        sl_e[e][ns++] = Z_FILTERED;
        if (!v->any_dynamic && modern) sl_e[e][ns++] = Z_FIXED;
        ok_e[e] = ok;
        mfix_e[e] = mfix;
        nm_e[e] = nm;
        ns_e[e] = ns;
    }

    /* the settings that made earlier streams, where they fit */
    for (int i = 0; i < S->nhit; i++) {
        const vgz_setting *h = &S->hit[i];
        int e = h->engine;
        if (e > 5 || !on_e[e] || !ok_e[e]) continue;
        int ok = h->wbits >= wmin && (!mfix_e[e] || h->memlevel == mfix_e[e]) && h->memlevel >= mmin &&
                 (h->dict ? have_hist : !have_hist || !v->reaches_back);
        if (ok && v->nsync == 0) ok = h->flush == VGZ_FINISH;
        if (ok && v->nsync) ok = h->flush != VGZ_FINISH && h->every == base[0].every && h->flush_end == base[0].flush_end;
        if (ok) ok = level_fits(v, h);
        if (ok && n < MAX_CAND) out[n++] = *h;
    }
    *first_new = n;
    /* then every other one (the common ones only, once the full searches are spent): the system zlib's, then, when the
     * search asks for them, zlib 1.0's without and with the cap */
    static const uint8_t COMMON_LEVELS[3] = { 6, 9, 1 };
    for (int e = 0; e < 6; e++) {
        if (!on_e[e] || !ok_e[e]) continue;
        int nm = nm_e[e], ns = ns_e[e];
        for (int b = 0; b < nb; b++)
            for (int di = 0; di < nd; di++)
                for (int mi = 0; mi < (full ? nm : (nm < 2 ? nm : 2)); mi++)
                    for (int wi = 0; wi < (full ? nw : 1); wi++)
                        for (int si = 0; si < (full ? ns : 1); si++) {
                            vgz_setting s = base[b];
                            s.engine = (uint8_t)e;
                            s.dict = dl[di];
                            s.memlevel = ml_e[e][mi];
                            s.wbits = wl[wi];
                            s.strategy = sl_e[e][si];
                            if (s.strategy == Z_HUFFMAN_ONLY || s.strategy == Z_RLE) {
                                /* neither looks at the level or the window: one try per memLevel */
                                if (wi == 0) { s.level = 6; add_cand(out, &n, MAX_CAND, &s, S->hit, S->nhit); }
                                if (full) continue;
                                s.strategy = Z_DEFAULT_STRATEGY;   /* (the common ones: the default strategy too) */
                            }
                            for (int li = 0; li < (full ? 9 : 3); li++) {
                                s.level = full ? LEVELS[li] : COMMON_LEVELS[li];
                                if (level_fits(v, &s)) add_cand(out, &n, MAX_CAND, &s, S->hit, S->nhit);
                            }
                        }
    }
    return n;
}

static int cand_out(void *user, const unsigned char *p, size_t n, uint64_t at)
{
    vgz_search *S = user;
    (void)at;
    if (n > CAND_CAP - S->ncand) { S->cand_over = 1; return -1; }
    if (S->ncand + n > S->capc) {
        size_t c = S->capc ? S->capc : 65536;
        while (c < S->ncand + n) c *= 2;
        if (c > CAND_CAP) c = CAND_CAP;
        unsigned char *q = realloc(S->cand, c);
        if (!q) { S->cand_over = 1; return -1; }
        S->cand = q;
        S->capc = c;
    }
    memcpy(S->cand + S->ncand, p, n);
    S->ncand += n;
    return 0;
}

/* One try on the first X content bytes: 1 when it passes (and *exact: it was the whole stream, bit for bit), 0 when
 * it fails, -1 when zlib cannot be started (out of memory). */
static int try_prefix(vgz_search *S, const vgz_setting *s, const unsigned char *hist, size_t nh, uint64_t produced,
                      uint64_t used, uint64_t X, int *exact)
{
    uint64_t L = produced < X ? produced : X;
    *exact = L == produced;
    if (run_start(&S->r, s, hist, nh, L, !*exact)) return -1;
    S->ncand = 0;
    S->cand_over = 0;
    if (run_mem(&S->r, S->pre, cand_out, S)) return 0;
    if (*exact) return S->ncand == used && used <= S->norig && memcmp(S->cand, S->orig, (size_t)used) == 0;
    /* the try's tokens against the stream's, below where the try's end could change them */
    uint64_t lim = L - SAFE, sink = 0;
    if (S->sv->first_stored < lim) lim = S->sv->first_stored;
    survey_reset(S->sc, lim);
    memr m = { S->cand };
    vg_reader cr = { &m, S->ncand, memr_read };
    vg_writer dw = { &sink, count_write };
    vgd_decode_args d = { &cr, 0, S->ncand, L, hist, nh, &dw, NULL, 0, NULL, NULL, S->sc, NULL, NULL };
    vgd_decode_result res;
    char why[64];
    if (vgd_decode(&d, &res, why, sizeof why) != VG_OK || S->sc->overflow) return 0;
    /* (zlib keeps a short try's data in a stored block when that is smaller, the stream may have one of its own: only
     * where both show their tokens can they be compared; where neither does, the try tells nothing and passes) */
    if (S->sc->first_stored < lim) lim = S->sc->first_stored;
    size_t i = 0, j = 0;
    while (j < S->sc->nm && S->sc->m[j].pos < lim) j++;
    while (i < S->sv->nm && S->sv->m[i].pos < lim) i++;
    if (i != j) return 0;
    for (size_t k = 0; k < i; k++)
        if (S->sv->m[k].pos != S->sc->m[k].pos || S->sv->m[k].len != S->sc->m[k].len || S->sv->m[k].dist != S->sc->m[k].dist) return 0;
    return 1;
}

/* The third try, for streams longer than X2: the setting itself (the whole stream's call pattern) over the first X3
 * content bytes; every byte it has made by then is final, and must be the stream's. 1: passes (also when it has made
 * none yet), 0: fails, -1: zlib cannot be started. */
typedef struct p3 { vgz_search *S; int bad; } p3;
static int p3_out(void *user, const unsigned char *p, size_t n, uint64_t at)
{
    p3 *T = user;
    if (at >= T->S->norig) return 0;
    size_t k = n < T->S->norig - at ? n : (size_t)(T->S->norig - at);
    if (memcmp(p, T->S->orig + at, k) != 0) { T->bad = 1; return -1; }
    return 0;
}
static int try_real(vgz_search *S, const vgz_setting *s, const unsigned char *hist, size_t nh, uint64_t produced,
                    uint64_t used, int *exact)
{
    *exact = 0;
    if (run_start(&S->r, s, hist, nh, produced, 0)) return -1;
    p3 T = { S, 0 };
    uint64_t have = S->npre;
    /* a stream whose content and bytes are all kept is made to its end: then the try is the whole stream's check */
    int whole = have == produced && used <= S->norig;
    while (S->r.cpos < have && !S->r.done) {
        uint64_t e = run_next(&S->r);
        if (e > have) break;
        if (run_piece(&S->r, S->pre + S->r.cpos, (size_t)(e - S->r.cpos), p3_out, &T)) return 0;
        if (S->r.opos >= S->norig && !whole) break;
    }
    if (T.bad) return 0;
    /* (a pass either way: *exact says whether the whole check holds, 1, or does not, -1) */
    if (whole) *exact = S->r.done && S->r.opos == used ? 1 : -1;
    return 1;
}

/* the check of one setting over the whole stream, as its content is inflated (and, for the first, written) */
typedef struct vstate {
    run *r;
    const vg_reader *container;
    uint64_t at, used, total;
    vg_writer *content;
    unsigned char *piece;
    size_t pn;
    unsigned char *cmp;
    uint32_t *crc;
    int bad, zerr, werr;
} vstate;

static int v_out(void *user, const unsigned char *p, size_t n, uint64_t at)
{
    vstate *V = user;
    if (at + n > V->used) { V->bad = 1; return -1; }
    while (n) {
        size_t k = n < VGZ_OBUF ? n : VGZ_OBUF;
        if (rd(V->container, V->at + at, V->cmp, k) != VG_OK || memcmp(V->cmp, p, k) != 0) { V->bad = 1; return -1; }
        for (size_t q = 0; q < k;) {
            uint64_t seg = (at + q) / VGZ_SEG, room = (seg + 1) * VGZ_SEG - (at + q);
            size_t t = k - q < room ? k - q : (size_t)room;
            V->crc[seg] = (uint32_t)crc32(V->crc[seg], p + q, (uInt)t);
            q += t;
        }
        p += k;
        at += k;
        n -= k;
    }
    return 0;
}

static void v_feed(vstate *V, const unsigned char *p, size_t n)
{
    while (n && !V->bad && !V->zerr) {
        if (V->r->cpos + V->pn >= V->total) { V->bad = 1; return; }
        uint64_t end = run_next(V->r);
        size_t need = (size_t)(end - V->r->cpos) - V->pn, k = n < need ? n : need;
        memcpy(V->piece + V->pn, p, k);
        V->pn += k;
        p += k;
        n -= k;
        if (V->pn == (size_t)(end - V->r->cpos)) {
            if (run_piece(V->r, V->piece, V->pn, v_out, V)) { if (!V->bad) V->zerr = 1; return; }
            V->pn = 0;
        }
    }
}

static int v_write(void *ctx, const void *b, size_t n)
{
    vstate *V = ctx;
    if (V->content && V->content->write(V->content->ctx, b, n) != VG_OK) { V->werr = 1; return VG_ERR; }
    v_feed(V, b, n);
    /* with no content to write, a stream already known to differ need not be inflated to its end */
    return (V->bad || V->zerr) && !V->content ? VG_ERR : VG_OK;
}

/* The FAST check: the latest hit run along the survey's own inflate, before the stream's size is known. A piece is
 * given to deflate only once content after it has come (so it is not the last), and the last one when the stream has
 * ended (f_finish): the same pieces, flushes and Z_FINISH as the stream's call pattern, so what it makes is what verify
 * would. Its first differing byte stops it (V->bad); the inflate goes on for the survey and the content. */
static void f_feed(vstate *V, const unsigned char *p, size_t n)
{
    while (n && !V->bad && !V->zerr) {
        size_t need = (size_t)(run_next(V->r) - V->r->cpos);
        if (V->pn == need) {
            if (run_piece(V->r, V->piece, V->pn, v_out, V)) { if (!V->bad) V->zerr = 1; return; }
            V->pn = 0;
            continue;
        }
        size_t k = n < need - V->pn ? n : need - V->pn;
        memcpy(V->piece + V->pn, p, k);
        V->pn += k;
        p += k;
        n -= k;
    }
}

/* the stream has ended after `produced` content bytes and `used` bytes: 1 when the hit made it bit for bit */
static int f_finish(vstate *V, uint64_t produced, uint64_t used)
{
    if (V->bad || V->zerr || V->r->cpos + V->pn != produced) return 0;
    V->r->total = produced;
    if (run_piece(V->r, V->piece, V->pn, v_out, V)) return 0;
    return V->r->done && !V->bad && V->r->opos == used;
}

/* 1: the setting makes the stream bit for bit (f gets its segment CRCs); 0: it does not; -1: stop (err set) */
static int verify(vgz_search *S, const vgu_decode_args *a, const vgz_setting *s, uint64_t produced, uint64_t used,
                  vg_writer *content, vgz_found *f, char *err, size_t errlen)
{
    run *r = calloc(1, sizeof *r);
    vstate V;
    memset(&V, 0, sizeof V);
    V.r = r;
    V.container = a->container;
    V.at = a->at;
    V.used = used;
    V.total = produced;
    V.content = content;
    size_t ncrc = (size_t)((used + VGZ_SEG - 1) / VGZ_SEG);
    V.piece = malloc(VGZ_PIECE);
    V.cmp = malloc(VGZ_OBUF);
    V.crc = calloc(ncrc ? ncrc : 1, sizeof *V.crc);
    int rc = -1;
    S->nchecks++;
    if (!r || !V.piece || !V.cmp || !V.crc) { seterr(err, errlen, "deflate: out of memory"); goto out; }
    for (size_t i = 0; i < ncrc; i++) V.crc[i] = (uint32_t)crc32(0, NULL, 0);
    size_t nh = a->nhistory < 32768 ? a->nhistory : 32768;
    const unsigned char *hist = a->history ? a->history + a->nhistory - nh : NULL;
    if (run_start(r, s, hist, nh, produced, 0)) { seterr(err, errlen, "deflate: zlib does not start (out of memory)"); goto out; }
    vg_writer w = { &V, v_write };
    vgd_decode_args d = { a->container, a->at, a->n, a->max_out, a->history, a->nhistory, &w, NULL, 0, NULL, NULL, NULL,
                          content ? a->window : NULL, content ? a->nwindow : NULL };
    vgd_decode_result res;
    char why[200];
    int drc = vgd_decode(&d, &res, why, sizeof why);
    if (V.werr) { seterr(err, errlen, "deflate: the content cannot be written"); goto out; }
    if (drc != VG_OK && content) { seterr(err, errlen, "%s", why); goto out; }
    rc = 0;
    if (V.bad || V.zerr || drc != VG_OK || res.produced != produced) goto out;
    if (!r->done && produced == 0 && run_piece(r, V.piece, 0, v_out, &V)) goto out;
    if (!r->done || r->opos != used || V.bad) goto out;
    f->crc = V.crc;
    f->ncrc = ncrc;
    V.crc = NULL;
    rc = 1;
out:
    if (r) run_free(r);
    free(r);
    free(V.piece);
    free(V.cmp);
    free(V.crc);
    return rc;
}

/* A try that was the whole stream (try_prefix's *exact: a fresh state, the stream's own call pattern over its whole
 * content, its bytes the stream's) is that setting's check over the whole stream already: its content is the first
 * `produced` bytes kept from the survey, its bytes the stream's first `used` kept in orig. 1 (f gets the CRCs), -1. */
static int take_exact(vgz_search *S, uint64_t used, uint64_t produced, vg_writer *content, vgz_found *f, char *err,
                      size_t errlen)
{
    if (produced > S->npre || used > S->norig) return 0;   /* (never: an exact try needed both) */
    size_t ncrc = (size_t)((used + VGZ_SEG - 1) / VGZ_SEG);
    uint32_t *crc = calloc(ncrc ? ncrc : 1, sizeof *crc);
    if (!crc) { seterr(err, errlen, "deflate: out of memory"); return -1; }
    for (size_t i = 0; i < ncrc; i++) {
        uint64_t lo = (uint64_t)i * VGZ_SEG, hi = lo + VGZ_SEG < used ? lo + VGZ_SEG : used;
        crc[i] = (uint32_t)crc32(crc32(0, NULL, 0), S->orig + lo, (uInt)(hi - lo));
    }
    if (content && produced && content->write(content->ctx, S->pre, (size_t)produced) != VG_OK) {
        free(crc);
        seterr(err, errlen, "deflate: the content cannot be written");
        return -1;
    }
    f->crc = crc;
    f->ncrc = ncrc;
    return 1;
}

static int search_kat(vgz_search *S, const vgz_setting *s, uint32_t *kat)
{
    for (int i = 0; i < S->nkc; i++) if (same_setting(&S->kc[i].s, s)) { *kat = S->kc[i].kat; return VG_OK; }
    if (vgz_kat(s, kat) != VG_OK) return VG_ERR;
    int i = S->nkc < NKAT ? S->nkc++ : NKAT - 1;
    S->kc[i].s = *s;
    S->kc[i].kat = *kat;
    return VG_OK;
}

static void note_hit(vgz_search *S, const vgz_setting *s)
{
    int i = 0;
    while (i < S->nhit && !same_setting(&S->hit[i], s)) i++;
    if (i == S->nhit) i = S->nhit < NHIT ? S->nhit++ : NHIT - 1;
    memmove(S->hit + 1, S->hit, (size_t)i * sizeof *S->hit);
    S->hit[0] = *s;
}

int vgz_decode(vgz_search *S, const vgu_decode_args *a, vgz_found *f, char *err, size_t errlen)
{
    memset(f, 0, sizeof *f);
    /* the zlib this build runs must be the one it was built against (zlib's own rule), or nothing it checks holds */
    if (strcmp(zlibVersion(), ZLIB_VERSION) != 0) return 0;
    size_t nh = a->nhistory < 32768 ? a->nhistory : 32768;
    const unsigned char *hist = a->history ? a->history + a->nhistory - nh : NULL;
    /* The survey, and the first X3 content bytes. When an earlier stream was found, the latest setting found is run
     * along it (most streams of an archive share one): the content is written as it is inflated, and a stream that
     * setting makes needs nothing more. A setting that the search below would try first, and keep, when it makes the
     * stream: the tries are what a stream must pass to be made, and the earlier hits are its first candidates. */
    vgd_survey *v = S->sv;
    survey_reset(v, X2);
    S->npre = 0;
    vstate FV;
    memset(&FV, 0, sizeof FV);
    size_t fncrc = (size_t)((a->n + VGZ_SEG - 1) / VGZ_SEG);
    vgz_setting fs = S->hit[0];
    int fast = S->nhit > 0 && a->content;
    if (fast) {
        FV.r = &S->fr;
        FV.container = a->container;
        FV.at = a->at;
        FV.used = a->n;
        FV.piece = S->fpiece;
        FV.cmp = S->fcmp;
        FV.crc = malloc((fncrc ? fncrc : 1) * sizeof *FV.crc);
        if (!FV.crc) { seterr(err, errlen, "deflate: out of memory"); return -1; }
        for (size_t i = 0; i < fncrc; i++) FV.crc[i] = (uint32_t)crc32(0, NULL, 0);
        if (run_start(&S->fr, &fs, hist, nh, UINT64_MAX, 0)) { free(FV.crc); seterr(err, errlen, "deflate: zlib does not start (out of memory)"); return -1; }
    }
    capw cw = { S, 0, fast ? a->content : NULL, fast ? &FV : NULL, 0 };
    vg_writer w = { &cw, cap_write };
    vgd_decode_args d = { a->container, a->at, a->n, a->max_out, a->history, a->nhistory, &w, NULL, 0, NULL, NULL, v,
                          a->window, a->nwindow };
    vgd_decode_result res;
    char why[160];
    int drc = vgd_decode(&d, &res, why, sizeof why);
    /* (with the fast check the content is written, whole or in part: the token decode that follows writes none) */
    f->content_written = fast && cw.n > 0;
    if (cw.werr) { free(FV.crc); seterr(err, errlen, "deflate: the content cannot be written"); return -1; }
    if (drc != VG_OK) { free(FV.crc); return 0; }   /* (the token decode says why) */
    if (fast) f->content_written = 1;
    uint64_t produced = res.produced, used = res.used;
    f->used = used;
    f->produced = produced;
    int full = S->full_left > 0;
    size_t first_new = 0, nc = 0;
    if (!v->bad_pad && !v->overflow) nc = candidates(S, v, produced, nh > 0, full, &first_new);
    if (fast) {
        /* kept only where the search would try it first */
        int ok = nc && first_new && same_setting(&S->cands[0], &fs) && f_finish(&FV, produced, used);
        if (ok && search_kat(S, &fs, &f->kat) == VG_OK) {
            f->setting = fs;
            f->crc = FV.crc;
            f->ncrc = (size_t)((used + VGZ_SEG - 1) / VGZ_SEG);
            S->nfast++;
            return 1;   /* (it is the latest hit already: note_hit would leave the hits as they are) */
        }
        free(FV.crc);
        FV.crc = NULL;
        if (ok) { seterr(err, errlen, "deflate: zlib does not start (out of memory)"); return -1; }
    }
    if (v->bad_pad || v->overflow) return 0;
    S->norig = used < ORIG_CAP ? (size_t)used : ORIG_CAP;
    if (rd(a->container, a->at, S->orig, S->norig) != VG_OK) return 0;
    /* Each setting that passes the tries is checked over the whole stream at once, so the search stops at the first
     * that makes it (the same one it would find by first gathering up to MAX_VERIFY that pass, then checking them in
     * order: the tries do not depend on the checks). */
    int np = 0, went_on = 0;
    for (size_t i = 0; i < nc && np < MAX_VERIFY; i++) {
        if (i >= first_new) went_on = 1;
        const vgz_setting *cs = &S->cands[i];
        S->ntries++;
        int exact = 0, t = try_prefix(S, cs, hist, nh, produced, used, X1, &exact);
        if (t > 0 && !exact) t = try_prefix(S, cs, hist, nh, produced, used, X2, &exact);
        if (t > 0 && !exact) t = try_real(S, cs, hist, nh, produced, used, &exact);
        if (t < 0) { seterr(err, errlen, "deflate: zlib does not start (out of memory)"); return -1; }
        if (!t) continue;
        np++;
        if (exact < 0) continue;   /* (try_real made the whole stream, and not bit for bit: a check that failed) */
        if (fast && same_setting(cs, &fs)) continue;   /* (the fast check was this one's whole check: it failed) */
        int r = exact ? take_exact(S, used, produced, f->content_written ? NULL : a->content, f, err, errlen)
                      : verify(S, a, cs, produced, used, f->content_written ? NULL : a->content, f, err, errlen);
        f->content_written = 1;
        if (r < 0) return -1;
        if (r == 1) {
            if (search_kat(S, cs, &f->kat) != VG_OK) {
                free(f->crc); f->crc = NULL;
                seterr(err, errlen, "deflate: zlib does not start (out of memory)");
                return -1;
            }
            f->setting = *cs;
            note_hit(S, cs);
            return 1;
        }
        if (exact) break;
    }
    /* a full search that found nothing spends one of the decode's */
    if (went_on && full) S->full_left--;
    return 0;
}

/* ---- a family unit's body ----------------------------------------------------------------------------------------- */

size_t vgz_put_head(unsigned char *p, const vgz_found *f)
{
    const vgz_setting *s = &f->setting;
    size_t n = 0;
    p[n++] = s->level;
    p[n++] = s->wbits;
    p[n++] = s->memlevel;
    p[n++] = s->strategy;
    p[n++] = (unsigned char)(s->flush | s->flush_end << 2 | s->dict << 3 | s->engine << 4);
    if (s->flush != VGZ_FINISH) n += put_v(p + n, s->every);
    st32(p + n, f->kat);
    n += 4;
    n += put_v(p + n, f->produced);
    n += put_v(p + n, f->used);
    return n;
}

int vgz_get_body(const vg_reader *record, uint64_t at, uint64_t end, vgz_setting *s, uint32_t *kat, uint64_t *produced,
                 uint64_t *used, uint64_t *crc_at, uint64_t *body_end, char *err, size_t errlen)
{
    unsigned char h[VGZ_BODY_HEAD_MAX];
    if (at > end || end > record->size) { seterr(err, errlen, "deflate: a family record outside its record"); return VG_ERR; }
    size_t hn = end - at < VGZ_BODY_HEAD_MAX ? (size_t)(end - at) : VGZ_BODY_HEAD_MAX, i = 5;
    if (hn < 5 + 4 + 2 || rd(record, at, h, hn) != VG_OK) { seterr(err, errlen, "deflate: a family record that does not read"); return VG_ERR; }
    memset(s, 0, sizeof *s);
    s->level = h[0];
    s->wbits = h[1];
    s->memlevel = h[2];
    s->strategy = h[3];
    s->flush = h[4] & 3;
    s->flush_end = (h[4] >> 2) & 1;
    s->dict = (h[4] >> 3) & 1;
    s->engine = (h[4] >> 4) & 7;
    int bad = (h[4] >> 7) != 0;
    if (s->flush != VGZ_FINISH && get_v(h, hn, &i, &s->every)) bad = 1;
    if (!bad && i + 4 > hn) bad = 1;
    if (!bad) { *kat = le32(h + i); i += 4; }
    if (!bad && (get_v(h, hn, &i, produced) || get_v(h, hn, &i, used))) bad = 1;
    if (bad || !vgz_setting_valid(s) || *used == 0 || *used > (1ull << 50)) {
        seterr(err, errlen, "deflate: a family record whose setting does not read");
        return VG_ERR;
    }
    uint64_t ncrc = (*used + VGZ_SEG - 1) / VGZ_SEG;
    *crc_at = at + i;
    if (ncrc * 4 > end - *crc_at) { seterr(err, errlen, "deflate: a family record shorter than its CRCs"); return VG_ERR; }
    *body_end = *crc_at + ncrc * 4;
    return VG_OK;
}

/* ---- the encoder -------------------------------------------------------------------------------------------------- */

typedef struct cpk { uint64_t cpos, opos; z_stream *z; vgzold *oz; } cpk;   /* one of z, oz */

struct vgz_cursor {
    struct { vgz_setting s; uint32_t kat; } kc[64];
    int nkc;
    const vg_reader *content;
    uint64_t cat, cn;
    unsigned char dict[32768];
    size_t ndict;
    vgz_setting s;
    uint64_t used;
    uint32_t *crc;
    size_t ncrc;
    run r;
    int alive;                    /* r is where the stream's state really is at r.cpos / r.opos */
    unsigned char *in;
    unsigned char *seg;           /* the verified segment */
    uint64_t seg_at;
    size_t seg_n;
    int seg_ok;
    unsigned char *carry;         /* the last piece's output, from carry_at */
    uint64_t carry_at;
    size_t carry_n, carry_cap;
    int carry_over;
    cpk cp[VGZ_MAX_CP];
    int ncp;
    uint64_t spacing;
};

static void cp_free(cpk *k)
{
    if (k->z) { deflateEnd(k->z); free(k->z); }
    vgzold_free(k->oz);
    k->z = NULL;
    k->oz = NULL;
}

static void drop_cps(vgz_cursor *c)
{
    for (int i = 0; i < c->ncp; i++) cp_free(&c->cp[i]);
    c->ncp = 0;
    c->spacing = VGZ_CP_SPACING;
}

vgz_cursor *vgz_cursor_new(void)
{
    vgz_cursor *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    c->in = malloc(VGZ_PIECE);
    c->seg = malloc(VGZ_SEG);
    c->spacing = VGZ_CP_SPACING;
    if (!c->in || !c->seg) { vgz_cursor_free(c); return NULL; }
    return c;
}

void vgz_cursor_free(vgz_cursor *c)
{
    if (!c) return;
    drop_cps(c);
    run_free(&c->r);
    free(c->in); free(c->seg); free(c->carry); free(c->crc);
    free(c);
}

int vgz_cursor_check(vgz_cursor *c, const vgz_setting *s, uint32_t kat, char *err, size_t errlen)
{
    char d[200];
    uint32_t mine = 0;
    int i = 0;
    while (i < c->nkc && !same_setting(&c->kc[i].s, s)) i++;
    if (i < c->nkc) mine = c->kc[i].kat;
    else {
        if (c->nkc == 64) { seterr(err, errlen, "deflate: a record with more than 64 zlib settings is refused"); return VG_ERR; }
        if (vgz_kat(s, &mine) != VG_OK) { seterr(err, errlen, "deflate: zlib does not start (out of memory)"); return VG_ERR; }
        c->kc[c->nkc].s = *s;
        c->kc[c->nkc].kat = mine;
        c->nkc++;
    }
    if (mine == kat) return VG_OK;
    vgz_describe(s, d, sizeof d);
    if (s->engine != VGZ_ENGINE_ZLIB)
        seterr(err, errlen, "deflate: this record's stream was made with %s deflate decisions (%s), whose known-answer check "
               "gave %08x; this build's port of them (zold.c) gives %08x, so it would not make the same bytes: refused",
               s->engine == VGZ_ENGINE_MSO ? "Microsoft's" : s->engine == VGZ_ENGINE_ZLIB11 ? "zlib 1.1's" :
               s->engine == VGZ_ENGINE_ZLIB11T ? "zlib 1.1's (truncation every 8192)" : "zlib 1.0's", d, kat, mine);
    else
        seterr(err, errlen, "deflate: this record's stream was made with zlib's deflate (%s) by a zlib whose known-answer check gave "
               "%08x; this build's zlib %s gives %08x, so it would not make the same bytes (the family was checked with zlib %s): "
               "refused", d, kat, zlibVersion(), mine, VGZ_ZLIB_CHECKED);
    return VG_ERR;
}

int vgz_cursor_open(vgz_cursor *c, const vg_reader *content, uint64_t content_at, uint64_t content_n, uint64_t hist_n,
                    const vgz_setting *s, uint32_t kat, uint64_t used, const vg_reader *record, uint64_t crc_at,
                    char *err, size_t errlen)
{
    c->alive = 0;
    c->seg_ok = 0;
    c->carry_n = 0;
    drop_cps(c);
    run_end(&c->r);
    if (!vgz_setting_valid(s) || used == 0 || content_at > content->size || content_n > content->size - content_at ||
        hist_n > content_at) {
        seterr(err, errlen, "deflate: a family stream that does not fit its content"); return VG_ERR;
    }
    if (vgz_cursor_check(c, s, kat, err, errlen) != VG_OK) return VG_ERR;
    size_t ncrc = (size_t)((used + VGZ_SEG - 1) / VGZ_SEG);
    unsigned char *b = malloc(ncrc * 4);
    uint32_t *crc = malloc(ncrc * sizeof *crc);
    if (!b || !crc || rd(record, crc_at, b, ncrc * 4) != VG_OK) {
        free(b); free(crc);
        seterr(err, errlen, "deflate: a family record's CRCs do not read"); return VG_ERR;
    }
    for (size_t i = 0; i < ncrc; i++) crc[i] = le32(b + 4 * i);
    free(b);
    free(c->crc);
    c->crc = crc;
    c->ncrc = ncrc;
    c->ndict = 0;
    if (s->dict) {
        c->ndict = (size_t)(hist_n < 32768 ? hist_n : 32768);
        if (rd(content, content_at - c->ndict, c->dict, c->ndict) != VG_OK) { seterr(err, errlen, "deflate: the content does not read"); return VG_ERR; }
    }
    c->content = content;
    c->cat = content_at;
    c->cn = content_n;
    c->s = *s;
    c->used = used;
    return VG_OK;
}

static int carry_out(void *user, const unsigned char *p, size_t n, uint64_t at)
{
    vgz_cursor *c = user;
    (void)at;
    if (c->carry_n + n > c->carry_cap) {
        size_t cap = c->carry_cap ? c->carry_cap : 131072;
        while (cap < c->carry_n + n) cap *= 2;
        if (cap > (8u << 20)) { c->carry_over = 1; return -1; }
        unsigned char *q = realloc(c->carry, cap);
        if (!q) { c->carry_over = 1; return -1; }
        c->carry = q;
        c->carry_cap = cap;
    }
    memcpy(c->carry + c->carry_n, p, n);
    c->carry_n += n;
    return 0;
}

/* the bytes of the segment [lo, hi) that the last piece made */
static void take_carry(vgz_cursor *c, uint64_t lo, uint64_t hi)
{
    uint64_t from = lo + c->seg_n, to = c->carry_at + c->carry_n < hi ? c->carry_at + c->carry_n : hi;
    if (c->carry_at <= from && from < to) {
        memcpy(c->seg + c->seg_n, c->carry + (from - c->carry_at), (size_t)(to - from));
        c->seg_n += (size_t)(to - from);
    }
}

static void maybe_checkpoint(vgz_cursor *c)
{
    uint64_t last = c->ncp ? c->cp[c->ncp - 1].opos : 0;
    if (c->r.done || c->r.opos < last + c->spacing) return;
    if (c->ncp == VGZ_MAX_CP) {
        /* full: every other one goes, and the next ones are twice as far apart */
        int k = 0;
        for (int i = 0; i < c->ncp; i++) {
            if (i & 1) cp_free(&c->cp[i]);
            else c->cp[k++] = c->cp[i];
        }
        c->ncp = k;
        c->spacing *= 2;
        if (c->r.opos < c->cp[c->ncp - 1].opos + c->spacing) return;
    }
    cpk k = { c->r.cpos, c->r.opos, NULL, NULL };
    if (c->r.oz) {
        if (!(k.oz = vgzold_copy(c->r.oz))) return;   /* (no checkpoint: only slower) */
    } else {
        if (!(k.z = calloc(1, sizeof *k.z))) return;
        if (deflateCopy(k.z, &c->r.z) != Z_OK) { free(k.z); return; }
    }
    c->cp[c->ncp++] = k;
}

/* Makes segment t, from the live state when it has not passed the segment's start, else from the last checkpoint
 * before it (or the stream's start), and checks its CRC before any of it is given. */
static int produce(vgz_cursor *c, uint64_t t, char *err, size_t errlen)
{
    uint64_t lo = t * VGZ_SEG, hi = lo + VGZ_SEG < c->used ? lo + VGZ_SEG : c->used;
    c->seg_ok = 0;
    c->seg_at = lo;
    c->seg_n = 0;
    int usable = c->alive && (c->r.opos <= lo || (c->carry_at <= lo && c->carry_at + c->carry_n == c->r.opos));
    if (!usable) {
        int best = -1;
        for (int i = 0; i < c->ncp; i++) if (c->cp[i].opos <= lo) best = i;
        c->alive = 0;
        if (best >= 0) {
            run_end(&c->r);
            memset(&c->r.z, 0, sizeof c->r.z);
            if (!c->r.obuf && !(c->r.obuf = malloc(VGZ_OBUF))) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
            if (c->cp[best].oz) {
                if (!(c->r.oz = vgzold_copy(c->cp[best].oz))) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
            } else {
                if (deflateCopy(&c->r.z, c->cp[best].z) != Z_OK) { seterr(err, errlen, "deflate: out of memory"); return VG_ERR; }
                c->r.live = 1;
            }
            c->r.w = c->s.wbits;
            c->r.m = c->s.memlevel;
            c->r.s = c->s;
            c->r.total = c->cn;
            c->r.cpos = c->cp[best].cpos;
            c->r.opos = c->cp[best].opos;
            c->r.done = 0;
        } else if (run_start(&c->r, &c->s, c->dict, c->ndict, c->cn, 0)) {
            seterr(err, errlen, "deflate: zlib does not start (out of memory)"); return VG_ERR;
        }
        c->alive = 1;
        c->carry_at = c->r.opos;
        c->carry_n = 0;
    }
    take_carry(c, lo, hi);
    while (lo + c->seg_n < hi) {
        if (c->r.done) { c->alive = 0; seterr(err, errlen, "deflate: zlib's stream ends before the record's does"); return VG_ERR; }
        uint64_t end = run_next(&c->r);
        size_t k = (size_t)(end - c->r.cpos);
        if (rd(c->content, c->cat + c->r.cpos, c->in, k) != VG_OK) { c->alive = 0; seterr(err, errlen, "deflate: the content does not read"); return VG_ERR; }
        c->carry_at = c->r.opos;
        c->carry_n = 0;
        c->carry_over = 0;
        if (run_piece(&c->r, c->in, k, carry_out, c) || c->r.opos > c->used) {
            c->alive = 0;
            seterr(err, errlen, "deflate: zlib %s", c->carry_over || c->r.opos > c->used ? "makes a longer stream than the record's" : "fails");
            return VG_ERR;
        }
        take_carry(c, lo, hi);
        maybe_checkpoint(c);
    }
    if ((uint32_t)crc32(0, c->seg, (uInt)c->seg_n) != c->crc[t]) {
        char d[200];
        vgz_describe(&c->s, d, sizeof d);
        seterr(err, errlen, "deflate: this build's %s%s makes other bytes than the record's in bytes %llu..%llu of a stream "
               "(%s): refused", c->s.engine == VGZ_ENGINE_MSO ? "port of Microsoft's deflate decisions" :
               c->s.engine == VGZ_ENGINE_ZLIB11 ? "port of zlib 1.1's decisions" :
               c->s.engine == VGZ_ENGINE_ZLIB11T ? "port of zlib 1.1's decisions (truncation every 8192)" :
               c->s.engine != VGZ_ENGINE_ZLIB ? "port of zlib 1.0's decisions" : "zlib ",
               c->s.engine != VGZ_ENGINE_ZLIB ? "" : zlibVersion(), (unsigned long long)lo, (unsigned long long)hi, d);
        return VG_ERR;
    }
    c->seg_ok = 1;
    return VG_OK;
}

int vgz_cursor_read(vgz_cursor *c, uint64_t off, void *buf, size_t n, char *err, size_t errlen)
{
    unsigned char *o = buf;
    if (!c->content || off > c->used || n > c->used - off) { seterr(err, errlen, "deflate: read past a family stream's end"); return VG_ERR; }
    while (n) {
        uint64_t t = off / VGZ_SEG;
        if (!c->seg_ok || c->seg_at != t * VGZ_SEG) {
            if (produce(c, t, err, errlen) != VG_OK) return VG_ERR;
        }
        size_t k = (size_t)(c->seg_at + c->seg_n - off);
        if (k > n) k = n;
        memcpy(o, c->seg + (off - c->seg_at), k);
        o += k;
        off += k;
        n -= k;
    }
    return VG_OK;
}
