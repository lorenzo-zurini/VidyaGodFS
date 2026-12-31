/* zfar.c - Far Cry's level1.pak deflate (zfar.h) as a streaming encoder over zold.c's deflate with vg_farlazy.
 * Our own code (arc-zipgame); the deflate itself is zold.c's altered copy of zlib's (zlib licence, src/plugins/zold/LICENSE). */
#include "zfar.h"
#include "zold.h"

#include <stdlib.h>
#include <string.h>

/* zlib's flush and return codes (zold.h says its calls take zlib's values) */
#define ZF_NO_FLUSH 0
#define ZF_FINISH 4
#define ZF_OK 0
#define ZF_STREAM_END 1
#define ZF_BUF_ERROR (-5)

#define ZF_IN 65536u
#define ZF_OUT 65536u

int vgzfar_valid(const vgzfar_params *p)
{
    return p && p->level >= 1 && p->level <= 9 && p->wbits >= 9 && p->wbits <= 15 && p->memlevel >= 1 && p->memlevel <= 9 &&
           p->cap <= 1 && p->notrunc <= 1 && p->farlazy >= 1 && p->farlazy <= 32768;
}

struct vgzfar_enc {
    vgzold *h;
    vgzfar_pull_fn pull;
    void *ctx;
    uint64_t content_n, pulled, out_pos;
    unsigned char in[ZF_IN], out[ZF_OUT];
    const unsigned char *inp;
    unsigned in_n;
    int done;
};
struct vgzfar_snap { vgzold *h; uint64_t content_n, pulled, out_pos; int done; };

vgzfar_enc *vgzfar_enc_new(const vgzfar_params *p, uint64_t content_n, vgzfar_pull_fn pull, void *ctx)
{
    if (!vgzfar_valid(p)) return NULL;
    vgzfar_enc *e = calloc(1, sizeof *e);
    if (!e) return NULL;
    if (!(e->h = vgzold_new_far((int)p->level, (int)p->wbits, (int)p->memlevel, (int)p->cap, (int)p->notrunc, p->farlazy))) {
        free(e);
        return NULL;
    }
    e->pull = pull; e->ctx = ctx; e->content_n = content_n;
    return e;
}

void vgzfar_enc_free(vgzfar_enc *e)
{
    if (!e) return;
    vgzold_free(e->h);
    free(e);
}

int vgzfar_enc_more(vgzfar_enc *e, const uint8_t **out, size_t *n)
{
    *out = e->out; *n = 0;
    if (e->done) return 0;
    if (e->in_n == 0 && e->pulled < e->content_n) {
        size_t k = e->content_n - e->pulled < ZF_IN ? (size_t)(e->content_n - e->pulled) : ZF_IN;
        if (e->pull(e->ctx, e->in, k) != 0) return -1;
        e->pulled += k; e->inp = e->in; e->in_n = (unsigned)k;
    }
    unsigned char *op = e->out;
    unsigned on = ZF_OUT;
    const int finish = e->pulled == e->content_n;
    int rc = vgzold_deflate(e->h, &e->inp, &e->in_n, &op, &on, finish ? ZF_FINISH : ZF_NO_FLUSH);
    if (rc != ZF_OK && rc != ZF_STREAM_END && rc != ZF_BUF_ERROR) return -1;
    if (rc == ZF_STREAM_END) e->done = 1;
    *n = ZF_OUT - on;
    e->out_pos += *n;
    return 1;
}

vgzfar_snap *vgzfar_save(const vgzfar_enc *e)
{
    if (e->in_n) return NULL;
    vgzfar_snap *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    if (!(s->h = vgzold_copy(e->h))) { free(s); return NULL; }
    s->content_n = e->content_n; s->pulled = e->pulled; s->out_pos = e->out_pos; s->done = e->done;
    return s;
}

void vgzfar_snap_free(vgzfar_snap *s)
{
    if (!s) return;
    vgzold_free(s->h);
    free(s);
}

uint64_t vgzfar_snap_out_pos(const vgzfar_snap *s) { return s->out_pos; }
uint64_t vgzfar_snap_pull_from(const vgzfar_snap *s) { return s->pulled; }

vgzfar_enc *vgzfar_restore(const vgzfar_snap *s, vgzfar_pull_fn pull, void *ctx)
{
    vgzfar_enc *e = calloc(1, sizeof *e);
    if (!e) return NULL;
    if (!(e->h = vgzold_copy(s->h))) { free(e); return NULL; }
    e->pull = pull; e->ctx = ctx; e->content_n = s->content_n; e->pulled = s->pulled; e->out_pos = s->out_pos; e->done = s->done;
    return e;
}
