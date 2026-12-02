/* pkimp.c - PKWARE DCL implode streams made again (pkimp.h) with StormLib's pklib (third_party/pklib). */
#include "pklib/pklib_names.h"
#include "pklib/pklib.h"

#include "pkimp.h"

#include <stdlib.h>
#include <string.h>

struct pki {
    char work[CMP_BUFFER_SIZE > EXP_BUFFER_SIZE ? CMP_BUFFER_SIZE : EXP_BUFFER_SIZE];
    unsigned char *tmp;
    size_t tmpcap;
};

typedef struct pio {
    const unsigned char *in;
    size_t inn, inp;
    unsigned char *out;
    size_t cap, len;
    int over;
} pio;

static unsigned int rd_cb(char *buf, unsigned int *size, void *param)
{
    pio *x = param;
    size_t n = *size;
    if (n > x->inn - x->inp) n = x->inn - x->inp;
    memcpy(buf, x->in + x->inp, n);
    x->inp += n;
    return (unsigned int)n;
}

static void wr_cb(char *buf, unsigned int *size, void *param)
{
    pio *x = param;
    size_t n = *size;
    if (x->len < x->cap) {
        size_t k = x->cap - x->len < n ? x->cap - x->len : n;
        memcpy(x->out + x->len, buf, k);
    }
    if (n > x->cap || x->len > x->cap - n) x->over = 1;
    x->len += n;
}

pki *pki_new(void) { return calloc(1, sizeof(pki)); }

void pki_free(pki *w)
{
    if (!w) return;
    free(w->tmp);
    free(w);
}

int pki_explode(pki *w, const unsigned char *src, size_t n, unsigned char *dst, size_t dn)
{
    if (n > UINT32_MAX || dn > UINT32_MAX) return -1;
    if (dn == 0) return n >= 2 ? 0 : -1;   /* a stream of nothing: its header and end marker (implode checks it) */
    pio x = { src, n, 0, dst, dn, 0, 0 };
    unsigned r = vgpk_explode(rd_cb, wr_cb, w->work, &x);
    return r == CMP_NO_ERROR && !x.over && x.len == dn ? 0 : -1;
}

int pki_explode_n(pki *w, const unsigned char *src, size_t n, unsigned char *dst, size_t cap, size_t *len)
{
    if (n > UINT32_MAX || n < 2) return -1;
    pio x = { src, n, 0, dst, cap, 0, 0 };
    unsigned r = vgpk_explode(rd_cb, wr_cb, w->work, &x);
    if (r != CMP_NO_ERROR || x.over) return -1;
    *len = x.len;
    return 0;
}

int pki_implode(pki *w, const unsigned char *dec, size_t dn, unsigned ctype, unsigned dbits, unsigned char *out, size_t cap, size_t *len)
{
    if (ctype > 1 || dbits < 4 || dbits > 6 || dn > UINT32_MAX) return -1;
    unsigned type = ctype, dsize = 64u << dbits;
    pio x = { dec, dn, 0, out, cap, 0, 0 };
    /* implode's last byte takes bits from its work area as an earlier call left it: cleared, every call decides alike */
    memset(w->work, 0, sizeof w->work);
    if (vgpk_implode(rd_cb, wr_cb, w->work, &x, &type, &dsize) != CMP_NO_ERROR) return -1;
    *len = x.len;
    return 0;
}

int pki_match(pki *w, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, size_t *keep)
{
    if (n < 2) return -1;
    if (n > w->tmpcap) {
        unsigned char *q = realloc(w->tmp, n);
        if (!q) return -1;
        w->tmp = q;
        w->tmpcap = n;
    }
    size_t len;
    if (pki_implode(w, dec, dn, src[0], src[1], w->tmp, n, &len)) return -1;
    size_t m = len < n ? len : n, p = 0;
    while (p < m && w->tmp[p] == src[p]) ++p;
    if (n - p > PKI_TAIL_MAX || len - p > PKI_TAIL_MAX) return -1;
    *keep = p;
    return 0;
}
