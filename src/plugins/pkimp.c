/* pkimp.c - PKWARE DCL implode streams made again (pkimp.h) with dcl.c's implode. */
#include "dcl.h"
#include "pkimp.h"

#include <stdlib.h>
#include <string.h>

struct pki {
    dcl *w;
    unsigned char *tmp;
    size_t tmpcap;
};

pki *pki_new(void)
{
    pki *k = calloc(1, sizeof *k);
    if (k && !(k->w = dcl_new())) { free(k); return NULL; }
    return k;
}

void pki_free(pki *w)
{
    if (!w) return;
    dcl_free(w->w);
    free(w->tmp);
    free(w);
}

int pki_explode(pki *w, const unsigned char *src, size_t n, unsigned char *dst, size_t dn)
{
    if (dn == 0) return n >= 2 ? 0 : -1;   /* a stream of nothing: its header and end marker (implode checks it) */
    size_t len;
    return dcl_explode(w->w, src, n, dst, dn, &len) == 0 && len == dn ? 0 : -1;
}

int pki_explode_n(pki *w, const unsigned char *src, size_t n, unsigned char *dst, size_t cap, size_t *len)
{
    if (n < 2) return -1;
    return dcl_explode(w->w, src, n, dst, cap, len);
}

int pki_implode(pki *w, const unsigned char *dec, size_t dn, unsigned ctype, unsigned dbits, unsigned char *out, size_t cap, size_t *len)
{
    if (ctype > 1 || dbits < 4 || dbits > 6) return -1;
    return dcl_implode(w->w, dec, dn, ctype, dbits, out, cap, len);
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
