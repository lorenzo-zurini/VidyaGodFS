/* dsegz.c - a deflate stream of independent segments (dsegz.h). Our own code over zold.c's deflate. */
#include "dsegz.h"
#include "zold.h"

#include <zlib.h>

const uint8_t DSEGZ_END[DSEGZ_END_N] = { 0x03, 0x00 };

int dsegz_makes(const dsegz_params *p)
{
    return p && (p->engine == 4 || p->engine == 5) && p->level >= 1 && p->level <= 9 && p->memlevel >= 1 && p->memlevel <= 9 &&
           p->strategy <= 2 && p->seg >= 1 && p->seg <= DSEGZ_SEG_MAX;
}

size_t dsegz_bound(size_t n) { return n + n / 1000 + (n >> 6) + 64; }

size_t dsegz_segment(const dsegz_params *p, const uint8_t *in, size_t n, uint8_t *out, size_t cap)
{
    if (!dsegz_makes(p) || n > p->seg || cap < dsegz_bound(n)) return (size_t)-1;
    /* zold.c's engines 4 and 5: the cap at the input's end, zlib 1.1's block truncation, no carried insert; engine 5 tries
     * the truncation every 8192 symbols */
    vgzold *z = vgzold_new_ex3((int)p->level, 15, (int)p->memlevel, (int)p->strategy, 1, 0, 0, 1, p->engine == 5);
    if (!z) return (size_t)-1;
    const unsigned char *ip = in;
    unsigned in_n = (unsigned)n;
    unsigned char *op = out;
    unsigned out_n = (unsigned)(cap > 0xFFFFFFFFu ? 0xFFFFFFFFu : cap);
    /* one call with the whole segment and the sync flush, as DotNetZip gives its 64 KiB buffer */
    int r = vgzold_deflate(z, &ip, &in_n, &op, &out_n, Z_SYNC_FLUSH);
    vgzold_free(z);
    if ((r != Z_OK && r != Z_BUF_ERROR) || in_n != 0 || out_n == 0) return (size_t)-1;
    return (size_t)(op - out);
}
