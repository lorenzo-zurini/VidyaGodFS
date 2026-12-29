/* vised.c - MindVision Installer VISE's deflate (vised.h): zlib 1.0's deflate decisions (zold.c) with VISE's settings. */
#include "vised.h"
#include "zold.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define VZ_FINISH 4      /* zlib's Z_FINISH */
#define VZ_STREAM_END 1  /* zlib's Z_STREAM_END */
#define VZ_PIECE 65536u

size_t vised_encode(const unsigned char *in, size_t n, unsigned char *out, size_t cap)
{
    if (n > (size_t)1 << 30) return SIZE_MAX;
    vgzold *z = vgzold_new_hash(9, 15, 9, 0, 0, 0, 0, 15, 258);
    if (!z) return SIZE_MAX;
    unsigned char buf[16384];
    size_t o = 0, at = 0;
    for (;;) {
        unsigned take = (unsigned)(n - at > VZ_PIECE ? VZ_PIECE : n - at);
        int fin = at + take == n;
        const unsigned char *ip = in + at;
        unsigned left = take;
        int rc;
        do {
            unsigned char *op = buf;
            unsigned room = sizeof buf;
            rc = vgzold_deflate(z, &ip, &left, &op, &room, fin ? VZ_FINISH : 0);
            if (rc < 0 && rc != -5) { vgzold_free(z); return SIZE_MAX; }   /* (-5: Z_BUF_ERROR, nothing to do) */
            size_t made = sizeof buf - room;
            if (o < cap) memcpy(out + o, buf, made > cap - o ? cap - o : made);
            o += made;
            if (rc == VZ_STREAM_END) break;
        } while (left || (fin && rc != VZ_STREAM_END));
        at += take;
        if (fin) break;
    }
    vgzold_free(z);
    return o;
}
