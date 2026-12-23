/* stormsparse.c - Storm's sparse coding (stormsparse.h).
 *
 * The coder is adapted from StormLib's CompressSparse (src/sparse/sparse.cpp, "Copyright (c) Ladislav Zezula
 * 1998-2003"), which StormLib reproduces exactly as Blizzard's code makes it, its odd case included (a run of exactly
 * 0x81 literal bytes is written as one byte, then 0x80). StormLib's licence:
 *
 *   The MIT License (MIT)
 *
 *   Copyright (c) 1999-2013 Ladislav Zezula
 *
 *   Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
 *   documentation files (the "Software"), to deal in the Software without restriction, including without limitation the
 *   rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to
 *   permit persons to whom the Software is furnished to do so, subject to the following conditions:
 *
 *   The above copyright notice and this permission notice shall be included in all copies or substantial portions of
 *   the Software.
 *
 *   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
 *   WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS
 *   OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
 *   OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 * Our changes: offsets instead of pointers, a (size_t)-1 result where the original returns without a length, and our
 * own decoder (bounds checked, and refusing a stream that does not end exactly at its size). */
#include "stormsparse.h"

#include <string.h>

size_t stsp_decode(const unsigned char *in, size_t n, unsigned char *out, size_t cap)
{
    if (n < 5) return (size_t)-1;
    size_t want = (size_t)in[0] << 24 | (size_t)in[1] << 16 | (size_t)in[2] << 8 | in[3], o = 0, i = 4;
    if (want > cap) return (size_t)-1;
    while (i < n) {
        unsigned b = in[i++];
        size_t L = (b & 0x80) ? (b & 0x7Fu) + 1 : b + 3u, m = L < want - o ? L : want - o;
        if (b & 0x80) {
            if (m > n - i) return (size_t)-1;
            memcpy(out + o, in + i, m);
            i += m;
        } else memset(out + o, 0, m);
        o += m;
        if (m < L && i != n) return (size_t)-1;   /* a short chunk is the last */
    }
    return o == want ? o : (size_t)-1;
}

size_t stsp_encode(const unsigned char *d, size_t n, unsigned char *out, size_t cap)
{
    size_t ie = n, oe = cap, ip = 0, op = 0;
    if (ip + 4 >= ie || n > 0x7FFFFFFF) return (size_t)-1;
    out[op++] = (unsigned char)(n >> 24);
    out[op++] = (unsigned char)(n >> 16);
    out[op++] = (unsigned char)(n >> 8);
    out[op++] = (unsigned char)n;
    while (ip < ie - 3) {
        size_t last_nz = ip, q = ip, zeros = 0;
        if (q < ie) {
            do {
                if (d[q] == 0) ++zeros;
                else {
                    if (zeros >= 3) break;
                    last_nz = q + 1;
                    zeros = 0;
                }
            } while (++q < ie);
        }
        size_t nz = last_nz - ip;
        if (nz != 0) {
            while (nz > 0x81) {
                if (op + 0x81 >= oe) return (size_t)-1;
                out[op++] = 0xFF;
                memcpy(out + op, d + ip, 0x80);
                nz -= 0x80;
                op += 0x80;
                ip += 0x80;
            }
            if (nz > 0x80) {   /* (Blizzard's odd case: 0x81 bytes left go as one, then 0x80) */
                if (op + 2 >= oe) return (size_t)-1;
                out[op++] = 0x80;
                out[op++] = d[ip++];
                nz--;
            }
            if (nz >= 1) {
                if (op + nz + 1 >= oe) return (size_t)-1;
                out[op++] = (unsigned char)(0x80 | (nz - 1));
                memcpy(out + op, d + ip, nz);
                op += nz;
                ip += nz;
            }
        }
        while (zeros > 0x85) {
            if (op + 1 >= oe) return (size_t)-1;
            out[op++] = 0x7F;
            zeros -= 0x82;
            ip += 0x82;
        }
        if (zeros > 0x82) {
            if (op + 1 >= oe) return (size_t)-1;
            out[op++] = 0;
            zeros -= 3;
            ip += 3;
        }
        if (zeros >= 3) {
            if (op + 1 >= oe) return (size_t)-1;
            out[op++] = (unsigned char)(zeros - 3);
            ip += zeros;
        }
    }
    if (ip < ie) {
        size_t q = ip;
        for (;;) {
            if (d[q++] != 0) {
                size_t nz = ie - ip;
                if (op + nz + 1 >= oe) return (size_t)-1;
                out[op++] = 0xFF;
                memcpy(out + op, d + ip, nz);
                op += nz;
                break;
            }
            if (q < ie) continue;
            if (op + 1 >= oe) return (size_t)-1;
            out[op++] = 0x7F;
            break;
        }
    }
    return op;
}
