/* vgsegplug.h - what every plugin over the shared engine (vgseg.h) writes the same way: its error helper, a bounded
 * read, and its list / decode entry points over its own parse function. Included once by each such plugin. */
#ifndef VG_VGSEGPLUG_H
#define VG_VGSEGPLUG_H

#include "arcnames.h"
#include "vgseg.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static inline void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static inline int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

static inline uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static inline uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static inline uint64_t le64(const unsigned char *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }

/* list, decode and the encoders of a plugin whose parse is PARSE(c, P, err, errlen) (it frees P when it fails) */
#define VGS_PLUGIN_CALLS(prefix, PARSE, MAGIC, WHO, ARCFLAGS)                                                                \
    static int prefix##_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)                    \
    {                                                                                                                         \
        vgs_parse P;                                                                                                          \
        if (PARSE(c, &P, err, errlen) != VG_OK) return VG_ERR;                                                                \
        int rc = vgs_list_parsed(&P, c->size, ARCFLAGS, WHO, fn, user, err, errlen);                                         \
        vgs_parse_free(&P);                                                                                                   \
        return rc;                                                                                                            \
    }                                                                                                                         \
    static int prefix##_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)        \
    {                                                                                                                         \
        vgs_parse P;                                                                                                          \
        if (PARSE(c, &P, err, errlen) != VG_OK) return VG_ERR;                                                                \
        int rc = vgs_decode_parsed(c, &P, MAGIC, WHO, content, record, NULL, err, errlen);                                   \
        vgs_parse_free(&P);                                                                                                   \
        return rc;                                                                                                            \
    }                                                                                                                         \
    VGS_ENCODERS(prefix, MAGIC, WHO)

#endif /* VG_VGSEGPLUG_H */
