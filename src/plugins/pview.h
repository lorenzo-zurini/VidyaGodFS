/* pview.h - a container SEEN WITH A FEW BYTES CHANGED, for the plugins that read a format as the near relative of one
 * already coded here: EA UK's .ccd, whose RefPack stream's head byte is 0x15 (read as RefPack's 0x90: 4-byte sizes, no
 * compressed size), and Reflexive Arcade's zips, whose end record is signed "RE" (read as PKZIP's "PK").
 *
 * A PATCH is a few bytes at a place of the container: what they WERE there, and what the view shows NOW instead. The
 * plugin finds its patches as it decodes, reads the container through the view with the inner format's code, and adds
 * the patches to the inner record as a TRAILER: per patch its place (8 bytes, little-endian), its length (1 byte), the
 * bytes it was and the bytes it is now; then the number of patches (4 bytes) and the plugin's 8-byte magic. The encoder
 * reads the record without the trailer as the inner format's, makes the inner format's bytes and puts the patched bytes
 * back as they were. A patch is a bijection (the view holds `now` exactly where the container held `was`), so the inner
 * format's bit-for-bit check is the container's.
 *
 * Bounds: at most VGPV_MAX patches of at most VGPV_BYTES bytes each, inside the container, none overlapping; a record
 * whose trailer says otherwise is refused. */
#ifndef VG_PVIEW_H
#define VG_PVIEW_H

#include "vgplugin.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VGPV_MAX 8u
#define VGPV_BYTES 8u

typedef struct vgpv_patch {
    uint64_t at;
    uint32_t n;                       /* 1..VGPV_BYTES */
    unsigned char was[VGPV_BYTES];    /* the container's bytes */
    unsigned char now[VGPV_BYTES];    /* the view's */
} vgpv_patch;

/* A view of a container: `r` reads base with every patch's `now` in place of its `was`. */
typedef struct vgpv_view {
    vg_reader r;
    const vg_reader *base;
    vgpv_patch p[VGPV_MAX];
    size_t np;
} vgpv_view;

/* The view of base with patches p[0, np): 0, or -1 when they are out of bounds, overlap, or base does not hold `was`
 * where each says (or does not read). */
int vgpv_init(vgpv_view *v, const vg_reader *base, const vgpv_patch *p, size_t np);

/* The trailer after an inner record already written. VG_OK or VG_ERR (the writer failed). */
int vgpv_put(vg_writer *record, const unsigned char magic[8], const vgpv_patch *p, size_t np);

/* An inner coded format seen through the patches: its encoded_size, encoder_open, encode and encoder_close (a plugin's,
 * or the plugin's own inner functions). */
typedef struct vgpv_inner {
    uint64_t (*encoded_size)(const vg_reader *content, const vg_reader *record, char *err, size_t errlen);
    void *(*encoder_open)(const vg_reader *content, const vg_reader *record, char *err, size_t errlen);
    int (*encode)(void *encoder, uint64_t at, void *buf, size_t n, char *err, size_t errlen);
    void (*encoder_close)(void *encoder);
} vgpv_inner;

/* The container's size from content + record (UINT64_MAX: refused, err set). who: the plugin's name in errors. */
uint64_t vgpv_encoded_size(const vgpv_inner *in, const unsigned char magic[8], const char *who, const vg_reader *content,
                           const vg_reader *record, char *err, size_t errlen);
/* An encoder over content + record (both outlive it), or NULL with err set. */
void *vgpv_encoder_open(const vgpv_inner *in, const unsigned char magic[8], const char *who, const vg_reader *content,
                        const vg_reader *record, char *err, size_t errlen);
/* bytes [at, at + n) of the container: the inner format's, every patch put back */
int vgpv_encode(void *encoder, uint64_t at, void *buf, size_t n, char *err, size_t errlen);
void vgpv_encoder_close(void *encoder);

/* record_kept (vgplugin.h) of a record of this kind: the patches are layout; the inner record (the record without the
 * trailer) is counted by the inner format's own record_kept. UINT64_MAX: not magic's, or it does not read. */
uint64_t vgpv_record_kept(const unsigned char magic[8], const vg_reader *record, uint64_t (*inner_kept)(const vg_reader *inner));

#ifdef __cplusplus
}
#endif

#endif /* VG_PVIEW_H */
