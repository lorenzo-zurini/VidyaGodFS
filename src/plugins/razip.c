/* razip.c - the RAZIP format plugin, version 1 (vgplugin.h): Reflexive Arcade's zips (ReflexiveArcade/Arcade.dat and
 * Application.dat beside the games Reflexive sold, 2003-2009: Cradle of Rome, Big Kahuna Reef, …). It reads no side
 * inputs.
 *
 * THE FORMAT. A PKZIP archive in every byte but one pair: its end of central directory record is signed "RE" 05 06
 * instead of "PK" 05 06, so that no unzip opens it. Local headers, central directory and data are PKZIP's.
 *
 * Read through pview.h: the end record's "RE" seen as "PK", everything else by the ZIP plugin, version 2 (zip.c: its
 * listing rules, its members, its content and record, deflate streams made again by the zlib family or kept as tokens).
 * MEMBERS and CONTENT: ZIP 2's of the view (the content holds the end record as the view has it). RECORD: ZIP 2's, then
 * pview.h's trailer (magic "VGRAZP1\0") naming the one patch. Version 1 is ZIP 2's code as it is: ZIP 2 never changes.
 *
 * Recognised: no PKZIP end record ends the file (ZIP would read it), an "RE" 05 06 record whose comment ends the file
 * does, and the view reads as a zip to ZIP 2.
 */
#include "pview.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern const vg_plugin vg_plugin_zip2;

static const unsigned char MAGIC[8] = { 'V', 'G', 'R', 'A', 'Z', 'P', '1', 0 };

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

/* the last end record signed `s0 s1` 05 06 whose comment ends the file (as zip.c's find_eocd looks): its place, or
 * UINT64_MAX */
static uint64_t find_end(const vg_reader *r, unsigned char s0, unsigned char s1)
{
    if (r->size < 22) return UINT64_MAX;
    const uint64_t tail = r->size < 22 + 65535 ? r->size : 22 + 65535;
    unsigned char *b = malloc((size_t)tail);
    uint64_t at = UINT64_MAX;
    if (b && r->read(r->ctx, r->size - tail, b, (size_t)tail) == VG_OK)
        for (uint64_t i = tail - 22 + 1; i-- > 0;)
            if (b[i] == s0 && b[i + 1] == s1 && b[i + 2] == 5 && b[i + 3] == 6 && (uint64_t)(b[i + 20] | b[i + 21] << 8) == tail - i - 22) {
                at = r->size - tail + i;
                break;
            }
    free(b);
    return at;
}

/* the view of a Reflexive zip (its end record signed "PK"): 0, or -1 when it is not one */
static int view_of(const vg_reader *c, vgpv_view *v, vgpv_patch *p)
{
    if (find_end(c, 'P', 'K') != UINT64_MAX) return -1;
    const uint64_t at = find_end(c, 'R', 'E');
    if (at == UINT64_MAX) return -1;
    memset(p, 0, sizeof *p);
    p->at = at;
    p->n = 2;
    p->was[0] = 'R'; p->was[1] = 'E';
    p->now[0] = 'P'; p->now[1] = 'K';
    if (vgpv_init(v, c, p, 1) != 0) return -1;
    return vg_plugin_zip2.recognise(&v->r) == 1 ? 0 : -1;
}

static int razip_recognise(const vg_reader *c)
{
    vgpv_view v;
    vgpv_patch p;
    return view_of(c, &v, &p) == 0;
}

static int razip_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgpv_view v;
    vgpv_patch p;
    if (view_of(c, &v, &p) != 0) { seterr(err, errlen, "razip: not a Reflexive Arcade zip (a zip whose end record is signed \"RE\")"); return VG_ERR; }
    return vg_plugin_zip2.list(&v.r, fn, user, err, errlen);
}

static int razip_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgpv_view v;
    vgpv_patch p;
    if (view_of(c, &v, &p) != 0) { seterr(err, errlen, "razip: not a Reflexive Arcade zip (a zip whose end record is signed \"RE\")"); return VG_ERR; }
    if (vg_plugin_zip2.decode(&v.r, content, record, err, errlen) != VG_OK) return VG_ERR;
    if (vgpv_put(record, MAGIC, &p, 1) != VG_OK) { seterr(err, errlen, "razip: a writer failed"); return VG_ERR; }
    return VG_OK;
}

static uint64_t zip2_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vg_plugin_zip2.encoded_size(content, record, err, errlen);
}
static void *zip2_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vg_plugin_zip2.encoder_open(content, record, err, errlen);
}
static int zip2_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    return vg_plugin_zip2.encode(e, at, buf, n, err, errlen);
}
static void zip2_close(void *e) { vg_plugin_zip2.encoder_close(e); }
static const vgpv_inner INNER = { zip2_size, zip2_open, zip2_encode, zip2_close };

static uint64_t razip_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgpv_encoded_size(&INNER, MAGIC, "razip", content, record, err, errlen);
}
static void *razip_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    return vgpv_encoder_open(&INNER, MAGIC, "razip", content, record, err, errlen);
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t razip_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_razip = {
    VG_PLUGIN_ABI,
    "RAZIP",
    1,
    "Reflexive Arcade zip (ReflexiveArcade/Arcade.dat: a PKZIP archive whose end record is signed \"RE\"), read as ZIP 2 reads zips",
    razip_recognise,
    razip_list,
    razip_decode,
    razip_encoded_size,
    razip_encoder_open,
    vgpv_encode,
    vgpv_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = razip_record_kept
};

/* ---- record_kept (vgplugin.h): the patch is layout; the inner record is ZIP 2's, counted by ZIP 2 ---- */
static uint64_t razip_record_kept(const vg_reader *record) { return vgpv_record_kept(MAGIC, record, vg_plugin_zip2.record_kept); }
