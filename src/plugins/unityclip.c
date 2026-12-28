/* unityclip.c - the UNITYCLIP format plugin, version 1 (vgplugin.h; parked on stage2-identify at d785e2f on 12-16, revived on
 * arc-rulings 12-22 by the coordinator's ruling 1: a header around one whole file is listed): a Unity 3 and 4 AudioClip object (class 83, the
 * UNITYSF plugin's "obj/<path id>.83" members) that carries its sound inside it: an Ogg Vorbis, WAV, AIFF, MP3 or FMOD sound
 * bank file whole, after a few fields. It is a listed-only format: the sound is one range of the object, so list gives a
 * VG_IN_CONTAINER extent and there is no decode and no encoder. It reads no side inputs. (Unity 5's AudioClip keeps its
 * sound in a .resS or .resource file instead: those objects hold no sound and are not this format's.)
 *
 * THE FORMAT (little-endian, as Unity serialises it): m_Name, a string (32-bit length, its bytes, zeros to a multiple of
 * 4), then a few 32-bit fields that differ by version (m_Format, m_Type, m_3D and m_UseHardware as a padded pair, m_Stream,
 * …), then m_AudioData: a 32-bit length and that many bytes, zeros to a multiple of 4 after them, and nothing more. The
 * sound is found as the first 32-bit field after the name, within 64 bytes of it, whose length takes the object to its
 * end (3 bytes of alignment at most) and whose data starts as a sound file: "OggS", "RIFF", "FORM" with "AIFF" or "AIFC" (KSP's and A Slower Speed of
 * Light's clips, arc-rulings 12-22), "ID3", an MPEG audio frame
 * header (FF Ex/Fx) or "FSB4"/"FSB5".
 *
 * MEMBERS: one, the sound, named by m_Name (arcnames.h's rules: '/' and '\' escaped, a name that is no UTF-8 read as
 * Windows-1252) and an extension for what it is: ".ogg", ".wav", ".aif", ".mp3" or ".fsb". An empty name gives "sound".
 *
 * Recognised: a name of at most 1024 bytes and such a field.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXNAME 1024u
#define SEARCH 64u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* a sound file's first bytes: its extension, or NULL */
static const char *sound_kind(const unsigned char *h)
{
    if (memcmp(h, "OggS", 4) == 0) return ".ogg";
    if (memcmp(h, "RIFF", 4) == 0) return ".wav";
    if (memcmp(h, "FORM", 4) == 0 && (memcmp(h + 8, "AIFF", 4) == 0 || memcmp(h + 8, "AIFC", 4) == 0)) return ".aif";
    if (memcmp(h, "ID3", 3) == 0) return ".mp3";
    if (h[0] == 0xff && (h[1] & 0xe0) == 0xe0 && (h[1] & 0x06) != 0 && (h[2] & 0xf0) != 0xf0) return ".mp3";
    if (memcmp(h, "FSB4", 4) == 0 || memcmp(h, "FSB5", 4) == 0) return ".fsb";
    return NULL;
}

typedef struct clip {
    unsigned char name[MAXNAME];
    uint32_t name_n;
    uint64_t at, n;
    const char *ext;
} clip;

static int find(const vg_reader *c, clip *k)
{
    unsigned char h[4 + MAXNAME + 3 + SEARCH + 8 + 16];   /* (16 over: sound_kind reads 12 bytes of a start) */
    memset(h, 0, sizeof h);
    if (c->size < 16) return 0;
    size_t got = c->size < sizeof h - 16 ? (size_t)c->size : sizeof h - 16;
    if (c->read(c->ctx, 0, h, got) != VG_OK) return 0;
    uint32_t nl = rd32(h);
    if (nl > MAXNAME || 4ull + nl + 8 > c->size) return 0;
    for (uint32_t i = 0; i < nl; ++i)
        if (h[4 + i] < 0x20 && h[4 + i] != '\t') return 0;   /* (a name, not data) */
    size_t pos = (4 + nl + 3) & ~(size_t)3;
    for (size_t at = pos; at + 8 <= got && at <= pos + SEARCH; at += 4) {
        uint64_t n = rd32(h + at), start = at + 4;
        if (n < 4 || start + n > c->size || c->size - (start + n) > 3) continue;
        const char *ext = sound_kind(h + start);
        if (!ext) continue;
        memcpy(k->name, h + 4, nl);
        k->name_n = nl;
        k->at = start;
        k->n = n;
        k->ext = ext;
        return 1;
    }
    return 0;
}

static int uc_recognise(const vg_reader *c)
{
    clip *k = malloc(sizeof *k);
    int ok = k && find(c, k);
    free(k);
    return ok;
}

static int uc_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    clip *k = malloc(sizeof *k);
    unsigned char *nm = malloc(MAXNAME + 16);
    int rc = VG_ERR;
    if (!k || !nm) { seterr(err, errlen, "unityclip: out of memory"); goto done; }
    if (!find(c, k)) { seterr(err, errlen, "unityclip: not an AudioClip that holds its sound (a name, then a sound file's length and bytes to the end)"); goto done; }
    size_t n = k->name_n;
    if (n) memcpy(nm, k->name, n);
    else { memcpy(nm, "sound", 5); n = 5; }
    memcpy(nm + n, k->ext, 4);
    vgarc_entry e = { nm, n + 4, k->at, k->n, 0, NULL };
    rc = vgarc_emit(&e, 1, VGARC_FLAT, VG_IN_CONTAINER, "unityclip", fn, user, err, errlen);
done:
    free(k);
    free(nm);
    return rc;
}

const vg_plugin vg_plugin_unityclip = {
    VG_PLUGIN_ABI,
    "UNITYCLIP",
    1,
    "Unity 3/4 AudioClip object (class 83) holding its sound: the Ogg, WAV, MP3 or FSB file inside",
    uc_recognise,
    uc_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
