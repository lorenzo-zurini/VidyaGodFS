/* test_unityclip.c - the UNITYCLIP plugin, version 1 (listed only): AudioClip objects made here in the layouts of the
 * library's Unity 3 and 4 games (four fields before the sound, or five; an Ogg, a WAV, an MP3; 0 to 3 bytes of alignment
 * after it) list the sound at its bytes under the clip's name; an unnamed clip's sound is "sound"; a name with '/' is
 * escaped; an object whose sound does not reach its end, or whose data is no sound file, or whose name is too long or
 * holds control bytes is not recognised; damaged ones never crash it.
 *
 * Extra arguments are real .83 objects (read only): each lists one sound.
 */
#include "psimple.h"

static const vg_plugin *P;

static void make_clip(ptest_buf *b, const char *name, int fields, const unsigned char *snd, size_t n, size_t align)
{
    memset(b, 0, sizeof *b);
    size_t nl = strlen(name);
    b_u32(b, (uint32_t)nl);
    b_put(b, name, nl);
    b_zeros(b, (4 - nl % 4) % 4);
    for (int i = 0; i < fields; ++i) b_u32(b, (uint32_t)(i == 1 ? 14 : i == 3 ? 1 : 2));
    b_u32(b, (uint32_t)n);
    b_put(b, snd, n);
    b_zeros(b, align);
}

static void case_clip(void)
{
    unsigned char *ogg = ps_bytes(5000, 1), *wav = ps_bytes(3001, 1), *mp3 = ps_bytes(777, 1), *aif = ps_bytes(2222, 1);
    memcpy(aif, "FORM", 4); memcpy(aif + 8, "AIFF", 4);
    memcpy(ogg, "OggS", 4);
    memcpy(wav, "RIFF", 4);
    mp3[0] = 0xff; mp3[1] = 0xfb; mp3[2] = 0x90;
    ptest_buf b;
    listing L;
    char err[256] = "";
    struct { const char *name; int fields; const unsigned char *s; size_t n, align; const char *path; size_t at; } C[] = {
        { "wind", 4, ogg, 5000, 0, "wind.ogg", 4 + 4 + 16 + 4 },
        { "Decelerate", 4, wav, 3001, 3, "Decelerate.wav", 4 + 12 + 16 + 4 },
        { "track 1 drums lowered reverse", 5, mp3, 777, 3, "track 1 drums lowered reverse.mp3", 4 + 32 + 20 + 4 },
        { "", 4, ogg, 5000, 0, "sound.ogg", 4 + 16 + 4 },
        { "sfx/hit", 4, ogg, 5000, 0, "sfx%2Fhit.ogg", 4 + 8 + 16 + 4 },
        { "couple4", 4, aif, 2222, 2, "couple4.aif", 4 + 8 + 16 + 4 },   /* (KSP's AIFF clips, arc-rulings) */
    };
    for (size_t i = 0; i < sizeof C / sizeof *C; ++i) {
        make_clip(&b, C[i].name, C[i].fields, C[i].s, C[i].n, C[i].align);
        CHECK(ps_recognise(P, b.p, b.n) == 1);
        CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK && L.n == 1 && L.order_ok);
        CHECK(ps_member_is(&L, C[i].path, b.p, C[i].s, C[i].n));
        CHECK(L.n == 1 && L.m[0].at == C[i].at && L.m[0].where == VG_IN_CONTAINER);
        ps_free_listing(&L);
        if (i == 2) ps_hostile_container(P, b.p, b.n, 80, 600);
        free(b.p);
    }
    /* not AudioClips that hold their sound */
    make_clip(&b, "wind", 4, ogg, 5000, 4);              /* 4 bytes after the sound: more than alignment */
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_ERR && strstr(err, "unityclip"));
    ps_free_listing(&L);
    free(b.p);
    make_clip(&b, "wind", 4, ogg, 5000, 0);
    b.p[4 + 4 + 16 + 4] = 'X';                           /* no sound file's signature */
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[4 + 4 + 16 + 4] = 'O';
    b.p[5] = 1;                                          /* a control byte in the name */
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    b.p[5] = 'i';
    p32(b.p + 4 + 4 + 16, 5001);                         /* the length past the end */
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    p32(b.p + 4 + 4 + 16, 5000);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    p32(b.p, 2000);                                      /* a name longer than allowed */
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    free(b.p);
    char *longname = malloc(1501);
    memset(longname, 'a', 1500);
    longname[1500] = 0;
    make_clip(&b, longname, 4, ogg, 5000, 0);            /* a name longer than 1024 bytes */
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    free(b.p);
    free(longname);
    make_clip(&b, "far", 20, ogg, 5000, 0);              /* the sound more than 64 bytes after the name */
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    free(b.p);
    aif[9] = 'X';                                        /* FORM of another kind: no sound file */
    make_clip(&b, "couple4", 4, aif, 2222, 2);
    CHECK(ps_recognise(P, b.p, b.n) == 0);
    free(b.p);
    free(aif);
    free(ogg);
    free(wav);
    free(mp3);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    listing L;
    char err[256] = "";
    CHECK(ps_recognise(P, a, n) == 1);
    int ok = ps_list(P, a, n, &L, err) == VG_OK && L.n == 1;
    CHECK(ok);
    if (ok) fprintf(stderr, "  %s: %zu bytes, %s: %llu bytes at %llu\n", path, n, L.m[0].path, (unsigned long long)L.m[0].size, (unsigned long long)L.m[0].at);
    else fprintf(stderr, "  %s: %s\n", path, err);
    ps_free_listing(&L);
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("UNITYCLIP", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && !P->encoder_open);
    fprintf(stderr, "AudioClip objects\n");
    case_clip();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
