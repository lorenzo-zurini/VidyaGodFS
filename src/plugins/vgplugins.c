/* vgplugins.c - the format plugins built into this build (vgplugin.h). A plugin is added here, in name order, then version. */
#include "vgplugin.h"

#include <string.h>

extern const vg_plugin vg_plugin_afs;
extern const vg_plugin vg_plugin_bsa;
extern const vg_plugin vg_plugin_cab;
extern const vg_plugin vg_plugin_cab2;
extern const vg_plugin vg_plugin_cdsector;
extern const vg_plugin vg_plugin_cfb;
extern const vg_plugin vg_plugin_cdsector2;
extern const vg_plugin vg_plugin_fsb;
extern const vg_plugin vg_plugin_dgo;
extern const vg_plugin vg_plugin_dk2wad;
extern const vg_plugin vg_plugin_grp;
extern const vg_plugin vg_plugin_chromepak;
extern const vg_plugin vg_plugin_idpak;
extern const vg_plugin vg_plugin_inno;
extern const vg_plugin vg_plugin_innoexe;
extern const vg_plugin vg_plugin_iscab;
extern const vg_plugin vg_plugin_iso9660;
extern const vg_plugin vg_plugin_iso9660v2;
extern const vg_plugin vg_plugin_iso9660v3;
extern const vg_plugin vg_plugin_iso9660v4;
extern const vg_plugin vg_plugin_unityfs;
extern const vg_plugin vg_plugin_unitysf;
extern const vg_plugin vg_plugin_ozlb;
extern const vg_plugin vg_plugin_rff;
extern const vg_plugin vg_plugin_wad;
extern const vg_plugin vg_plugin_tentonspak;
extern const vg_plugin vg_plugin_uepak;
extern const vg_plugin vg_plugin_xdvdfs;
extern const vg_plugin vg_plugin_zip;
extern const vg_plugin vg_plugin_zip2;
extern const vg_plugin vg_plugin_bnd;
extern const vg_plugin vg_plugin_bxf;
extern const vg_plugin vg_plugin_dcx;
extern const vg_plugin vg_plugin_pfs0;
extern const vg_plugin vg_plugin_psarc;
extern const vg_plugin vg_plugin_rarc;
extern const vg_plugin vg_plugin_rcf;
extern const vg_plugin vg_plugin_sarc;
extern const vg_plugin vg_plugin_tpf;
extern const vg_plugin vg_plugin_tvpk;
extern const vg_plugin vg_plugin_yaz0;
extern const vg_plugin vg_plugin_akpk;
extern const vg_plugin vg_plugin_uechunk;
extern const vg_plugin vg_plugin_upkg;

const vg_plugin *const vg_plugins[] = {
    &vg_plugin_afs,
    &vg_plugin_akpk,
    &vg_plugin_bnd,
    &vg_plugin_bsa,
    &vg_plugin_bxf,
    &vg_plugin_cab,
    &vg_plugin_cab2,
    &vg_plugin_cdsector,
    &vg_plugin_cdsector2,
    &vg_plugin_cfb,
    &vg_plugin_chromepak,
    &vg_plugin_dcx,
    &vg_plugin_dgo,
    &vg_plugin_dk2wad,
    &vg_plugin_fsb,
    &vg_plugin_grp,
    &vg_plugin_idpak,
    &vg_plugin_inno,
    &vg_plugin_innoexe,
    &vg_plugin_iscab,
    &vg_plugin_iso9660,
    &vg_plugin_iso9660v2,
    &vg_plugin_iso9660v3,
    &vg_plugin_iso9660v4,
    &vg_plugin_ozlb,
    &vg_plugin_pfs0,
    &vg_plugin_psarc,
    &vg_plugin_rarc,
    &vg_plugin_rcf,
    &vg_plugin_rff,
    &vg_plugin_sarc,
    &vg_plugin_tentonspak,
    &vg_plugin_tpf,
    &vg_plugin_tvpk,
    &vg_plugin_uechunk,
    &vg_plugin_uepak,
    &vg_plugin_unityfs,
    &vg_plugin_unitysf,
    &vg_plugin_upkg,
    &vg_plugin_wad,
    &vg_plugin_xdvdfs,
    &vg_plugin_yaz0,
    &vg_plugin_zip,
    &vg_plugin_zip2,
    NULL
};

const vg_plugin *vg_plugin_find(const char *name, uint32_t version)
{
    for (const vg_plugin *const *p = vg_plugins; *p; ++p)
        if ((*p)->version == version && strcmp((*p)->name, name) == 0) return *p;
    return NULL;
}
