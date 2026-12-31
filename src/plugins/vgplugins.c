/* vgplugins.c - the format plugins built into this build (vgplugin.h). A plugin is added here, in name order, then version. */
#include "vgplugin.h"

#include <string.h>

extern const vg_plugin vg_plugin_afs;
extern const vg_plugin vg_plugin_arcl;
extern const vg_plugin vg_plugin_bsa;
extern const vg_plugin vg_plugin_bzip2;
extern const vg_plugin vg_plugin_bzip22;
extern const vg_plugin vg_plugin_c3pak;
extern const vg_plugin vg_plugin_cab;
extern const vg_plugin vg_plugin_cab2;
extern const vg_plugin vg_plugin_cab3;
extern const vg_plugin vg_plugin_cab4;
extern const vg_plugin vg_plugin_cdsector;
extern const vg_plugin vg_plugin_cfb;
extern const vg_plugin vg_plugin_cso;
extern const vg_plugin vg_plugin_chd;
extern const vg_plugin vg_plugin_cdsector2;
extern const vg_plugin vg_plugin_fsb;
extern const vg_plugin vg_plugin_gcm;
extern const vg_plugin vg_plugin_dgo;
extern const vg_plugin vg_plugin_dk2wad;
extern const vg_plugin vg_plugin_dk2wad2;
extern const vg_plugin vg_plugin_grp;
extern const vg_plugin vg_plugin_gzip;
extern const vg_plugin vg_plugin_chromepak;
extern const vg_plugin vg_plugin_h3snd;
extern const vg_plugin vg_plugin_h3vid;
extern const vg_plugin vg_plugin_idpak;
extern const vg_plugin vg_plugin_ilffres;
extern const vg_plugin vg_plugin_inno;
extern const vg_plugin vg_plugin_innoexe;
extern const vg_plugin vg_plugin_ipk;
extern const vg_plugin vg_plugin_iscab;
extern const vg_plugin vg_plugin_iso9660;
extern const vg_plugin vg_plugin_iso9660v2;
extern const vg_plugin vg_plugin_iso9660v3;
extern const vg_plugin vg_plugin_iso9660v4;
extern const vg_plugin vg_plugin_jz2pak;
extern const vg_plugin vg_plugin_lgres;
extern const vg_plugin vg_plugin_sh3arc;
extern const vg_plugin vg_plugin_unityfs;
extern const vg_plugin vg_plugin_unitysf;
extern const vg_plugin vg_plugin_ozlb;
extern const vg_plugin vg_plugin_ozlb2;
extern const vg_plugin vg_plugin_rff;
extern const vg_plugin vg_plugin_wad;
extern const vg_plugin vg_plugin_wad2;
extern const vg_plugin vg_plugin_wbfs;
extern const vg_plugin vg_plugin_wiipart;
extern const vg_plugin vg_plugin_tentonspak;
extern const vg_plugin vg_plugin_uepak;
extern const vg_plugin vg_plugin_uepak2;
extern const vg_plugin vg_plugin_xdvdfs;
extern const vg_plugin vg_plugin_xz;
extern const vg_plugin vg_plugin_ufospk;
extern const vg_plugin vg_plugin_zeuspak;
extern const vg_plugin vg_plugin_zip;
extern const vg_plugin vg_plugin_zip2;
extern const vg_plugin vg_plugin_bnd;
extern const vg_plugin vg_plugin_bxf;
extern const vg_plugin vg_plugin_dcx;
extern const vg_plugin vg_plugin_nbstore;
extern const vg_plugin vg_plugin_nca;
extern const vg_plugin vg_plugin_pfs0;
extern const vg_plugin vg_plugin_psarc;
extern const vg_plugin vg_plugin_rarc;
extern const vg_plugin vg_plugin_rcf;
extern const vg_plugin vg_plugin_sarc;
extern const vg_plugin vg_plugin_tpf;
extern const vg_plugin vg_plugin_tvpk;
extern const vg_plugin vg_plugin_yaz0;
extern const vg_plugin vg_plugin_yaz02;
extern const vg_plugin vg_plugin_akpk;
extern const vg_plugin vg_plugin_arenabsa;
extern const vg_plugin vg_plugin_uechunk;
extern const vg_plugin vg_plugin_uechunk2;
extern const vg_plugin vg_plugin_uechunk3;
extern const vg_plugin vg_plugin_uechunk4;
extern const vg_plugin vg_plugin_upkg;
extern const vg_plugin vg_plugin_upkg2;
extern const vg_plugin vg_plugin_upkg3;
extern const vg_plugin vg_plugin_ue4pkg;
extern const vg_plugin vg_plugin_bifc;
extern const vg_plugin vg_plugin_biff;
extern const vg_plugin vg_plugin_biffkey;
extern const vg_plugin vg_plugin_big;
extern const vg_plugin vg_plugin_big2;
extern const vg_plugin vg_plugin_bigc;
extern const vg_plugin vg_plugin_cmbig;
extern const vg_plugin vg_plugin_erf;
extern const vg_plugin vg_plugin_esp;
extern const vg_plugin vg_plugin_ltar;
extern const vg_plugin vg_plugin_rbf;
extern const vg_plugin vg_plugin_refpack;
extern const vg_plugin vg_plugin_refpack2;
extern const vg_plugin vg_plugin_rez;
extern const vg_plugin vg_plugin_sga;
extern const vg_plugin vg_plugin_tar;
extern const vg_plugin vg_plugin_squashfs;
extern const vg_plugin vg_plugin_vfs4a;
extern const vg_plugin vg_plugin_vfs4a2;
extern const vg_plugin vg_plugin_vgdelta;   /* (src/vgdeltaplugin.cpp: gen 9's delta applier, host code) */
extern const vg_plugin vg_plugin_arxpak;
extern const vg_plugin vg_plugin_rfa;
extern const vg_plugin vg_plugin_rfa2;
extern const vg_plugin vg_plugin_forge;
extern const vg_plugin vg_plugin_forge2;
extern const vg_plugin vg_plugin_molebox;   /* plugin-cradle (Cradle of Rome's res.pak) */
extern const vg_plugin vg_plugin_mpq;
extern const vg_plugin vg_plugin_nrg;
extern const vg_plugin vg_plugin_nso;
extern const vg_plugin vg_plugin_chm;
extern const vg_plugin vg_plugin_romfs;
extern const vg_plugin vg_plugin_zip3;
extern const vg_plugin vg_plugin_zip4;
extern const vg_plugin vg_plugin_zipseq;
extern const vg_plugin vg_plugin_zstd;
extern const vg_plugin vg_plugin_zstddict;
extern const vg_plugin vg_plugin_bars;
extern const vg_plugin vg_plugin_bfres;
extern const vg_plugin vg_plugin_bntx;
extern const vg_plugin vg_plugin_blk;
extern const vg_plugin vg_plugin_cpk;
extern const vg_plugin vg_plugin_yaz03;
extern const vg_plugin vg_plugin_wwbank;
extern const vg_plugin vg_plugin_hhar;
extern const vg_plugin vg_plugin_xcompress;
extern const vg_plugin vg_plugin_sevenzip;
extern const vg_plugin vg_plugin_godotpck;
extern const vg_plugin vg_plugin_rvz;
extern const vg_plugin vg_plugin_cab5;
extern const vg_plugin vg_plugin_ccd;
extern const vg_plugin vg_plugin_unityweb;
extern const vg_plugin vg_plugin_razip;
extern const vg_plugin vg_plugin_uwstr;
extern const vg_plugin vg_plugin_xcompck;
/* plugin-unityfix (KSP's KSPedia bundles and Breaking Ground's streamed bundle, BallisticNG's video .resource) */
extern const vg_plugin vg_plugin_unityfs2;
extern const vg_plugin vg_plugin_unityfs3;
extern const vg_plugin vg_plugin_unityres;
extern const vg_plugin vg_plugin_unityweb2;
/* plugin-pcarch (Daggerfall, SimCity 3000, Wipeout XL, EA speech banks, Colin McRae 2005, Rise of Legends, git) */
extern const vg_plugin vg_plugin_cmpak;
extern const vg_plugin vg_plugin_dfbsa;
extern const vg_plugin vg_plugin_easchl;
extern const vg_plugin vg_plugin_gitpack;
extern const vg_plugin vg_plugin_rolbig;
extern const vg_plugin vg_plugin_sc3pak;
extern const vg_plugin vg_plugin_wocmp;
extern const vg_plugin vg_plugin_wowad;
/* plugin-refusals (12-14): new versions of plugins that refused real files */
extern const vg_plugin vg_plugin_chm2;
extern const vg_plugin vg_plugin_cab6;
extern const vg_plugin vg_plugin_iscab2;
extern const vg_plugin vg_plugin_xz2;
/* plugin-ninfromfix (12-14): Breath of the Wild's animation-only BFRES */
extern const vg_plugin vg_plugin_bfres2;
/* stage2-existing (12-16): new versions of existing plugins that refused real files */
extern const vg_plugin vg_plugin_iso9660v5;
extern const vg_plugin vg_plugin_sevenzip2;
extern const vg_plugin vg_plugin_xz3;

/* stage2-archives (12-16): the stage's class b containers no plugin read (God of War's PAKs, …) */
extern const vg_plugin vg_plugin_gowpak;
extern const vg_plugin vg_plugin_mopa;
extern const vg_plugin vg_plugin_hpi;
extern const vg_plugin vg_plugin_ar;
extern const vg_plugin vg_plugin_retropak;
extern const vg_plugin vg_plugin_repak;
/* (end stage2-archives) */
/* archives-1221: parked plugins landed, and new archive formats */
extern const vg_plugin vg_plugin_clpaq;
extern const vg_plugin vg_plugin_roviolua;
extern const vg_plugin vg_plugin_peovl;
extern const vg_plugin vg_plugin_innosetup;
extern const vg_plugin vg_plugin_innoexe2;
/* arc-identify */
extern const vg_plugin vg_plugin_zlibwrap;
extern const vg_plugin vg_plugin_iesav;
extern const vg_plugin vg_plugin_h3lod;
extern const vg_plugin vg_plugin_bof4dat;
extern const vg_plugin vg_plugin_elfgfx;
extern const vg_plugin vg_plugin_qtrcc;
extern const vg_plugin vg_plugin_fuze;
extern const vg_plugin vg_plugin_pfpk;
extern const vg_plugin vg_plugin_ttdcat;
extern const vg_plugin vg_plugin_sdpa;
extern const vg_plugin vg_plugin_forgedb;
/* (end arc-identify) */
/* arc-safedisc */
/* (end arc-safedisc) */
/* arc-installers */
extern const vg_plugin vg_plugin_gmexe;
extern const vg_plugin vg_plugin_gmdata;
extern const vg_plugin vg_plugin_gm8data;
extern const vg_plugin vg_plugin_pftw;
extern const vg_plugin vg_plugin_wise;
extern const vg_plugin vg_plugin_peappend;
extern const vg_plugin vg_plugin_pdbembed;
extern const vg_plugin vg_plugin_issetup;
extern const vg_plugin vg_plugin_macrsrc;
extern const vg_plugin vg_plugin_dcldir;
extern const vg_plugin vg_plugin_is3z;
extern const vg_plugin vg_plugin_is3ex;
/* (end arc-installers) */
/* arc-codecs */
extern const vg_plugin vg_plugin_xrdb;
extern const vg_plugin vg_plugin_scivol;
extern const vg_plugin vg_plugin_ubihx;
extern const vg_plugin vg_plugin_cpacnt;
extern const vg_plugin vg_plugin_aklz;
extern const vg_plugin vg_plugin_rnc;
extern const vg_plugin vg_plugin_cpabnm;
/* (end arc-codecs) */
/* arc-oodle */
extern const vg_plugin vg_plugin_uepak3;
/* (end arc-oodle) */
/* arc-leftovers */
extern const vg_plugin vg_plugin_gcm2;
/* (end arc-leftovers) */
/* arc-wrappers */
extern const vg_plugin vg_plugin_fr3;
extern const vg_plugin vg_plugin_fr32;
extern const vg_plugin vg_plugin_yay0;
extern const vg_plugin vg_plugin_iostore;
extern const vg_plugin vg_plugin_dwarfs;
extern const vg_plugin vg_plugin_lz4f;
extern const vg_plugin vg_plugin_casc;
extern const vg_plugin vg_plugin_lzip;
extern const vg_plugin vg_plugin_xar;
extern const vg_plugin vg_plugin_wim;
/* (end arc-wrappers) */
/* arc-classic */
extern const vg_plugin vg_plugin_rsdk3;
extern const vg_plugin vg_plugin_wolfvga;
extern const vg_plugin vg_plugin_wolfvswap;
extern const vg_plugin vg_plugin_wolfaud;
extern const vg_plugin vg_plugin_eessa;
extern const vg_plugin vg_plugin_fodat2;
extern const vg_plugin vg_plugin_fodat1;
extern const vg_plugin vg_plugin_mohawk;
extern const vg_plugin vg_plugin_mw4vbd;
extern const vg_plugin vg_plugin_eatpk;
extern const vg_plugin vg_plugin_dk2sdt;
extern const vg_plugin vg_plugin_dbpf;
extern const vg_plugin vg_plugin_flutf;
extern const vg_plugin vg_plugin_jj2;
extern const vg_plugin vg_plugin_opck;
extern const vg_plugin vg_plugin_nwn2trn;
/* (end arc-classic) */
/* arc-small2 */
extern const vg_plugin vg_plugin_bof4snd;
extern const vg_plugin vg_plugin_acbao;
extern const vg_plugin vg_plugin_t3csc;
extern const vg_plugin vg_plugin_cocxbd;
extern const vg_plugin vg_plugin_bfsar;
extern const vg_plugin vg_plugin_bfgrp;
extern const vg_plugin vg_plugin_bfwar;
extern const vg_plugin vg_plugin_re2bin;
extern const vg_plugin vg_plugin_zfs;
extern const vg_plugin vg_plugin_dunia;
/* (end arc-small2) */
/* arc-oodle-b */
extern const vg_plugin vg_plugin_uepak4;
/* (end arc-oodle-b) */
/* arc-gamekeys */
extern const vg_plugin vg_plugin_wogbin;
extern const vg_plugin vg_plugin_halotea;
extern const vg_plugin vg_plugin_sampsaa;
extern const vg_plugin vg_plugin_rofs;
extern const vg_plugin vg_plugin_dfpacked;
/* (end arc-gamekeys) */
/* arc-small2-b */
extern const vg_plugin vg_plugin_dunsnd;
extern const vg_plugin vg_plugin_dunspk;
extern const vg_plugin vg_plugin_dunxbt;
/* (end arc-small2-b) */
/* arc-wrappers-b */
extern const vg_plugin vg_plugin_iostore2;
extern const vg_plugin vg_plugin_yay02;
extern const vg_plugin vg_plugin_casc2;
extern const vg_plugin vg_plugin_dwarfs2;
/* (end arc-wrappers-b) */
/* arc-installers2 */
extern const vg_plugin vg_plugin_cab7;
extern const vg_plugin vg_plugin_pecab;
extern const vg_plugin vg_plugin_starkit;
/* (end arc-installers2) */
/* arc-small2-c */
extern const vg_plugin vg_plugin_dunilv;
/* (end arc-small2-c) */
/* arc-classic-b */
extern const vg_plugin vg_plugin_mw4vbd2;
extern const vg_plugin vg_plugin_eatpk2;
extern const vg_plugin vg_plugin_deaz;
extern const vg_plugin vg_plugin_nwn2tex;
extern const vg_plugin vg_plugin_j2samp;
/* (end arc-classic-b) */
/* arc-oodle-c */
extern const vg_plugin vg_plugin_uepak5;
extern const vg_plugin vg_plugin_uepak6;
/* (end arc-oodle-c) */
/* arc-codecs2 */
extern const vg_plugin vg_plugin_szdd;
extern const vg_plugin vg_plugin_isboot;
extern const vg_plugin vg_plugin_winhelp;
extern const vg_plugin vg_plugin_zfs2;
extern const vg_plugin vg_plugin_re2adt;
extern const vg_plugin vg_plugin_re2bin2;
extern const vg_plugin vg_plugin_assetcar;
/* (end arc-codecs2) */
/* arc-gamekeys-b */
extern const vg_plugin vg_plugin_gtaimg2;
extern const vg_plugin vg_plugin_gtaimg1;
extern const vg_plugin vg_plugin_rofs2;
extern const vg_plugin vg_plugin_re3sld;
/* (end arc-gamekeys-b) */
/* arc-oodle-d */
extern const vg_plugin vg_plugin_upkg4;
extern const vg_plugin vg_plugin_uechunk5;
/* (end arc-oodle-d) */
/* arc-classic-c */
extern const vg_plugin vg_plugin_eatpk3;
/* (end arc-classic-c) */
/* arc-installers2-b */
extern const vg_plugin vg_plugin_vise;
extern const vg_plugin vg_plugin_isioux;
extern const vg_plugin vg_plugin_wise2;
extern const vg_plugin vg_plugin_peappend2;
/* (end arc-installers2-b) */
/* arc-codecs-b */
extern const vg_plugin vg_plugin_xrdb2;
extern const vg_plugin vg_plugin_rnc2;
extern const vg_plugin vg_plugin_cpamask;
/* (end arc-codecs-b) */
/* arc-small3 */
extern const vg_plugin vg_plugin_sovl;
extern const vg_plugin vg_plugin_pstrp;
extern const vg_plugin vg_plugin_bloxxbin;
extern const vg_plugin vg_plugin_xzwrap;
extern const vg_plugin vg_plugin_ziploc;
extern const vg_plugin vg_plugin_ninjadat;
extern const vg_plugin vg_plugin_rzip;
extern const vg_plugin vg_plugin_aoecpn;
/* (end arc-small3) */
/* arc-installers3 */
extern const vg_plugin vg_plugin_nsis;
extern const vg_plugin vg_plugin_qcow2;
/* (end arc-installers3) */
/* arc-codecs2-b */
extern const vg_plugin vg_plugin_zfs3;
extern const vg_plugin vg_plugin_winhelp2;
/* (end arc-codecs2-b) */
/* arc-small3-b */
extern const vg_plugin vg_plugin_mw2pack;
extern const vg_plugin vg_plugin_deschog;
extern const vg_plugin vg_plugin_mjz;
extern const vg_plugin vg_plugin_nhpack;
extern const vg_plugin vg_plugin_c4scn;
extern const vg_plugin vg_plugin_maxispak;
extern const vg_plugin vg_plugin_lhsad;
/* (end arc-small3-b) */
/* arc-installers4 */
extern const vg_plugin vg_plugin_fatx;
/* (end arc-installers4) */
/* arc-rar */
extern const vg_plugin vg_plugin_rar;
extern const vg_plugin vg_plugin_rar2;
extern const vg_plugin vg_plugin_rar3;
/* (end arc-rar) */
/* arc-installers5 */
extern const vg_plugin vg_plugin_fead;
/* (end arc-installers5) */
/* arc-small3-c */
extern const vg_plugin vg_plugin_ps3qrc;
extern const vg_plugin vg_plugin_sawyer;
/* (end arc-small3-c) */
/* arc-small3-d */
extern const vg_plugin vg_plugin_rsdk4;
extern const vg_plugin vg_plugin_ps3qrc2;
extern const vg_plugin vg_plugin_ps3rco;
extern const vg_plugin vg_plugin_ebpak;
extern const vg_plugin vg_plugin_mw2pack2;
/* (end arc-small3-d) */
/* arc-rar-b */
extern const vg_plugin vg_plugin_arj;
extern const vg_plugin vg_plugin_arj2;
extern const vg_plugin vg_plugin_rar4;
extern const vg_plugin vg_plugin_rar5;
/* (end arc-rar-b) */
/* arc-installers6 */
extern const vg_plugin vg_plugin_sevenzip3;
/* (end arc-installers6) */
/* arc-small5 */
extern const vg_plugin vg_plugin_ps3rlz;
extern const vg_plugin vg_plugin_gtaadf;
extern const vg_plugin vg_plugin_t17dir;
extern const vg_plugin vg_plugin_elfgfx2;
extern const vg_plugin vg_plugin_c2twt;
extern const vg_plugin vg_plugin_jadebf;
/* (end arc-small5) */
/* arc-small5-b */
extern const vg_plugin vg_plugin_jadebin;
extern const vg_plugin vg_plugin_jadesnd;
/* (end arc-small5-b) */
/* arc-small5-c */
extern const vg_plugin vg_plugin_jaudioaa;
extern const vg_plugin vg_plugin_icodf;
/* (end arc-small5-c) */
/* arc-small5-d */
extern const vg_plugin vg_plugin_icodfin;
/* (end arc-small5-d) */
/* arc-installers7 */
extern const vg_plugin vg_plugin_sevenzip4;
extern const vg_plugin vg_plugin_advinst;
extern const vg_plugin vg_plugin_peovl2;
/* (end arc-installers7) */
/* arc-re6 */
extern const vg_plugin vg_plugin_dk2tex;
extern const vg_plugin vg_plugin_mtadiff;
extern const vg_plugin vg_plugin_assetcar2;
/* (end arc-re6) */
/* arc-quick6 */
extern const vg_plugin vg_plugin_asar;
extern const vg_plugin vg_plugin_rctcss;
extern const vg_plugin vg_plugin_lhsad2;
extern const vg_plugin vg_plugin_il2cppres;
extern const vg_plugin vg_plugin_bof4lz;
/* (end arc-quick6) */
/* arc-rar-c */
extern const vg_plugin vg_plugin_rar6;
/* (end arc-rar-c) */
/* arc-refusals2 */
extern const vg_plugin vg_plugin_cab8;
extern const vg_plugin vg_plugin_drs;
/* (end arc-refusals2) */
/* arc-audit */
extern const vg_plugin vg_plugin_rolbig2;
extern const vg_plugin vg_plugin_sap;
extern const vg_plugin vg_plugin_peovl3;
extern const vg_plugin vg_plugin_zstwrap;
extern const vg_plugin vg_plugin_eaabk;
extern const vg_plugin vg_plugin_sh4arc;
extern const vg_plugin vg_plugin_zbdsnd;
extern const vg_plugin vg_plugin_dsnd;
extern const vg_plugin vg_plugin_easchl2;
extern const vg_plugin vg_plugin_cricsb;
/* (end arc-audit) */
/* arc-screen1 */
extern const vg_plugin vg_plugin_fpdat;
extern const vg_plugin vg_plugin_fpdatraw;
extern const vg_plugin vg_plugin_gmswin;
extern const vg_plugin vg_plugin_mw2pack3;
extern const vg_plugin vg_plugin_zbdarc;
extern const vg_plugin vg_plugin_zbdtex;
extern const vg_plugin vg_plugin_zbdgw;
extern const vg_plugin vg_plugin_csrof;
extern const vg_plugin vg_plugin_bfsnd;
extern const vg_plugin vg_plugin_wavseq;
extern const vg_plugin vg_plugin_fpdath;
extern const vg_plugin vg_plugin_fpdatrawh;
extern const vg_plugin vg_plugin_sc3bld;
extern const vg_plugin vg_plugin_dmcn;
/* (end arc-screen1) */
/* arc-rulings */
extern const vg_plugin vg_plugin_ampvtc;
extern const vg_plugin vg_plugin_unityclip;
extern const vg_plugin vg_plugin_nwnbmu;
extern const vg_plugin vg_plugin_bof4bgm;
extern const vg_plugin vg_plugin_i76gpw;
extern const vg_plugin vg_plugin_rsdogg;
extern const vg_plugin vg_plugin_uesound;
extern const vg_plugin vg_plugin_shimsdb;
extern const vg_plugin vg_plugin_arxtea;
extern const vg_plugin vg_plugin_mp2agsc;
extern const vg_plugin vg_plugin_unityress;
extern const vg_plugin vg_plugin_p3dpng;
extern const vg_plugin vg_plugin_zlibwrap2;
extern const vg_plugin vg_plugin_peappend3;
extern const vg_plugin vg_plugin_jawave;
extern const vg_plugin vg_plugin_musyxsamp;
/* (end arc-rulings) */
/* arc-screen2 */
extern const vg_plugin vg_plugin_ubimap;
extern const vg_plugin vg_plugin_eaabk2;
extern const vg_plugin vg_plugin_mk8ghost;
/* (end arc-screen2) */
/* arc-screen2-b */
extern const vg_plugin vg_plugin_ubistream;
extern const vg_plugin vg_plugin_ubilayers;
/* (end arc-screen2-b) */
/* arc-refusals3 */
extern const vg_plugin vg_plugin_bars2;
extern const vg_plugin vg_plugin_chm3;
/* (end arc-refusals3) */
/* arc-rulings-b */
extern const vg_plugin vg_plugin_jawave2;
extern const vg_plugin vg_plugin_unityress2;
extern const vg_plugin vg_plugin_musyxsamp2;
/* (end arc-rulings-b) */
/* arc-mpq */
extern const vg_plugin vg_plugin_bnupatch;
extern const vg_plugin vg_plugin_mpq2;
extern const vg_plugin vg_plugin_macbin;
/* (end arc-mpq) */
/* arc-stuffit */
extern const vg_plugin vg_plugin_stuffit;
/* (end arc-stuffit) */
/* arc-migfix */
extern const vg_plugin vg_plugin_iscab3;
extern const vg_plugin vg_plugin_rar7;
/* (end arc-migfix) */
/* arc-migfix2 */
extern const vg_plugin vg_plugin_vfs4a3;
extern const vg_plugin vg_plugin_upkg5;
/* (end arc-migfix2) */
/* arc-src1 */
extern const vg_plugin vg_plugin_sevenzip5;
extern const vg_plugin vg_plugin_isse;
extern const vg_plugin vg_plugin_pecab2;
extern const vg_plugin vg_plugin_isfile;
/* (end arc-src1) */
/* arc-src3 */
extern const vg_plugin vg_plugin_dpig;
extern const vg_plugin vg_plugin_hwwxd;
extern const vg_plugin vg_plugin_hwvce;
extern const vg_plugin vg_plugin_cribks;
extern const vg_plugin vg_plugin_cocxbd2;
extern const vg_plugin vg_plugin_eashpi;
extern const vg_plugin vg_plugin_eatpk4;
extern const vg_plugin vg_plugin_ealzc;
extern const vg_plugin vg_plugin_pikbun;
/* (end arc-src3) */
/* arc-src2 */
extern const vg_plugin vg_plugin_vagwad;
extern const vg_plugin vg_plugin_sh4bin;
extern const vg_plugin vg_plugin_gtastrm;
extern const vg_plugin vg_plugin_sh1arc;
extern const vg_plugin vg_plugin_p5ck;
extern const vg_plugin vg_plugin_esbar;
extern const vg_plugin vg_plugin_mw2proj;
extern const vg_plugin vg_plugin_dmvl;
extern const vg_plugin vg_plugin_xwb;
extern const vg_plugin vg_plugin_pvol;
extern const vg_plugin vg_plugin_eaabk3;
extern const vg_plugin vg_plugin_hwbnk;
extern const vg_plugin vg_plugin_jimage;
extern const vg_plugin vg_plugin_scuas;
extern const vg_plugin vg_plugin_pgr2pak;
/* (end arc-src2) */
/* arc-ubixbox */
extern const vg_plugin vg_plugin_dunia2;
extern const vg_plugin vg_plugin_eavpak;
extern const vg_plugin vg_plugin_ubilayers2;
extern const vg_plugin vg_plugin_ubimap2;
extern const vg_plugin vg_plugin_ubistream2;
extern const vg_plugin vg_plugin_ubidatstream;
/* (end arc-ubixbox) */
/* arc-galaxy */
extern const vg_plugin vg_plugin_innoexe3;
extern const vg_plugin vg_plugin_inno2;
/* (end arc-galaxy) */
/* arc-last1 */
extern const vg_plugin vg_plugin_rtpatch;
extern const vg_plugin vg_plugin_jsrfmult;
extern const vg_plugin vg_plugin_pgr2pak2;
extern const vg_plugin vg_plugin_pvol2;
/* (end arc-last1) */
/* arc-locks */
extern const vg_plugin vg_plugin_erf2;
extern const vg_plugin vg_plugin_h3lod2;
extern const vg_plugin vg_plugin_nwnprem;
/* (end arc-locks) */
/* arc-lzipold */
extern const vg_plugin vg_plugin_h3lod3;
/* (end arc-lzipold) */
/* arc-goozstd */
extern const vg_plugin vg_plugin_zstd2;
extern const vg_plugin vg_plugin_zstddict2;
/* (end arc-goozstd) */
/* arc-zip5 */
extern const vg_plugin vg_plugin_zip5;
/* (end arc-zip5) */
/* arc-7zdeflate */
extern const vg_plugin vg_plugin_gzip2;
extern const vg_plugin vg_plugin_zip6;
/* (end arc-7zdeflate) */
/* arc-lzoexact */
extern const vg_plugin vg_plugin_dunia3;
extern const vg_plugin vg_plugin_jadebin2;
extern const vg_plugin vg_plugin_xrdb3;
/* (end arc-lzoexact) */
/* arc-cutshort */
extern const vg_plugin vg_plugin_cab9;
extern const vg_plugin vg_plugin_rar8;
extern const vg_plugin vg_plugin_zip7;
/* (end arc-cutshort) */
/* arc-zstdlevels */
extern const vg_plugin vg_plugin_zstd3;
extern const vg_plugin vg_plugin_zstddict3;
/* (end arc-zstdlevels) */
/* arc-lzmazoo */
extern const vg_plugin vg_plugin_vfs4a4;
extern const vg_plugin vg_plugin_xz4;
extern const vg_plugin vg_plugin_nsis2;
extern const vg_plugin vg_plugin_sevenzip6;
extern const vg_plugin vg_plugin_lzip2;
/* (end arc-lzmazoo) */
/* arc-rarexact */
extern const vg_plugin vg_plugin_rar9;
/* (end arc-rarexact) */
/* arc-rarm3 */
extern const vg_plugin vg_plugin_rar10;
/* (end arc-rarm3) */
/* arc-lzo8 */
extern const vg_plugin vg_plugin_forge3;
extern const vg_plugin vg_plugin_ozlb3;
extern const vg_plugin vg_plugin_retropak2;
extern const vg_plugin vg_plugin_rfa3;
/* (end arc-lzo8) */
/* arc-deflatezoo */
extern const vg_plugin vg_plugin_inno3;
extern const vg_plugin vg_plugin_innoexe4;
extern const vg_plugin vg_plugin_cab10;
extern const vg_plugin vg_plugin_zip8;
extern const vg_plugin vg_plugin_zip9;
extern const vg_plugin vg_plugin_cab11;
extern const vg_plugin vg_plugin_zlibwrap3;
extern const vg_plugin vg_plugin_wise3;
extern const vg_plugin vg_plugin_gzip3;
/* (end arc-deflatezoo) */
/* arc-refpack */
extern const vg_plugin vg_plugin_icodf2;
extern const vg_plugin vg_plugin_refpack3;
extern const vg_plugin vg_plugin_dbpf2;
extern const vg_plugin vg_plugin_ccd2;
extern const vg_plugin vg_plugin_big3;
extern const vg_plugin vg_plugin_dk2wad3;
/* (end arc-refpack) */
/* arc-refpack-b */
extern const vg_plugin vg_plugin_icodf3;
extern const vg_plugin vg_plugin_big4;
/* (end arc-refpack-b) */
/* arc-winhelp */
extern const vg_plugin vg_plugin_winhelp3;
extern const vg_plugin vg_plugin_winhelp4;
/* (end arc-winhelp) */
/* arc-fpdat */
extern const vg_plugin vg_plugin_fpdat2;
extern const vg_plugin vg_plugin_fpdath2;
/* (end arc-fpdat) */
/* arc-implode */
extern const vg_plugin vg_plugin_arxpak2;
extern const vg_plugin vg_plugin_dcldir2;
extern const vg_plugin vg_plugin_dfpacked2;
extern const vg_plugin vg_plugin_is3ex2;
extern const vg_plugin vg_plugin_is3z2;
/* (end arc-implode) */
/* arc-smallclosed */
extern const vg_plugin vg_plugin_ufospk2;
/* (end arc-smallclosed) */
/* arc-oldzip */
extern const vg_plugin vg_plugin_zip10;
extern const vg_plugin vg_plugin_wise4;
/* (end arc-oldzip) */
/* arc-lzx */
extern const vg_plugin vg_plugin_cab12;
extern const vg_plugin vg_plugin_xcompress2;
/* (end arc-lzx) */
/* arc-chm */
extern const vg_plugin vg_plugin_chm4;
/* (end arc-chm) */
/* arc-arj */
extern const vg_plugin vg_plugin_arj3;
/* (end arc-arj) */
/* arc-smallclosed2 */
extern const vg_plugin vg_plugin_jj22;
extern const vg_plugin vg_plugin_nso2;
extern const vg_plugin vg_plugin_rnc3;
extern const vg_plugin vg_plugin_yay03;
/* (end arc-smallclosed2) */
/* arc-vise */
extern const vg_plugin vg_plugin_vise2;
/* (end arc-vise) */
/* arc-zipmakers */
extern const vg_plugin vg_plugin_zip11;
/* (end arc-zipmakers) */
/* arc-winhelp2 */
extern const vg_plugin vg_plugin_winhelp5;
/* (end arc-winhelp2) */
/* arc-pkzip */
extern const vg_plugin vg_plugin_ziploc2;
/* (end arc-pkzip) */
/* arc-misc4 */
extern const vg_plugin vg_plugin_innosetup2;
extern const vg_plugin vg_plugin_hpi2;
extern const vg_plugin vg_plugin_eaabk4;
/* (end arc-misc4) */
/* arc-misc5 */
extern const vg_plugin vg_plugin_cab13;
extern const vg_plugin vg_plugin_gaf;
extern const vg_plugin vg_plugin_rnc4;
/* (end arc-misc5) */
/* arc-capcom */
extern const vg_plugin vg_plugin_bof4lz2;
extern const vg_plugin vg_plugin_ps3rlz2;
extern const vg_plugin vg_plugin_re2adt2;
extern const vg_plugin vg_plugin_re2bin3;
extern const vg_plugin vg_plugin_re3sld2;
extern const vg_plugin vg_plugin_rofs3;
/* (end arc-capcom) */
/* arc-lzss3 */
extern const vg_plugin vg_plugin_mk8ghost2;
extern const vg_plugin vg_plugin_mk8ghost3;
extern const vg_plugin vg_plugin_mw2pack4;
/* (end arc-lzss3) */
/* arc-iscab */
extern const vg_plugin vg_plugin_iscab4;
extern const vg_plugin vg_plugin_iscab5;
/* (end arc-iscab) */
/* arc-quantum */
extern const vg_plugin vg_plugin_cab14;
/* (end arc-quantum) */
/* arc-oodle-e */
extern const vg_plugin vg_plugin_uepak7;
extern const vg_plugin vg_plugin_iostore3;
/* (end arc-oodle-e) */
/* arc-zipmakers2 */
extern const vg_plugin vg_plugin_jj23;
extern const vg_plugin vg_plugin_wise5;
extern const vg_plugin vg_plugin_zip12;
/* (end arc-zipmakers2) */
/* arc-winrarzip, arc-zipgame (merged: one ZIP 13) */
extern const vg_plugin vg_plugin_zip13;
/* (end arc-winrarzip, arc-zipgame) */
/* arc-zipgame (ZIP 14) */
extern const vg_plugin vg_plugin_zip14;
/* (end arc-zipgame) */
/* (end archives-1221) */
const vg_plugin *const vg_plugins[] = {
    &vg_plugin_acbao,
    &vg_plugin_advinst,
    &vg_plugin_afs,
    &vg_plugin_aklz,
    &vg_plugin_akpk,
    &vg_plugin_ampvtc,
    &vg_plugin_aoecpn,
    &vg_plugin_ar,
    &vg_plugin_arcl,
    &vg_plugin_arenabsa,
    &vg_plugin_arj,
    &vg_plugin_arj2,
    &vg_plugin_arj3,
    &vg_plugin_arxpak,
    &vg_plugin_arxpak2,
    &vg_plugin_arxtea,
    &vg_plugin_asar,
    &vg_plugin_assetcar,
    &vg_plugin_assetcar2,
    &vg_plugin_bars,
    &vg_plugin_bars2,
    &vg_plugin_bfgrp,
    &vg_plugin_bfres,
    &vg_plugin_bfres2,
    &vg_plugin_bfsar,
    &vg_plugin_bfsnd,
    &vg_plugin_bfwar,
    &vg_plugin_bifc,
    &vg_plugin_biff,
    &vg_plugin_biffkey,
    &vg_plugin_big,
    &vg_plugin_big2,
    &vg_plugin_big3,
    &vg_plugin_big4,
    &vg_plugin_bigc,
    &vg_plugin_blk,
    &vg_plugin_bloxxbin,
    &vg_plugin_bnd,
    &vg_plugin_bntx,
    &vg_plugin_bnupatch,
    &vg_plugin_bof4bgm,
    &vg_plugin_bof4dat,
    &vg_plugin_bof4lz,
    &vg_plugin_bof4lz2,
    &vg_plugin_bof4snd,
    &vg_plugin_bsa,
    &vg_plugin_bxf,
    &vg_plugin_bzip2,
    &vg_plugin_bzip22,
    &vg_plugin_c2twt,
    &vg_plugin_c3pak,
    &vg_plugin_c4scn,
    &vg_plugin_cab,
    &vg_plugin_cab2,
    &vg_plugin_cab3,
    &vg_plugin_cab4,
    &vg_plugin_cab5,
    &vg_plugin_cab6,
    &vg_plugin_cab7,
    &vg_plugin_cab8,
    &vg_plugin_cab9,
    &vg_plugin_cab10,
    &vg_plugin_cab11,
    &vg_plugin_cab12,
    &vg_plugin_cab13,
    &vg_plugin_cab14,
    &vg_plugin_casc,
    &vg_plugin_casc2,
    &vg_plugin_ccd,
    &vg_plugin_ccd2,
    &vg_plugin_cdsector,
    &vg_plugin_cdsector2,
    &vg_plugin_cfb,
    &vg_plugin_chd,
    &vg_plugin_chm,
    &vg_plugin_chm2,
    &vg_plugin_chm3,
    &vg_plugin_chm4,
    &vg_plugin_chromepak,
    &vg_plugin_clpaq,
    &vg_plugin_cmbig,
    &vg_plugin_cmpak,
    &vg_plugin_cocxbd,
    &vg_plugin_cocxbd2,
    &vg_plugin_cpabnm,
    &vg_plugin_cpacnt,
    &vg_plugin_cpamask,
    &vg_plugin_cpk,
    &vg_plugin_cribks,
    &vg_plugin_cricsb,
    &vg_plugin_cso,
    &vg_plugin_csrof,
    &vg_plugin_dbpf,
    &vg_plugin_dbpf2,
    &vg_plugin_dcldir,
    &vg_plugin_dcldir2,
    &vg_plugin_dcx,
    &vg_plugin_deaz,
    &vg_plugin_deschog,
    &vg_plugin_dfbsa,
    &vg_plugin_dfpacked,
    &vg_plugin_dfpacked2,
    &vg_plugin_dgo,
    &vg_plugin_dk2sdt,
    &vg_plugin_dk2tex,
    &vg_plugin_dk2wad,
    &vg_plugin_dk2wad2,
    &vg_plugin_dk2wad3,
    &vg_plugin_dmcn,
    &vg_plugin_dmvl,
    &vg_plugin_dpig,
    &vg_plugin_drs,
    &vg_plugin_dsnd,
    &vg_plugin_dunia,
    &vg_plugin_dunia2,
    &vg_plugin_dunia3,
    &vg_plugin_dunilv,
    &vg_plugin_dunsnd,
    &vg_plugin_dunspk,
    &vg_plugin_dunxbt,
    &vg_plugin_dwarfs,
    &vg_plugin_dwarfs2,
    &vg_plugin_eaabk,
    &vg_plugin_eaabk2,
    &vg_plugin_eaabk3,
    &vg_plugin_eaabk4,
    &vg_plugin_ealzc,
    &vg_plugin_easchl,
    &vg_plugin_easchl2,
    &vg_plugin_eashpi,
    &vg_plugin_eatpk,
    &vg_plugin_eatpk2,
    &vg_plugin_eatpk3,
    &vg_plugin_eatpk4,
    &vg_plugin_eavpak,
    &vg_plugin_ebpak,
    &vg_plugin_eessa,
    &vg_plugin_elfgfx,
    &vg_plugin_elfgfx2,
    &vg_plugin_erf,
    &vg_plugin_erf2,
    &vg_plugin_esbar,
    &vg_plugin_esp,
    &vg_plugin_fatx,
    &vg_plugin_fead,
    &vg_plugin_flutf,
    &vg_plugin_fodat1,
    &vg_plugin_fodat2,
    &vg_plugin_forge,
    &vg_plugin_forge2,
    &vg_plugin_forge3,
    &vg_plugin_forgedb,
    &vg_plugin_fpdat,
    &vg_plugin_fpdat2,
    &vg_plugin_fpdath,
    &vg_plugin_fpdath2,
    &vg_plugin_fpdatraw,
    &vg_plugin_fpdatrawh,
    &vg_plugin_fr3,
    &vg_plugin_fr32,
    &vg_plugin_fsb,
    &vg_plugin_fuze,
    &vg_plugin_gaf,
    &vg_plugin_gcm,
    &vg_plugin_gcm2,
    &vg_plugin_gitpack,
    &vg_plugin_gm8data,
    &vg_plugin_gmdata,
    &vg_plugin_gmexe,
    &vg_plugin_gmswin,
    &vg_plugin_godotpck,
    &vg_plugin_gowpak,
    &vg_plugin_grp,
    &vg_plugin_gtaadf,
    &vg_plugin_gtaimg1,
    &vg_plugin_gtaimg2,
    &vg_plugin_gtastrm,
    &vg_plugin_gzip,
    &vg_plugin_gzip2,
    &vg_plugin_gzip3,
    &vg_plugin_h3lod,
    &vg_plugin_h3lod2,
    &vg_plugin_h3lod3,
    &vg_plugin_h3snd,
    &vg_plugin_h3vid,
    &vg_plugin_halotea,
    &vg_plugin_hhar,
    &vg_plugin_hpi,
    &vg_plugin_hpi2,
    &vg_plugin_hwbnk,
    &vg_plugin_hwvce,
    &vg_plugin_hwwxd,
    &vg_plugin_i76gpw,
    &vg_plugin_icodf,
    &vg_plugin_icodf2,
    &vg_plugin_icodf3,
    &vg_plugin_icodfin,
    &vg_plugin_idpak,
    &vg_plugin_iesav,
    &vg_plugin_il2cppres,
    &vg_plugin_ilffres,
    &vg_plugin_inno,
    &vg_plugin_inno2,
    &vg_plugin_inno3,
    &vg_plugin_innoexe,
    &vg_plugin_innoexe2,
    &vg_plugin_innoexe3,
    &vg_plugin_innoexe4,
    &vg_plugin_innosetup,
    &vg_plugin_innosetup2,
    &vg_plugin_iostore,
    &vg_plugin_iostore2,
    &vg_plugin_iostore3,
    &vg_plugin_ipk,
    &vg_plugin_is3ex,
    &vg_plugin_is3ex2,
    &vg_plugin_is3z,
    &vg_plugin_is3z2,
    &vg_plugin_isboot,
    &vg_plugin_iscab,
    &vg_plugin_iscab2,
    &vg_plugin_iscab3,
    &vg_plugin_iscab4,
    &vg_plugin_iscab5,
    &vg_plugin_isfile,
    &vg_plugin_isioux,
    &vg_plugin_iso9660,
    &vg_plugin_iso9660v2,
    &vg_plugin_iso9660v3,
    &vg_plugin_iso9660v4,
    &vg_plugin_iso9660v5,
    &vg_plugin_isse,
    &vg_plugin_issetup,
    &vg_plugin_j2samp,
    &vg_plugin_jadebf,
    &vg_plugin_jadebin,
    &vg_plugin_jadebin2,
    &vg_plugin_jadesnd,
    &vg_plugin_jaudioaa,
    &vg_plugin_jawave,
    &vg_plugin_jawave2,
    &vg_plugin_jimage,
    &vg_plugin_jj2,
    &vg_plugin_jj22,
    &vg_plugin_jj23,
    &vg_plugin_jsrfmult,
    &vg_plugin_jz2pak,
    &vg_plugin_lgres,
    &vg_plugin_lhsad,
    &vg_plugin_lhsad2,
    &vg_plugin_ltar,
    &vg_plugin_lz4f,
    &vg_plugin_lzip,
    &vg_plugin_lzip2,
    &vg_plugin_macbin,
    &vg_plugin_macrsrc,
    &vg_plugin_maxispak,
    &vg_plugin_mjz,
    &vg_plugin_mk8ghost,
    &vg_plugin_mk8ghost2,
    &vg_plugin_mk8ghost3,
    &vg_plugin_mohawk,
    &vg_plugin_molebox,
    &vg_plugin_mopa,
    &vg_plugin_mp2agsc,
    &vg_plugin_mpq,
    &vg_plugin_mpq2,
    &vg_plugin_mtadiff,
    &vg_plugin_musyxsamp,
    &vg_plugin_musyxsamp2,
    &vg_plugin_mw2pack,
    &vg_plugin_mw2pack2,
    &vg_plugin_mw2pack3,
    &vg_plugin_mw2pack4,
    &vg_plugin_mw2proj,
    &vg_plugin_mw4vbd,
    &vg_plugin_mw4vbd2,
    &vg_plugin_nbstore,
    &vg_plugin_nca,
    &vg_plugin_nhpack,
    &vg_plugin_ninjadat,
    &vg_plugin_nrg,
    &vg_plugin_nsis,
    &vg_plugin_nsis2,
    &vg_plugin_nso,
    &vg_plugin_nso2,
    &vg_plugin_nwn2tex,
    &vg_plugin_nwn2trn,
    &vg_plugin_nwnbmu,
    &vg_plugin_nwnprem,
    &vg_plugin_opck,
    &vg_plugin_ozlb,
    &vg_plugin_ozlb2,
    &vg_plugin_ozlb3,
    &vg_plugin_p3dpng,
    &vg_plugin_p5ck,
    &vg_plugin_pdbembed,
    &vg_plugin_peappend,
    &vg_plugin_peappend2,
    &vg_plugin_peappend3,
    &vg_plugin_pecab,
    &vg_plugin_pecab2,
    &vg_plugin_peovl,
    &vg_plugin_peovl2,
    &vg_plugin_peovl3,
    &vg_plugin_pfpk,
    &vg_plugin_pfs0,
    &vg_plugin_pftw,
    &vg_plugin_pgr2pak,
    &vg_plugin_pgr2pak2,
    &vg_plugin_pikbun,
    &vg_plugin_ps3qrc,
    &vg_plugin_ps3qrc2,
    &vg_plugin_ps3rco,
    &vg_plugin_ps3rlz,
    &vg_plugin_ps3rlz2,
    &vg_plugin_psarc,
    &vg_plugin_pstrp,
    &vg_plugin_pvol,
    &vg_plugin_pvol2,
    &vg_plugin_qcow2,
    &vg_plugin_qtrcc,
    &vg_plugin_rar,
    &vg_plugin_rar2,
    &vg_plugin_rar3,
    &vg_plugin_rar4,
    &vg_plugin_rar5,
    &vg_plugin_rar6,
    &vg_plugin_rar7,
    &vg_plugin_rar8,
    &vg_plugin_rar9,
    &vg_plugin_rar10,
    &vg_plugin_rarc,
    &vg_plugin_razip,
    &vg_plugin_rbf,
    &vg_plugin_rcf,
    &vg_plugin_rctcss,
    &vg_plugin_re2adt,
    &vg_plugin_re2adt2,
    &vg_plugin_re2bin,
    &vg_plugin_re2bin2,
    &vg_plugin_re2bin3,
    &vg_plugin_re3sld,
    &vg_plugin_re3sld2,
    &vg_plugin_refpack,
    &vg_plugin_refpack2,
    &vg_plugin_refpack3,
    &vg_plugin_repak,
    &vg_plugin_retropak,
    &vg_plugin_retropak2,
    &vg_plugin_rez,
    &vg_plugin_rfa,
    &vg_plugin_rfa2,
    &vg_plugin_rfa3,
    &vg_plugin_rff,
    &vg_plugin_rnc,
    &vg_plugin_rnc2,
    &vg_plugin_rnc3,
    &vg_plugin_rnc4,
    &vg_plugin_rofs,
    &vg_plugin_rofs2,
    &vg_plugin_rofs3,
    &vg_plugin_rolbig,
    &vg_plugin_rolbig2,
    &vg_plugin_romfs,
    &vg_plugin_roviolua,
    &vg_plugin_rsdk3,
    &vg_plugin_rsdk4,
    &vg_plugin_rsdogg,
    &vg_plugin_rtpatch,
    &vg_plugin_rvz,
    &vg_plugin_rzip,
    &vg_plugin_sampsaa,
    &vg_plugin_sap,
    &vg_plugin_sarc,
    &vg_plugin_sawyer,
    &vg_plugin_sc3bld,
    &vg_plugin_sc3pak,
    &vg_plugin_scivol,
    &vg_plugin_scuas,
    &vg_plugin_sdpa,
    &vg_plugin_sevenzip,
    &vg_plugin_sevenzip2,
    &vg_plugin_sevenzip3,
    &vg_plugin_sevenzip4,
    &vg_plugin_sevenzip5,
    &vg_plugin_sevenzip6,
    &vg_plugin_sga,
    &vg_plugin_sh1arc,
    &vg_plugin_sh3arc,
    &vg_plugin_sh4arc,
    &vg_plugin_sh4bin,
    &vg_plugin_shimsdb,
    &vg_plugin_sovl,
    &vg_plugin_squashfs,
    &vg_plugin_starkit,
    &vg_plugin_stuffit,
    &vg_plugin_szdd,
    &vg_plugin_t17dir,
    &vg_plugin_t3csc,
    &vg_plugin_tar,
    &vg_plugin_tentonspak,
    &vg_plugin_tpf,
    &vg_plugin_ttdcat,
    &vg_plugin_tvpk,
    &vg_plugin_ubidatstream,
    &vg_plugin_ubihx,
    &vg_plugin_ubilayers,
    &vg_plugin_ubilayers2,
    &vg_plugin_ubimap,
    &vg_plugin_ubimap2,
    &vg_plugin_ubistream,
    &vg_plugin_ubistream2,
    &vg_plugin_ue4pkg,
    &vg_plugin_uechunk,
    &vg_plugin_uechunk2,
    &vg_plugin_uechunk3,
    &vg_plugin_uechunk4,
    &vg_plugin_uechunk5,
    &vg_plugin_uepak,
    &vg_plugin_uepak2,
    &vg_plugin_uepak3,
    &vg_plugin_uepak4,
    &vg_plugin_uepak5,
    &vg_plugin_uepak6,
    &vg_plugin_uepak7,
    &vg_plugin_uesound,
    &vg_plugin_ufospk,
    &vg_plugin_ufospk2,
    &vg_plugin_unityclip,
    &vg_plugin_unityfs,
    &vg_plugin_unityfs2,
    &vg_plugin_unityfs3,
    &vg_plugin_unityres,
    &vg_plugin_unityress,
    &vg_plugin_unityress2,
    &vg_plugin_unitysf,
    &vg_plugin_unityweb,
    &vg_plugin_unityweb2,
    &vg_plugin_upkg,
    &vg_plugin_upkg2,
    &vg_plugin_upkg3,
    &vg_plugin_upkg4,
    &vg_plugin_upkg5,
    &vg_plugin_uwstr,
    &vg_plugin_vagwad,
    &vg_plugin_vfs4a,
    &vg_plugin_vfs4a2,
    &vg_plugin_vfs4a3,
    &vg_plugin_vfs4a4,
    &vg_plugin_vgdelta,
    &vg_plugin_vise,
    &vg_plugin_vise2,
    &vg_plugin_wad,
    &vg_plugin_wad2,
    &vg_plugin_wavseq,
    &vg_plugin_wbfs,
    &vg_plugin_wiipart,
    &vg_plugin_wim,
    &vg_plugin_winhelp,
    &vg_plugin_winhelp2,
    &vg_plugin_winhelp3,
    &vg_plugin_winhelp4,
    &vg_plugin_winhelp5,
    &vg_plugin_wise,
    &vg_plugin_wise2,
    &vg_plugin_wise3,
    &vg_plugin_wise4,
    &vg_plugin_wise5,
    &vg_plugin_wocmp,
    &vg_plugin_wogbin,
    &vg_plugin_wolfaud,
    &vg_plugin_wolfvga,
    &vg_plugin_wolfvswap,
    &vg_plugin_wowad,
    &vg_plugin_wwbank,
    &vg_plugin_xar,
    &vg_plugin_xcompck,
    &vg_plugin_xcompress,
    &vg_plugin_xcompress2,
    &vg_plugin_xdvdfs,
    &vg_plugin_xrdb,
    &vg_plugin_xrdb2,
    &vg_plugin_xrdb3,
    &vg_plugin_xwb,
    &vg_plugin_xz,
    &vg_plugin_xz2,
    &vg_plugin_xz3,
    &vg_plugin_xz4,
    &vg_plugin_xzwrap,
    &vg_plugin_yay0,
    &vg_plugin_yay02,
    &vg_plugin_yay03,
    &vg_plugin_yaz0,
    &vg_plugin_yaz02,
    &vg_plugin_yaz03,
    &vg_plugin_zbdarc,
    &vg_plugin_zbdgw,
    &vg_plugin_zbdsnd,
    &vg_plugin_zbdtex,
    &vg_plugin_zeuspak,
    &vg_plugin_zfs,
    &vg_plugin_zfs2,
    &vg_plugin_zfs3,
    &vg_plugin_zip,
    &vg_plugin_zip2,
    &vg_plugin_zip3,
    &vg_plugin_zip4,
    &vg_plugin_zip5,
    &vg_plugin_zip6,
    &vg_plugin_zip7,
    &vg_plugin_zip8,
    &vg_plugin_zip9,
    &vg_plugin_zip10,
    &vg_plugin_zip11,
    &vg_plugin_zip12,
    &vg_plugin_zip13,
    &vg_plugin_zip14,   /* (arc-zipgame) */
    &vg_plugin_ziploc,
    &vg_plugin_ziploc2,
    &vg_plugin_zipseq,
    &vg_plugin_zlibwrap,
    &vg_plugin_zlibwrap2,
    &vg_plugin_zlibwrap3,
    &vg_plugin_zstd,
    &vg_plugin_zstd2,
    &vg_plugin_zstd3,
    &vg_plugin_zstddict,
    &vg_plugin_zstddict2,
    &vg_plugin_zstddict3,
    &vg_plugin_zstwrap,
    NULL
};

const vg_plugin *vg_plugin_find(const char *name, uint32_t version)
{
    for (const vg_plugin *const *p = vg_plugins; *p; ++p)
        if ((*p)->version == version && strcmp((*p)->name, name) == 0) return *p;
    return NULL;
}
