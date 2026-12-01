# lz4 1.9.4, vendored

`lz4.c`, `lz4.h`, `lz4hc.c`, `lz4hc.h` and `LICENSE` are lz4's `lib/` at the release tag `v1.9.4`
(https://github.com/lz4/lz4, August 2022), unchanged (BSD 2-clause, `LICENSE`).

The Unity plugin (src/plugins/unity.c) makes the LZ4HC blocks of Unity's UnityFS bundles again with this version's
`LZ4_compress_HC_extStateHC` at level 12 (`LZ4HC_CLEVEL_MAX`, the optimal parser): every block of the library's
bundles made by Unity 2019.4, 2020.3 and 2022.3 comes out of it bit for bit, while lz4 r131 and 1.7.3 make none of
them and the system's lz4 1.11 misses those of 2022.3. So this exact version is part of what version 1 of that plugin
is: never update these files in place.

`vg_lz4.c` and `vg_lz4hc.c` compile each file under the names `lz4v194_names.h` gives every symbol it defines
(`vglz194_` before each), so this lz4 links beside the others (lz4 r131, the system's liblz4).
