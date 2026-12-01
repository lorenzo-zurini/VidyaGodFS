# lz4 r131, vendored

`lz4.c`, `lz4.h`, `lz4hc.c`, `lz4hc.h`, `lz4frame.c`, `lz4frame.h`, `lz4frame_static.h`, `xxhash.c`, `xxhash.h` and
`LICENSE` are lz4's `lib/` at the release tag `r131` (https://github.com/lz4/lz4, June 2015), unchanged (BSD 2-clause,
`LICENSE`).

The BSA plugin (src/plugins/bsa.c) makes Skyrim Special Edition's LZ4 frames again with this version's
`LZ4F_compressFrame` at level 16 (its hash chain with 32768 attempts). It is the version Bethesda's tools used: every
frame of Skyrim SE's 2016 archives comes out of it bit for bit, while lz4 1.7.x misses some (its second match search
starts one byte earlier, `ip + 0` where r131 has `ip + 1`), and later versions parse differently again. So this exact
version is part of what version 1 of that plugin is: never update these files in place.

`vg_*.c` compile each file under the names `lz4r131_names.h` gives every symbol it defines (`vglz131_` before each), so
this lz4 links beside another one (the system's liblz4, which the tests use).
