# liblzma 5.4.5 (XZ Utils), vendored: the LZMA2 encoder and decoder

The `.c` and `.h` files here are liblzma's, from XZ Utils 5.4.5 (1 November 2023), unchanged, at their places under
`src/liblzma/` (`api/`, `common/`, `check/`, `lz/`, `lzma/`, `rangecoder/`, and the headers only of `simple/` and `delta/`,
which `filter_encoder.c` and `filter_decoder.c` include), and the `tuklib/` headers from `src/common/`. Taken from Ubuntu's
`xz-utils_5.6.1+really5.4.5.orig.tar.xz` (upstream 5.4.5's tarball repacked; it is not 5.6.0/5.6.1) in the library (SHA-256
da9dec6c12cf2ecf269c31ab65b5de18e8e52b96f35d5bcd08c12b43e6878803). liblzma is in the public domain (`COPYING`).

Only what raw LZMA2 needs is built (22 files: `lzma_raw_encoder`, `lzma_raw_decoder`, `lzma_lzma_preset`, `lzma_code`,
`lzma_end`), with `config.h` here in place of the one configure writes: no threads, no filter but LZMA1/LZMA2, every match
finder. The XZ plugin (src/plugins/xz.c) makes .xz blocks' LZMA2 data again with it at xz's presets: 84 of the library's
85 .xz files come out of 5.4.5 bit for bit (as they do out of 5.8.4: the encoder has not changed between them). It is part
of what version 1 of that plugin is: never update these files in place.

`vg_*.c` compile each file under the names `xz545_names.h` gives every symbol it defines (`vgxz545_` before each), so it
links beside the system's liblzma (the tests' and the application's).
