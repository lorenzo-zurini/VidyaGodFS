# pklib (StormLib), vendored

`implode.c`, `explode.c` and `pklib.h` are the `src/pklib` folder of StormLib (https://github.com/ladislav-zezula/StormLib,
commit d60b7e6d of November 2026), Ladislav Zezula's reimplementation of the PKWARE Data Compression Library's implode
and explode, unchanged (MIT, `LICENSE`).

The ARXPAK plugin (Arx Fatalis' .pak) and the MPQ plugin (Blizzard's archives) make PKWARE-imploded data again with
this `implode`: it decides as PKWARE's DCL does, so the archives' imploded files come out of it bit for bit, apart from
the last few bytes of some streams (the DCL's output buffer was not cleared: the bits after the end marker are whatever
it held), which the plugins keep in their records. So this exact version is part of what version 1 of those plugins
is: never update these files in place.

`vg_implode.c` and `vg_explode.c` compile each file under the names `pklib_names.h` gives every symbol it defines
(`vgpk_` before each).
