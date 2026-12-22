/* test_re2adt.c - placeholder, filled below */
#include "re2lz.h"
#include "ppc.h"
int main(int argc, char **argv)
{
    for (int i = 1; i < argc; ++i) {
        size_t L = strlen(argv[i]);
        P = vg_plugin_find(L > 4 && strcmp(argv[i] + L - 4, ".adt") == 0 ? "RE2ADT" : "RE2BIN", L > 4 && strcmp(argv[i] + L - 4, ".adt") == 0 ? 1 : 2);
        real_file(argv[i], NULL);
    }
    return PTEST_DONE();
}
