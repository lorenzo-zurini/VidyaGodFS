/* bz_internal_error for the vendored bzip2 1.0.8 (built with BZ_NO_STDIO, which leaves it to its user): an internal
 * consistency check of bzip2's that fails. It never fires on any input (bzip2's checks of input are error returns, not
 * these); when it does, the plugin's own comparison of what bzip2 made with what it should have made refuses the result,
 * so it only returns. */
#include "bz108_names.h"
#include "bzlib.h"
void bz_internal_error(int errcode) { (void)errcode; }
