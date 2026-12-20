// SPDX-License-Identifier: Apache-2.0
// Fictional controller. Each GET returns one line, e.g. "24.5" or "OFF".
#include "aa_connector.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

static bool sensor(aa_poll *poll, const char *query, const char *id,
                   const char *name, aa_metric metric)
{
    const char *s = aa_get(poll, query);
    if (!s) return false;
    if (!strcmp(s, "OFF")) return aa_add(poll, id, name, metric, AA_UNAVAILABLE, 0);
    const char *digits = (s[0] == '+' || s[0] == '-') ? s + 1 : s;
    if (!*digits || digits[strspn(digits, "0123456789.")]) return false;
    char *end;
    errno = 0;
    double value = strtod(s, &end);
    return !errno && end != s && !*end && aa_add(poll, id, name, metric, AA_VALID, value);
}

bool aa_example(aa_poll *poll)
{
    return aa_identify(poll, aa_get(poll, "SERIAL")) &&
           sensor(poll, "TEMP", "t1", "Water", AA_TEMP_C) &&
           sensor(poll, "PH", "p1", "pH", AA_PH);
}
