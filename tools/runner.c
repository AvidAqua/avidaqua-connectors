// SPDX-License-Identifier: Apache-2.0
// One poll per process. Only the desktop host speaks to the socket.
#include "aa_connector.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

static size_t exchange(void *context, const char *request, char *reply, size_t capacity)
{
    (void)context;
    puts(request);
    fflush(stdout);
    char line[AA_MAX_REPLY + 2];
    if (!fgets(line, sizeof line, stdin)) return 0;
    size_t n = strcspn(line, "\n");
    if (line[n] != '\n' || n > capacity) return 0;
    memcpy(reply, line, n);
    return n;
}

int main(void)
{
    alarm(35);  // Bound a stuck parser even during offline replay.
    static const char *const units[] = {
        [AA_TEMP_C] = "temp_c", [AA_PH] = "ph", [AA_ORP_MV] = "orp_mv",
        [AA_SALINITY_PPT] = "salinity_ppt", [AA_SALINITY_PSU] = "salinity_psu"
    };
    aa_snapshot out;
    const char *error = NULL;
    if (!aa_collect(AA_DRIVER, exchange, NULL, &out, &error)) {
        printf("REJECT\t%s\n", error ? error : "poll rejected");
        return 0;
    }
    printf("OK\t%s\n", out.device_id);
    for (size_t i = 0; i < out.count; ++i) {
        const aa_reading *r = &out.readings[i];
        printf("%s\t%s\t%s\t", r->id, r->name, units[r->metric]);
        if (r->status == AA_VALID) printf("%.17g\n", r->value);
        else puts("-");
    }
    return 0;
}
