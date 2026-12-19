// SPDX-License-Identifier: Apache-2.0
#include "aa_connector.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    const char *reply;
    size_t size;
    size_t calls;
} link;

static size_t exchange(void *ctx, const char *request, char *reply, size_t capacity)
{
    link *test = ctx;
    ++test->calls;
    assert(!strcmp(request, "GET SENSOR[1] ACTVALUE"));
    if (test->size <= capacity) memcpy(reply, test->reply, test->size);
    return test->size;
}

static bool sample(aa_poll *p)
{
    return aa_get(p, "SENSOR[1] ACTVALUE") && aa_identify(p, "Tank-1") &&
           aa_add(p, "p1", "Water", AA_PH, AA_VALID, 8.2);
}

// Simulate buggy drivers which ignore failures and try to commit a partial poll.
static bool invalid(aa_poll *p)
{
    const char *scenario = aa_get(p, "SENSOR[1] ACTVALUE");
    if (!scenario) return true;
    if (strcmp(scenario, "no-serial")) aa_identify(p, "A1");
    if (!strcmp(scenario, "empty")) return true;
    aa_add(p, "p1", "Water", AA_PH, AA_VALID, 8.2);

    if (!strcmp(scenario, "duplicate")) aa_add(p, "p1", "Other", AA_TEMP_C, AA_VALID, 25);
    if (!strcmp(scenario, "identity")) aa_identify(p, "A2");
    if (!strcmp(scenario, "delimiter")) aa_add(p, "a:b", "pH", AA_PH, AA_VALID, 8);
    if (!strcmp(scenario, "overflow")) aa_add(p, "p2", "01234567890123456789012345678901", AA_PH, AA_VALID, 8);
    if (!strcmp(scenario, "nan")) aa_add(p, "x", "x", AA_PH, AA_VALID, NAN);
    if (!strcmp(scenario, "infinity")) aa_add(p, "x", "x", AA_ORP_MV, AA_VALID, INFINITY);
    if (!strcmp(scenario, "range")) aa_add(p, "x", "x", AA_TEMP_C, AA_VALID, 79);
    if (!strcmp(scenario, "units")) aa_add(p, "x", "x", (aa_metric)99, AA_UNAVAILABLE, 0);
    if (!strcmp(scenario, "status")) aa_add(p, "x", "x", AA_SALINITY_PPT, (aa_status)99, 30);
    if (!strcmp(scenario, "inject")) aa_get(p, "X\r\nSET Y");
    return true;
}

static bool full(aa_poll *p)
{
    if (!aa_identify(p, "board_1")) return false;
    for (int i = 0; i < AA_MAX_REQUESTS; ++i) {
        if (!aa_get(p, "SENSOR[1] ACTVALUE")) return false;
    }
    for (int i = 0; i < AA_MAX_READINGS; ++i) {
        char id[16];
        snprintf(id, sizeof id, "id%d", i);
        if (!aa_add(p, id, "Water", AA_PH, AA_UNAVAILABLE, 42)) return false;
    }
    return true;
}

static bool too_many(aa_poll *p)
{
    assert(full(p));
    aa_add(p, "extra", "Water", AA_PH, AA_VALID, 8.2);
    return true;
}

static bool over_budget(aa_poll *p)
{
    assert(full(p));
    aa_get(p, "SENSOR[1] ACTVALUE");
    return true;
}

int main(void)
{
    aa_snapshot out;
    const char *cases[] = {"no-serial", "empty", "duplicate", "identity", "delimiter",
                           "overflow", "nan", "infinity", "range", "units", "status", "inject"};
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        link test = {cases[i], strlen(cases[i]), 0};
        assert(!aa_collect(invalid, exchange, &test, &out));
        assert(test.calls == 1 && !out.device_id[0] && !out.count && !out.readings[0].id[0]);
    }

    char line[AA_MAX_REPLY];
    memset(line, 'x', sizeof line);
    link test = {line, sizeof line, 0};
    assert(aa_collect(full, exchange, &test, &out));
    assert(test.calls == AA_MAX_REQUESTS && out.count == AA_MAX_READINGS);
    assert(out.readings[0].status == AA_UNAVAILABLE && out.readings[0].value == 0);
    assert(!aa_collect(too_many, exchange, &test, &out));
    assert(!aa_collect(over_budget, exchange, &test, &out));
    assert(test.calls == 3 * AA_MAX_REQUESTS);

    test.size = AA_MAX_REPLY + 1;
    assert(!aa_collect(sample, exchange, &test, &out));
    test.size = 0;
    assert(!aa_collect(sample, exchange, &test, &out));
    test.size = 3;
    line[1] = '\0';
    assert(!aa_collect(sample, exchange, &test, &out));
    line[1] = '\n';
    assert(!aa_collect(sample, exchange, &test, &out));
    line[1] = 'x';
    assert(aa_collect(sample, exchange, &test, &out) && out.count == 1);
    puts("Poll contract passed");
}
