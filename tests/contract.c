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

static bool utf8_and_psu(aa_poll *p)
{
    const char *label = aa_get(p, "SENSOR[1] ACTVALUE");
    return label && aa_identify(p, "Tank-1") &&
           aa_add(p, "t1", label, AA_TEMP_C, AA_VALID, 25.0) &&
           aa_add(p, "s1", "Salinit\xC3\xA4t", AA_SALINITY_PSU, AA_VALID, 35.0);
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
    if (!strcmp(scenario, "psu_range")) aa_add(p, "x", "x", AA_SALINITY_PSU, AA_VALID, 61);
    if (!strcmp(scenario, "units")) aa_add(p, "x", "x", (aa_metric)99, AA_UNAVAILABLE, 0);
    if (!strcmp(scenario, "status")) aa_add(p, "x", "x", AA_SALINITY_PPT, (aa_status)99, 30);
    if (!strcmp(scenario, "bad_name")) aa_add(p, "x", "S\xFC\xDF", AA_PH, AA_VALID, 8);
    if (!strcmp(scenario, "c1_name")) aa_add(p, "x", "a\xC2\x80""b", AA_PH, AA_VALID, 8);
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
    const char *err = NULL;
    const char *cases[] = {"no-serial", "empty", "duplicate", "identity", "delimiter",
                           "overflow", "nan", "infinity", "range", "psu_range",
                           "units", "status", "bad_name", "c1_name", "inject"};
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        link test = {cases[i], strlen(cases[i]), 0};
        err = NULL;
        assert(!aa_collect(invalid, exchange, &test, &out, &err));
        assert(err && *err);
        assert(test.calls == 1 && !out.device_id[0] && !out.count && !out.readings[0].id[0]);
    }

    char line[AA_MAX_REPLY];
    memset(line, 'x', sizeof line);
    link test = {line, sizeof line, 0};
    assert(aa_collect(full, exchange, &test, &out, &err) && !err);
    assert(test.calls == AA_MAX_REQUESTS && out.count == AA_MAX_READINGS);
    assert(out.readings[0].status == AA_UNAVAILABLE && out.readings[0].value == 0);
    assert(!aa_collect(too_many, exchange, &test, &out, &err) &&
           err && strstr(err, "reading limit"));
    assert(!aa_collect(over_budget, exchange, &test, &out, &err) &&
           err && strstr(err, "request limit"));
    assert(test.calls == 3 * AA_MAX_REQUESTS);

    test.size = AA_MAX_REPLY + 1;
    assert(!aa_collect(sample, exchange, &test, &out, &err) && err);
    test.size = 0;
    assert(!aa_collect(sample, exchange, &test, &out, &err) && err);

    const char *bad_replies[] = {
        "a\0b", "a\nb", "a\tb", "a\x7F""b",
        "S\xFC\xDF",         // raw CP1252, not UTF-8
        "a\xC2\x80""b",      // C1 control U+0080
        "a\xC2\x9F""b",      // C1 control U+009F
        "\xC0\xAF",          // overlong '/'
        "\xE0\x80\xAF",      // overlong 3-byte
        "\xED\xA0\x80",      // UTF-16 surrogate
        "\xF4\x90\x80\x80",  // above U+10FFFF
        "\xC3",              // truncated UTF-8
    };
    size_t bad_lens[] = {3, 3, 3, 3, 3, 4, 4, 2, 3, 3, 4, 1};
    for (size_t i = 0; i < sizeof bad_replies / sizeof *bad_replies; ++i) {
        link bad = {bad_replies[i], bad_lens[i], 0};
        err = NULL;
        assert(!aa_collect(sample, exchange, &bad, &out, &err));
        assert(err && strstr(err, "UTF-8"));
    }

    const char *german = "S\xC3\xBC\xC3\x9F""wasser 25\xC2\xB0""C";
    link utf8 = {german, strlen(german), 0};
    assert(aa_collect(utf8_and_psu, exchange, &utf8, &out, &err) && !err);
    assert(out.count == 2 && !strcmp(out.readings[0].name, german));
    assert(out.readings[1].metric == AA_SALINITY_PSU && out.readings[1].value == 35.0);

    test.size = 3;
    line[1] = 'x';
    assert(aa_collect(sample, exchange, &test, &out, NULL) && out.count == 1);
    puts("Poll contract passed");
}
