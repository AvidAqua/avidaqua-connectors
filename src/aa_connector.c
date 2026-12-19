// SPDX-License-Identifier: Apache-2.0
#include "aa_connector.h"

#include <string.h>

struct aa_poll {
    aa_exchange exchange;
    void *context;
    aa_snapshot *out;
    size_t requests;
    char reply[AA_MAX_REPLY + 1];
};

// Latch errors even if a connector ignores an API return value.
static bool fail(aa_poll *poll)
{
    poll->exchange = NULL;
    return false;
}

static bool identifier(const char *s, size_t capacity)
{
    static const char chars[] =
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._-";
    return s && *s && strlen(s) < capacity && s[strspn(s, chars)] == '\0';
}

const char *aa_get(aa_poll *poll, const char *query)
{
    static const char chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_[] .";
    char request[100] = "GET ";
    if (!poll->exchange || poll->requests >= AA_MAX_REQUESTS ||
        !query || query[0] < 'A' || query[0] > 'Z' ||
        strlen(query) >= sizeof request - 4 || query[strspn(query, chars)]) {
        fail(poll);
        return NULL;
    }
    ++poll->requests;
    strcpy(request + 4, query);
    size_t n = poll->exchange(poll->context, request, poll->reply, AA_MAX_REPLY);
    if (!n || n > AA_MAX_REPLY) {
        fail(poll);
        return NULL;
    }
    for (size_t i = 0; i < n; ++i) {
        if (poll->reply[i] < ' ' || poll->reply[i] > '~') {
            fail(poll);
            return NULL;
        }
    }
    poll->reply[n] = '\0';
    return poll->reply;
}

bool aa_identify(aa_poll *poll, const char *device_id)
{
    aa_snapshot *out = poll->out;
    if (!poll->exchange || out->device_id[0] ||
        !identifier(device_id, sizeof out->device_id)) return fail(poll);
    strcpy(out->device_id, device_id);
    return true;
}

static bool in_range(aa_metric metric, double v)
{
    switch (metric) {
    case AA_TEMP_C:       return v >= 0 && v <= 45;
    case AA_PH:           return v >= 0 && v <= 14;
    case AA_ORP_MV:       return v >= -1000 && v <= 1000;
    case AA_SALINITY_PPT: return v >= 0 && v <= 60;
    }
    return false;
}

bool aa_add(aa_poll *poll, const char *id, const char *name,
            aa_metric metric, aa_status status, double value)
{
    aa_snapshot *out = poll->out;
    if (!poll->exchange || out->count >= AA_MAX_READINGS) return fail(poll);
    aa_reading *row = &out->readings[out->count];
    if (status == AA_UNAVAILABLE) value = 0;
    else if (status != AA_VALID) return fail(poll);
    if (!identifier(id, sizeof row->id) || !name || !*name ||
        strlen(name) >= sizeof row->name || !in_range(metric, value)) return fail(poll);
    for (const char *s = name; *s; ++s) {
        if (*s < ' ' || *s > '~') return fail(poll);
    }
    for (size_t i = 0; i < out->count; ++i) {
        if (!strcmp(id, out->readings[i].id)) return fail(poll);
    }
    strcpy(row->id, id);
    strcpy(row->name, name);
    row->metric = metric;
    row->status = status;
    row->value = value;
    ++out->count;
    return true;
}

bool aa_collect(aa_connector connector, aa_exchange exchange,
                void *context, aa_snapshot *out)
{
    if (!out) return false;
    memset(out, 0, sizeof *out);
    aa_poll poll = {.exchange = exchange, .context = context, .out = out};
    if (connector && exchange && connector(&poll) && poll.exchange &&
        poll.requests && out->device_id[0] && out->count) return true;
    memset(out, 0, sizeof *out);
    return false;
}
