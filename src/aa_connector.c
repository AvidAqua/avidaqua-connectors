// SPDX-License-Identifier: Apache-2.0
#include "aa_connector.h"

#include <stdint.h>
#include <string.h>

struct aa_poll {
    aa_exchange exchange;
    void *context;
    aa_snapshot *out;
    size_t requests;
    const char *error;
    char reply[AA_MAX_REPLY + 1];
};

// Latch the first error even if a connector ignores an API return value.
static bool fail(aa_poll *poll, const char *reason)
{
    poll->exchange = NULL;
    if (!poll->error) poll->error = reason;
    return false;
}

static bool identifier(const char *s, size_t capacity)
{
    static const char chars[] =
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._-";
    return s && *s && strlen(s) < capacity && s[strspn(s, chars)] == '\0';
}

// Validate printable UTF-8: reject C0 controls, DEL, C1 controls (U+0080..U+009F),
// overlong encodings, UTF-16 surrogates, and code points above U+10FFFF.
static bool printable_utf8(const char *s, size_t n)
{
    const unsigned char *p = (const unsigned char *)s;
    for (size_t i = 0; i < n;) {
        unsigned char c = p[i];
        if (c < 0x80) {
            if (c < 0x20 || c == 0x7F) return false;
            ++i;
            continue;
        }
        uint32_t cp;
        size_t len;
        if (c >= 0xC2 && c <= 0xDF) {
            cp = c & 0x1Fu;
            len = 2;
        } else if (c >= 0xE0 && c <= 0xEF) {
            cp = c & 0x0Fu;
            len = 3;
        } else if (c >= 0xF0 && c <= 0xF4) {
            cp = c & 0x07u;
            len = 4;
        } else {
            return false;
        }
        if (i + len > n) return false;
        for (size_t k = 1; k < len; ++k) {
            if ((p[i + k] & 0xC0u) != 0x80u) return false;
            cp = (cp << 6) | (p[i + k] & 0x3Fu);
        }
        if ((len == 2 && cp < 0xA0u) || (len == 3 && cp < 0x800u) ||
            (len == 4 && (cp < 0x10000u || cp > 0x10FFFFu)) ||
            (cp >= 0xD800u && cp <= 0xDFFFu)) {
            return false;
        }
        i += len;
    }
    return true;
}

const char *aa_get(aa_poll *poll, const char *query)
{
    static const char chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_[] .";
    char request[100] = "GET ";
    if (!poll->exchange) return NULL;
    if (poll->requests >= AA_MAX_REQUESTS) {
        fail(poll, "aa_get: request limit exceeded");
        return NULL;
    }
    if (!query || query[0] < 'A' || query[0] > 'Z' ||
        strlen(query) >= sizeof request - 4 || query[strspn(query, chars)]) {
        fail(poll, "aa_get: invalid query");
        return NULL;
    }
    ++poll->requests;
    strcpy(request + 4, query);
    size_t n = poll->exchange(poll->context, request, poll->reply, AA_MAX_REPLY);
    if (!n || n > AA_MAX_REPLY) {
        fail(poll, "aa_get: empty or oversized reply");
        return NULL;
    }
    if (!printable_utf8(poll->reply, n)) {
        fail(poll, "aa_get: invalid UTF-8 or control character in reply");
        return NULL;
    }
    poll->reply[n] = '\0';
    return poll->reply;
}

bool aa_identify(aa_poll *poll, const char *device_id)
{
    aa_snapshot *out = poll->out;
    if (!poll->exchange) return false;
    if (out->device_id[0]) return fail(poll, "aa_identify: already identified");
    if (!identifier(device_id, sizeof out->device_id)) {
        return fail(poll, "aa_identify: invalid device_id");
    }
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
    case AA_SALINITY_PSU: return v >= 0 && v <= 60;
    }
    return false;
}

bool aa_add(aa_poll *poll, const char *id, const char *name,
            aa_metric metric, aa_status status, double value)
{
    aa_snapshot *out = poll->out;
    if (!poll->exchange) return false;
    if (out->count >= AA_MAX_READINGS) return fail(poll, "aa_add: reading limit exceeded");
    aa_reading *row = &out->readings[out->count];
    if (status == AA_UNAVAILABLE) value = 0;
    else if (status != AA_VALID) return fail(poll, "aa_add: invalid status");
    if (!identifier(id, sizeof row->id)) return fail(poll, "aa_add: invalid channel id");
    if (!name || !*name || strlen(name) >= sizeof row->name ||
        !printable_utf8(name, strlen(name))) {
        return fail(poll, "aa_add: invalid name");
    }
    if (!in_range(metric, value)) return fail(poll, "aa_add: metric or value out of range");
    for (size_t i = 0; i < out->count; ++i) {
        if (!strcmp(id, out->readings[i].id)) return fail(poll, "aa_add: duplicate channel id");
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
                void *context, aa_snapshot *out, const char **error)
{
    if (error) *error = NULL;
    if (!out) {
        if (error) *error = "aa_collect: NULL output";
        return false;
    }
    memset(out, 0, sizeof *out);
    if (!connector || !exchange) {
        if (error) *error = "aa_collect: missing connector or exchange";
        return false;
    }
    aa_poll poll = {.exchange = exchange, .context = context, .out = out};
    bool ok = connector(&poll);
    const char *reason = poll.error;
    if (!reason) {
        if (!ok) reason = "connector returned false";
        else if (!poll.requests) reason = "connector made no requests";
        else if (!out->device_id[0]) reason = "missing aa_identify";
        else if (!out->count) reason = "no readings added";
    }
    if (!reason) return true;
    memset(out, 0, sizeof *out);
    if (error) *error = reason;
    return false;
}
