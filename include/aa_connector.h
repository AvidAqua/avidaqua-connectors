// SPDX-License-Identifier: Apache-2.0
#ifndef AA_CONNECTOR_H
#define AA_CONNECTOR_H

#include <stdbool.h>
#include <stddef.h>

// One poll of a local controller. Only the host opens a connection.
typedef struct aa_poll aa_poll;
typedef bool (*aa_connector)(aa_poll *poll);

// The lab supplies the entry point name so the compiler checks both sides.
#ifdef AA_DRIVER
bool AA_DRIVER(aa_poll *poll);
#endif

typedef enum {
    AA_TEMP_C,
    AA_PH,
    AA_ORP_MV,
    AA_SALINITY_PPT,
    AA_SALINITY_PSU,
} aa_metric;
typedef enum { AA_UNAVAILABLE, AA_VALID } aa_status;

typedef struct {
    char id[32];       // Stable channel ID, not its display name.
    char name[32];     // Printable UTF-8 display label.
    aa_metric metric;  // Includes the unit. Never infer it from the magnitude.
    aa_status status;
    double value;      // Meaningful only for AA_VALID.
} aa_reading;

enum { AA_MAX_READINGS = 32, AA_MAX_REQUESTS = 128, AA_MAX_REPLY = 512 };

typedef struct {
    char device_id[40];  // Stable hardware identity, not an IP address.
    size_t count;
    aa_reading readings[AA_MAX_READINGS];
} aa_snapshot;

// Supply the part after "GET ": up to 95 uppercase letters, digits, spaces,
// dots, underscores or brackets, starting with a letter. Consume the UTF-8
// reply before the next get. Return false on NULL or ambiguous data.
const char *aa_get(aa_poll *poll, const char *query);
// Identify once. Device and channel IDs allow letters, digits, dot, dash
// and underscore. All strings must fit their fields including the final NUL.
bool aa_identify(aa_poll *poll, const char *device_id);
// One entry per stable channel. Use printable UTF-8 names (no control chars).
// A failed call invalidates the poll; use AA_UNAVAILABLE only for a known
// missing reading.
bool aa_add(aa_poll *poll, const char *id, const char *name,
            aa_metric metric, aa_status status, double value);

// Host API. Write one request and read one complete UTF-8 reply (without
// line endings; hosts transcode device encodings such as CP1252 to UTF-8).
// Return its byte count, or zero on failure. Never truncate.
typedef size_t (*aa_exchange)(void *context, const char *request,
                              char *reply, size_t capacity);

// Use caller-owned storage. A failed poll always clears the entire output.
// If error is non-NULL, sets *error to a static reason on failure or NULL on
// success.
bool aa_collect(aa_connector connector, aa_exchange exchange,
                void *context, aa_snapshot *out, const char **error);

#endif
