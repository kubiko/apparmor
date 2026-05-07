/*
 * Copyright (c) 2024 Canonical Ltd.
 *
 * Cache for pre-parsed include file rules. When enabled via
 * SNAPD_AA_INCLUDE_CACHE environment variable (pointing to a cache directory),
 * parsed rules from include files are cached on disk. Subsequent compilations
 * that include the same file (same content) can skip lexing/parsing and
 * directly inject the cached rules.
 */

#ifndef PARSER_INCLUDE_CACHE_H
#define PARSER_INCLUDE_CACHE_H

#include "parser.h"
#include "profile.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Initialize the include cache. Returns 1 if caching is enabled, 0 otherwise.
 * Reads SNAPD_AA_INCLUDE_CACHE env var for cache directory path. */
int include_cache_init(void);

/* Check if cached entries exist for the given include file path.
 * If found, deserializes entries and adds them to the profile.
 * Returns 1 if cache hit (entries injected), 0 if cache miss. */
int include_cache_lookup(const char *include_path, Profile *prof);

/* Store the parsed entries from an include file into the cache.
 * entries_head: first entry from the include (head of linked list)
 * entries_tail: last entry before the include (entries stop here)
 * include_path: the resolved path to the include file */
int include_cache_store(const char *include_path,
			struct cod_entry *entries_head,
			struct cod_entry *entries_tail);

/* Returns 1 if include caching is enabled */
int include_cache_enabled(void);

/* Push/pop include cache markers - tracks which entries come from which include */
void include_cache_push(const char *include_path);
void include_cache_pop(void);

#ifdef __cplusplus
}
#endif

#endif /* PARSER_INCLUDE_CACHE_H */
