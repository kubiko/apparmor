/*
 * Copyright (c) 2024 Canonical Ltd.
 *
 * Implementation of the pre-parsed include file cache.
 * Caches cod_entry lists from include files in a binary format on disk.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <errno.h>
#include <stdint.h>

#include "parser_include_cache.h"
#include "parser.h"
#include "profile.h"

/* Cache file format:
 * Header: [MAGIC(4)] [VERSION(4)] [ENTRY_COUNT(4)]
 * Per entry: [PRIORITY(4)] [PERMS(4)] [AUDIT(4)] [RULE_MODE(4)]
 *            [FLAGS(4)] [NAME_LEN(4)] [NAME...] [LINK_LEN(4)] [LINK...]
 *            [NT_LEN(4)] [NT...]
 */

#define CACHE_MAGIC 0x41494343  /* "AICC" - AppArmor Include Cache */
#define CACHE_VERSION 1

static char *cache_dir = NULL;
static int cache_initialized = 0;
static int caching_enabled = 0;

/* Stack to track include boundaries for cache store */
#define MAX_INCLUDE_DEPTH 64
struct include_marker {
	char *path;
	struct cod_entry *entries_before;
};
static struct include_marker include_stack[MAX_INCLUDE_DEPTH];
static int include_stack_depth = 0;

int include_cache_enabled(void)
{
	if (!cache_initialized)
		include_cache_init();
	return caching_enabled;
}

int include_cache_init(void)
{
	const char *env;

	if (cache_initialized)
		return caching_enabled;

	cache_initialized = 1;
	env = getenv("SNAPD_AA_INCLUDE_CACHE");
	if (!env || env[0] == '\0') {
		caching_enabled = 0;
		return 0;
	}

	cache_dir = strdup(env);
	if (!cache_dir) {
		caching_enabled = 0;
		return 0;
	}

	/* Create cache directory if it doesn't exist */
	if (mkdir(cache_dir, 0700) < 0 && errno != EEXIST) {
		free(cache_dir);
		cache_dir = NULL;
		caching_enabled = 0;
		return 0;
	}

	caching_enabled = 1;
	return 1;
}

/* Compute FNV-1a 64-bit hash of a file's content and return hex string.
 * Returns malloc'd string or NULL on failure. */
static char *compute_file_hash(const char *path)
{
	FILE *f;
	uint64_t hash = 0xcbf29ce484222325ULL; /* FNV offset basis */
	unsigned char buf[4096];
	size_t n;
	char *hex;

	f = fopen(path, "r");
	if (!f)
		return NULL;

	while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
		for (size_t i = 0; i < n; i++) {
			hash ^= buf[i];
			hash *= 0x100000001b3ULL; /* FNV prime */
		}
	}
	fclose(f);

	hex = (char *)malloc(17);
	if (!hex)
		return NULL;

	snprintf(hex, 17, "%016llx", (unsigned long long)hash);
	return hex;
}

/* Build cache file path from include path hash */
static char *cache_path_for(const char *include_path)
{
	char *hash;
	char *path;

	hash = compute_file_hash(include_path);
	if (!hash)
		return NULL;

	if (asprintf(&path, "%s/%s.cache", cache_dir, hash) < 0) {
		free(hash);
		return NULL;
	}
	free(hash);
	return path;
}

/* Write a 4-byte little-endian uint32 */
static int write_u32(FILE *f, uint32_t val)
{
	return fwrite(&val, 4, 1, f) == 1 ? 0 : -1;
}

/* Read a 4-byte little-endian uint32 */
static int read_u32(FILE *f, uint32_t *val)
{
	return fread(val, 4, 1, f) == 1 ? 0 : -1;
}

/* Write a string (length-prefixed). NULL strings written as length 0. */
static int write_string(FILE *f, const char *s)
{
	uint32_t len = s ? strlen(s) : 0;
	if (write_u32(f, len) < 0)
		return -1;
	if (len > 0 && fwrite(s, 1, len, f) != len)
		return -1;
	return 0;
}

/* Read a length-prefixed string. Returns malloc'd string or NULL. */
static char *read_string(FILE *f)
{
	uint32_t len;
	char *s;

	if (read_u32(f, &len) < 0)
		return NULL;
	if (len == 0)
		return NULL;

	s = (char *)malloc(len + 1);
	if (!s)
		return NULL;
	if (fread(s, 1, len, f) != len) {
		free(s);
		return NULL;
	}
	s[len] = '\0';
	return s;
}

int include_cache_store(const char *include_path,
			struct cod_entry *entries_head,
			struct cod_entry *entries_tail)
{
	char *cpath;
	FILE *f;
	struct cod_entry *entry;
	uint32_t count = 0;
	long count_pos;

	if (!caching_enabled)
		return 0;

	cpath = cache_path_for(include_path);
	if (!cpath)
		return 0;

	f = fopen(cpath, "w");
	free(cpath);
	if (!f)
		return 0;

	/* Write header */
	if (write_u32(f, CACHE_MAGIC) < 0 ||
	    write_u32(f, CACHE_VERSION) < 0) {
		fclose(f);
		return 0;
	}

	/* Placeholder for entry count */
	count_pos = ftell(f);
	if (write_u32(f, 0) < 0) {
		fclose(f);
		return 0;
	}

	/* Write entries from head until we reach tail (exclusive) */
	for (entry = entries_head; entry && entry != entries_tail; entry = entry->next) {
		uint32_t flags = 0;
		if (entry->alias_ignore) flags |= 1;
		if (entry->subset) flags |= 2;

		if (write_u32(f, (uint32_t)entry->priority) < 0 ||
		    write_u32(f, (uint32_t)entry->perms) < 0 ||
		    write_u32(f, (uint32_t)entry->audit) < 0 ||
		    write_u32(f, (uint32_t)entry->rule_mode) < 0 ||
		    write_u32(f, flags) < 0 ||
		    write_u32(f, (uint32_t)entry->pattern_type) < 0 ||
		    write_string(f, entry->name) < 0 ||
		    write_string(f, entry->link_name) < 0 ||
		    write_string(f, entry->nt_name) < 0) {
			fclose(f);
			return 0;
		}
		count++;
	}

	/* Write actual count */
	fseek(f, count_pos, SEEK_SET);
	write_u32(f, count);

	fclose(f);
	return 1;
}

int include_cache_lookup(const char *include_path, Profile *prof)
{
	char *cpath;
	FILE *f;
	uint32_t magic, version, count;
	uint32_t i;

	if (!caching_enabled)
		return 0;

	cpath = cache_path_for(include_path);
	if (!cpath)
		return 0;

	f = fopen(cpath, "r");
	free(cpath);
	if (!f)
		return 0;

	/* Read and validate header */
	if (read_u32(f, &magic) < 0 || magic != CACHE_MAGIC ||
	    read_u32(f, &version) < 0 || version != CACHE_VERSION ||
	    read_u32(f, &count) < 0) {
		fclose(f);
		return 0;
	}

	/* Deserialize entries */
	for (i = 0; i < count; i++) {
		struct cod_entry *entry;
		uint32_t priority, perms, audit, rule_mode, flags, pattern_type;
		char *name, *link_name, *nt_name;

		if (read_u32(f, &priority) < 0 ||
		    read_u32(f, &perms) < 0 ||
		    read_u32(f, &audit) < 0 ||
		    read_u32(f, &rule_mode) < 0 ||
		    read_u32(f, &flags) < 0 ||
		    read_u32(f, &pattern_type) < 0) {
			fclose(f);
			return 0;
		}

		name = read_string(f);
		link_name = read_string(f);
		nt_name = read_string(f);

		/* Create a new cod_entry */
		entry = new_entry(name, (perm32_t)perms, link_name);
		if (!entry) {
			free(name);
			free(link_name);
			free(nt_name);
			fclose(f);
			return 0;
		}

		entry->priority = (int)priority;
		entry->audit = (audit_t)audit;
		entry->rule_mode = (rule_mode_t)rule_mode;
		entry->alias_ignore = (flags & 1) != 0;
		entry->subset = (flags & 2) != 0;
		entry->pattern_type = (pattern_t)pattern_type;
		entry->nt_name = nt_name;

		/* Add to profile */
		add_entry_to_policy(prof, entry);
	}

	fclose(f);
	return 1;
}

void include_cache_push(const char *include_path)
{
	if (!caching_enabled || !g_current_parse_profile)
		return;
	if (include_stack_depth >= MAX_INCLUDE_DEPTH)
		return;

	include_stack[include_stack_depth].path = strdup(include_path);
	include_stack[include_stack_depth].entries_before =
		g_current_parse_profile->entries;
	include_stack_depth++;
}

void include_cache_pop(void)
{
	char *path;
	struct cod_entry *entries_before;
	struct cod_entry *entries_head;

	if (!caching_enabled || !g_current_parse_profile)
		return;
	if (include_stack_depth <= 0)
		return;

	include_stack_depth--;
	path = include_stack[include_stack_depth].path;
	entries_before = include_stack[include_stack_depth].entries_before;
	entries_head = g_current_parse_profile->entries;

	/* Only cache top-level includes (not nested sub-includes).
	 * Nested includes are part of their parent's cache entry. */
	if (include_stack_depth == 0 && entries_head != entries_before) {
		include_cache_store(path, entries_head, entries_before);
	}

	free(path);
}
