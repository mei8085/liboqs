// SPDX-License-Identifier: MIT

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#if defined(_WIN32)
#include <string.h>
#define strcasecmp _stricmp
#else
#include <strings.h>
#endif

#include <oqs/oqs.h>

#include "algorithm_selection.h"

// Descriptor of one operation category: everything the generic selection
// routine needs to walk the catalog and manage instances of that category.
// All callbacks operate on the catalog enabled in the running build, exactly
// like the public OQS_*_new / OQS_*_alg_is_enabled interfaces.
typedef struct {
	OQS_AlgOperation operation;
	size_t (*alg_count)(void);
	const char *(*alg_identifier)(size_t i);
	int (*alg_is_enabled)(const char *method_name);
	void *(*alg_new)(const char *method_name);
	void (*alg_free)(void *instance);
	uint8_t (*claimed_level)(const void *instance);
} oqs_alg_category;

static size_t oqs_kem_count(void) {
	return (size_t)OQS_KEM_alg_count();
}

static void *oqs_kem_new(const char *method_name) {
	return (void *)OQS_KEM_new(method_name);
}

static void oqs_kem_free(void *instance) {
	OQS_KEM_free((OQS_KEM *)instance);
}

static uint8_t oqs_kem_level(const void *instance) {
	return ((const OQS_KEM *)instance)->claimed_nist_level;
}

static size_t oqs_sig_count(void) {
	return (size_t)OQS_SIG_alg_count();
}

static void *oqs_sig_new(const char *method_name) {
	return (void *)OQS_SIG_new(method_name);
}

static void oqs_sig_free(void *instance) {
	OQS_SIG_free((OQS_SIG *)instance);
}

static uint8_t oqs_sig_level(const void *instance) {
	return ((const OQS_SIG *)instance)->claimed_nist_level;
}

static size_t oqs_sig_stfl_count(void) {
	return (size_t)OQS_SIG_STFL_alg_count();
}

static void *oqs_sig_stfl_new(const char *method_name) {
	return (void *)OQS_SIG_STFL_new(method_name);
}

static void oqs_sig_stfl_free(void *instance) {
	OQS_SIG_STFL_free((OQS_SIG_STFL *)instance);
}

// Stateful hash-based signatures do not claim a NIST security level; they only
// participate in requests whose minimum level is 0, so report level 0.
static uint8_t oqs_sig_stfl_level(const void *instance) {
	(void)instance;
	return 0;
}

static const oqs_alg_category oqs_categories[] = {
	{ OQS_ALG_OP_KEM, oqs_kem_count, OQS_KEM_alg_identifier, OQS_KEM_alg_is_enabled, oqs_kem_new, oqs_kem_free, oqs_kem_level },
	{ OQS_ALG_OP_SIG, oqs_sig_count, OQS_SIG_alg_identifier, OQS_SIG_alg_is_enabled, oqs_sig_new, oqs_sig_free, oqs_sig_level },
	{ OQS_ALG_OP_SIG_STFL, oqs_sig_stfl_count, OQS_SIG_STFL_alg_identifier, OQS_SIG_STFL_alg_is_enabled, oqs_sig_stfl_new, oqs_sig_stfl_free, oqs_sig_stfl_level },
};

static const oqs_alg_category *oqs_alg_category_lookup(OQS_AlgOperation operation) {
	for (size_t i = 0; i < sizeof(oqs_categories) / sizeof(oqs_categories[0]); i++) {
		if (oqs_categories[i].operation == operation) {
			return &oqs_categories[i];
		}
	}
	return NULL;
}

// Normalizes a caller-supplied name within one category: names are matched
// case-insensitively (the same rule as OQS_*_new) and the canonical
// identifier from this category's own catalog is returned.  Names belonging
// to another category's catalog therefore cannot match.
static const char *oqs_alg_canonical_name(const oqs_alg_category *category, const char *name) {
	if (name == NULL) {
		return NULL;
	}
	size_t count = category->alg_count();
	for (size_t i = 0; i < count; i++) {
		const char *canonical = category->alg_identifier(i);
		if (canonical != NULL && 0 == strcasecmp(canonical, name)) {
			return canonical;
		}
	}
	return NULL;
}

OQS_API OQS_AlgSelStatus OQS_algorithm_select(OQS_AlgOperation operation, const char *algorithm_name, const char *const *preferences, uint8_t min_security_level, OQS_Algorithm *result) {
	if (result == NULL) {
		return OQS_ALG_SEL_NULL_INPUT;
	}

	const oqs_alg_category *category = oqs_alg_category_lookup(operation);
	if (category == NULL) {
		return OQS_ALG_SEL_INVALID_CATEGORY;
	}

	if (min_security_level > 5) {
		return OQS_ALG_SEL_INVALID_LEVEL;
	}
	if (operation == OQS_ALG_OP_SIG_STFL && min_security_level != 0) {
		return OQS_ALG_SEL_INVALID_LEVEL;
	}

	// Explicit-name mode: the name must identify exactly one algorithm in
	// this category, enabled in this build and at the requested level.  No
	// preference entry or other catalog member is ever substituted.
	if (algorithm_name != NULL) {
		const char *canonical = oqs_alg_canonical_name(category, algorithm_name);
		if (canonical == NULL) {
			return OQS_ALG_SEL_UNKNOWN_NAME;
		}
		if (!category->alg_is_enabled(canonical)) {
			return OQS_ALG_SEL_NOT_ENABLED;
		}
		void *instance = category->alg_new(canonical);
		if (instance == NULL) {
			return OQS_ALG_SEL_INSTANCE_ERROR;
		}
		if (category->claimed_level(instance) < min_security_level) {
			category->alg_free(instance);
			return OQS_ALG_SEL_LEVEL_TOO_LOW;
		}
		result->operation = operation;
		result->algorithm_name = canonical;
		result->claimed_nist_level = category->claimed_level(instance);
		result->instance = instance;
		return OQS_ALG_SEL_SUCCESS;
	}

	// Preference mode: walk the caller's ordered list and return the first
	// entry usable in this build and at the level.  Entries that are unknown
	// in this category or disabled are skipped rather than causing a silent
	// substitution; running out of entries fails explicitly.
	if (preferences == NULL) {
		return OQS_ALG_SEL_NO_CANDIDATE;
	}
	// Tracks an enabled candidate whose instance could not be created or that
	// was below the requested level, so the final failure reports the most
	// specific reason instead of pretending no algorithm was listed at all.
	bool saw_level_too_low = false;
	bool saw_creation_failure = false;
	for (size_t i = 0; preferences[i] != NULL; i++) {
		const char *canonical = oqs_alg_canonical_name(category, preferences[i]);
		if (canonical == NULL || !category->alg_is_enabled(canonical)) {
			continue;
		}
		void *instance = category->alg_new(canonical);
		if (instance == NULL) {
			saw_creation_failure = true;
			continue;
		}
		if (category->claimed_level(instance) < min_security_level) {
			saw_level_too_low = true;
			category->alg_free(instance);
			continue;
		}
		result->operation = operation;
		result->algorithm_name = canonical;
		result->claimed_nist_level = category->claimed_level(instance);
		result->instance = instance;
		return OQS_ALG_SEL_SUCCESS;
	}

	if (saw_creation_failure) {
		return OQS_ALG_SEL_INSTANCE_ERROR;
	}
	if (saw_level_too_low) {
		return OQS_ALG_SEL_LEVEL_TOO_LOW;
	}
	return OQS_ALG_SEL_NO_CANDIDATE;
}
