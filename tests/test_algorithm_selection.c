// SPDX-License-Identifier: MIT
//
// Tests for the joint algorithm selection API (OQS_algorithm_select and the
// OQS_KEM_select / OQS_SIG_select / OQS_SIG_STFL_select typed wrappers).
//
// The tests only rely on algorithms enabled in the running build: they
// discover the enabled set through the existing enumeration interfaces, so
// the same binary works under any CMake algorithm configuration.

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#define strcasecmp _stricmp
#else
#include <strings.h>
#endif

#include <oqs/oqs.h>

static int failures = 0;
static int checks = 0;

#define CHECK(cond, msg)                                                                                           \
	do {                                                                                                           \
		checks++;                                                                                                 \
		if (!(cond)) {                                                                                             \
			fprintf(stderr, "FAIL (line %d): %s\n", __LINE__, msg);                                               \
			failures++;                                                                                           \
		}                                                                                                          \
	} while (0)

// Finds the first enabled algorithm of a category via the public
// enumeration interface.  Returns NULL when nothing is enabled.
static const char *first_enabled(OQS_AlgOperation operation) {
	size_t count = 0;
	switch (operation) {
	case OQS_ALG_OP_KEM:
		count = (size_t)OQS_KEM_alg_count();
		break;
	case OQS_ALG_OP_SIG:
		count = (size_t)OQS_SIG_alg_count();
		break;
	case OQS_ALG_OP_SIG_STFL:
		count = (size_t)OQS_SIG_STFL_alg_count();
		break;
	default:
		return NULL;
	}
	for (size_t i = 0; i < count; i++) {
		const char *name = NULL;
		int enabled = 0;
		switch (operation) {
		case OQS_ALG_OP_KEM:
			name = OQS_KEM_alg_identifier(i);
			enabled = OQS_KEM_alg_is_enabled(name);
			break;
		case OQS_ALG_OP_SIG:
			name = OQS_SIG_alg_identifier(i);
			enabled = OQS_SIG_alg_is_enabled(name);
			break;
		case OQS_ALG_OP_SIG_STFL:
			name = OQS_SIG_STFL_alg_identifier(i);
			enabled = OQS_SIG_STFL_alg_is_enabled(name);
			break;
		default:
			break;
		}
		if (enabled) {
			return name;
		}
	}
	return NULL;
}

static const char *first_disabled(OQS_AlgOperation operation) {
	size_t count = 0;
	switch (operation) {
	case OQS_ALG_OP_KEM:
		count = (size_t)OQS_KEM_alg_count();
		break;
	case OQS_ALG_OP_SIG:
		count = (size_t)OQS_SIG_alg_count();
		break;
	case OQS_ALG_OP_SIG_STFL:
		count = (size_t)OQS_SIG_STFL_alg_count();
		break;
	default:
		return NULL;
	}
	for (size_t i = 0; i < count; i++) {
		const char *name = NULL;
		int enabled = 1;
		switch (operation) {
		case OQS_ALG_OP_KEM:
			name = OQS_KEM_alg_identifier(i);
			enabled = OQS_KEM_alg_is_enabled(name);
			break;
		case OQS_ALG_OP_SIG:
			name = OQS_SIG_alg_identifier(i);
			enabled = OQS_SIG_alg_is_enabled(name);
			break;
		case OQS_ALG_OP_SIG_STFL:
			name = OQS_SIG_STFL_alg_identifier(i);
			enabled = OQS_SIG_STFL_alg_is_enabled(name);
			break;
		default:
			break;
		}
		if (!enabled) {
			return name;
		}
	}
	return NULL;
}

// Reads the claimed level through the category-specific instance type.
static uint8_t instance_level(OQS_AlgOperation operation, const void *instance) {
	switch (operation) {
	case OQS_ALG_OP_KEM:
		return ((const OQS_KEM *)instance)->claimed_nist_level;
	case OQS_ALG_OP_SIG:
		return ((const OQS_SIG *)instance)->claimed_nist_level;
	case OQS_ALG_OP_SIG_STFL:
		return 0;
	default:
		return 255;
	}
}

static const char *instance_method_name(OQS_AlgOperation operation, const void *instance) {
	switch (operation) {
	case OQS_ALG_OP_KEM:
		return ((const OQS_KEM *)instance)->method_name;
	case OQS_ALG_OP_SIG:
		return ((const OQS_SIG *)instance)->method_name;
	case OQS_ALG_OP_SIG_STFL:
		// In verify-only builds OQS_SIG_STFL is an alias of OQS_SIG and
		// method_name is the first field.  When stateful key generation is
		// enabled, OQS_SIG_STFL is its own struct whose first field is oid,
		// so the method_name accessor of that struct must be used instead.
#ifdef OQS_ALLOW_STFL_KEY_AND_SIG_GEN
		return ((const OQS_SIG_STFL *)instance)->method_name;
#else
		return ((const OQS_SIG *)instance)->method_name;
#endif
	default:
		return NULL;
	}
}

static void free_instance(OQS_AlgOperation operation, void *instance) {
	switch (operation) {
	case OQS_ALG_OP_KEM:
		OQS_KEM_free((OQS_KEM *)instance);
		break;
	case OQS_ALG_OP_SIG:
		OQS_SIG_free((OQS_SIG *)instance);
		break;
	case OQS_ALG_OP_SIG_STFL:
		OQS_SIG_STFL_free((OQS_SIG_STFL *)instance);
		break;
	default:
		break;
	}
}

static void test_null_and_invalid_arguments(void) {
	OQS_Algorithm result;
	CHECK(OQS_algorithm_select(OQS_ALG_OP_KEM, NULL, NULL, 0, NULL) == OQS_ALG_SEL_NULL_INPUT, "NULL result must fail with NULL_INPUT");
	CHECK(OQS_algorithm_select((OQS_AlgOperation)99, NULL, NULL, 0, &result) == OQS_ALG_SEL_INVALID_CATEGORY, "unknown category must fail");
	CHECK(OQS_algorithm_select(OQS_ALG_OP_KEM, NULL, NULL, 6, &result) == OQS_ALG_SEL_INVALID_LEVEL, "level above 5 must fail");
	CHECK(OQS_algorithm_select(OQS_ALG_OP_SIG, NULL, NULL, 255, &result) == OQS_ALG_SEL_INVALID_LEVEL, "level 255 must fail");
	CHECK(OQS_algorithm_select(OQS_ALG_OP_SIG_STFL, NULL, NULL, 1, &result) == OQS_ALG_SEL_INVALID_LEVEL, "stateful sigs only accept level 0");
	CHECK(OQS_algorithm_select(OQS_ALG_OP_KEM, NULL, NULL, 0, &result) == OQS_ALG_SEL_NO_CANDIDATE, "NULL name and preferences must fail");
	const char *const empty_prefs[] = { NULL };
	CHECK(OQS_algorithm_select(OQS_ALG_OP_KEM, NULL, empty_prefs, 0, &result) == OQS_ALG_SEL_NO_CANDIDATE, "empty preference list must fail");
}

static void test_explicit_name(OQS_AlgOperation operation, const char *enabled_name) {
	OQS_Algorithm result;

	// Explicit, enabled, canonical name at the loosest level succeeds.
	OQS_AlgSelStatus status = OQS_algorithm_select(operation, enabled_name, NULL, 0, &result);
	CHECK(status == OQS_ALG_SEL_SUCCESS, "enabled explicit name must succeed");
	if (status == OQS_ALG_SEL_SUCCESS) {
		CHECK(result.operation == operation, "result operation matches request");
		CHECK(result.instance != NULL, "instance non-NULL on success");
		CHECK(strcasecmp(result.algorithm_name, enabled_name) == 0, "canonical name matches request");
		CHECK(strcmp(result.algorithm_name, instance_method_name(operation, result.instance)) == 0, "canonical name agrees with instance");
		CHECK(result.claimed_nist_level == instance_level(operation, result.instance), "reported level agrees with instance");
		CHECK(result.claimed_nist_level >= 0, "level sanity");
		free_instance(operation, result.instance);
	}

	// Case-insensitive normalization yields the same canonical identity.
	char *lower = OQS_MEM_strdup(enabled_name);
	for (char *p = lower; *p != '\0'; p++) {
		if (*p >= 'A' && *p <= 'Z') {
			*p = (char)(*p + ('a' - 'A'));
		}
	}
	status = OQS_algorithm_select(operation, lower, NULL, 0, &result);
	CHECK(status == OQS_ALG_SEL_SUCCESS, "lower-case spelling must normalize to the same algorithm");
	if (status == OQS_ALG_SEL_SUCCESS) {
		CHECK(strcmp(result.algorithm_name, enabled_name) == 0, "normalized spelling returns canonical identifier");
		free_instance(operation, result.instance);
	}
	OQS_MEM_insecure_free(lower);

	// Unknown name fails explicitly and never falls back.
	status = OQS_algorithm_select(operation, "not-a-real-algorithm-42", NULL, 0, &result);
	CHECK(status == OQS_ALG_SEL_UNKNOWN_NAME, "unknown name must fail with UNKNOWN_NAME");

	// Empty string is not an algorithm.
	status = OQS_algorithm_select(operation, "", NULL, 0, &result);
	CHECK(status == OQS_ALG_SEL_UNKNOWN_NAME, "empty name must fail with UNKNOWN_NAME");

	// A disabled member of the same category fails with NOT_ENABLED.
	const char *disabled = first_disabled(operation);
	if (disabled != NULL) {
		status = OQS_algorithm_select(operation, disabled, NULL, 0, &result);
		CHECK(status == OQS_ALG_SEL_NOT_ENABLED, "disabled explicit name must fail with NOT_ENABLED");
	}
}

static void test_level_enforcement(OQS_AlgOperation operation, const char *enabled_name) {
	OQS_Algorithm result;
	uint8_t level = 0;

	OQS_Algorithm probe;
	if (OQS_algorithm_select(operation, enabled_name, NULL, 0, &probe) != OQS_ALG_SEL_SUCCESS) {
		CHECK(false, "probe instance creation failed");
		return;
	}
	level = probe.claimed_nist_level;
	free_instance(operation, probe.instance);

	// The algorithm satisfies its own level.
	OQS_AlgSelStatus status = OQS_algorithm_select(operation, enabled_name, NULL, level, &result);
	CHECK(status == OQS_ALG_SEL_SUCCESS, "algorithm must satisfy its own claimed level");
	if (status == OQS_ALG_SEL_SUCCESS) {
		CHECK(result.claimed_nist_level == level, "level echoed back consistently");
		free_instance(operation, result.instance);
	}

	// One level above must be refused rather than downgraded.
	if (level < 5) {
		status = OQS_algorithm_select(operation, enabled_name, NULL, (uint8_t)(level + 1), &result);
		CHECK(status == OQS_ALG_SEL_LEVEL_TOO_LOW, "level above the algorithm's must fail with LEVEL_TOO_LOW");
	}
	// The maximum request fails for every level-1..4 algorithm.
	if (level < 5) {
		status = OQS_algorithm_select(operation, enabled_name, NULL, 5, &result);
		CHECK(status == OQS_ALG_SEL_LEVEL_TOO_LOW, "level-5 request must not downgrade to a weaker algorithm");
	}
}

static void test_preferences(OQS_AlgOperation operation, const char *enabled_name) {
	OQS_Algorithm result;

	// First preference wins when usable.
	const char *const prefs1[] = { enabled_name, NULL };
	OQS_AlgSelStatus status = OQS_algorithm_select(operation, NULL, prefs1, 0, &result);
	CHECK(status == OQS_ALG_SEL_SUCCESS, "single usable preference must succeed");
	if (status == OQS_ALG_SEL_SUCCESS) {
		CHECK(strcmp(result.algorithm_name, enabled_name) == 0, "selected preference identity");
		free_instance(operation, result.instance);
	}

	// Unusable entries are skipped, the first usable one wins -- with no
	// fallback across categories or to a weaker algorithm.
	const char *const prefs2[] = { "not-a-real-algorithm-42", enabled_name, NULL };
	status = OQS_algorithm_select(operation, NULL, prefs2, 0, &result);
	CHECK(status == OQS_ALG_SEL_SUCCESS, "unknown preference entry must be skipped");
	if (status == OQS_ALG_SEL_SUCCESS) {
		CHECK(strcmp(result.algorithm_name, enabled_name) == 0, "later usable preference selected");
		free_instance(operation, result.instance);
	}

	const char *disabled = first_disabled(operation);
	if (disabled != NULL) {
		const char *const prefs3[] = { disabled, enabled_name, NULL };
		status = OQS_algorithm_select(operation, NULL, prefs3, 0, &result);
		CHECK(status == OQS_ALG_SEL_SUCCESS, "disabled preference entry must be skipped");
		if (status == OQS_ALG_SEL_SUCCESS) {
			CHECK(strcmp(result.algorithm_name, enabled_name) == 0, "enabled preference selected after disabled entry");
			free_instance(operation, result.instance);
		}

		const char *const prefs4[] = { disabled, NULL };
		status = OQS_algorithm_select(operation, NULL, prefs4, 0, &result);
		CHECK(status == OQS_ALG_SEL_NO_CANDIDATE, "only-disabled preferences must fail with NO_CANDIDATE");
	}

	const char *const prefs5[] = { "not-a-real-algorithm-42", "another-bogus-7", NULL };
	status = OQS_algorithm_select(operation, NULL, prefs5, 0, &result);
	CHECK(status == OQS_ALG_SEL_NO_CANDIDATE, "all-unknown preferences must fail with NO_CANDIDATE");

	// Level filtering on the preference path.  Stateful schemes carry no
	// NIST level and only accept a minimum level of 0, so they are excluded.
	uint8_t level = 0;
	OQS_Algorithm probe;
	if (operation != OQS_ALG_OP_SIG_STFL && OQS_algorithm_select(operation, enabled_name, NULL, 0, &probe) == OQS_ALG_SEL_SUCCESS) {
		level = probe.claimed_nist_level;
		free_instance(operation, probe.instance);
	}
	if (operation != OQS_ALG_OP_SIG_STFL && level < 5) {
		const char *const prefs6[] = { enabled_name, NULL };
		status = OQS_algorithm_select(operation, NULL, prefs6, (uint8_t)(level + 1), &result);
		CHECK(status == OQS_ALG_SEL_LEVEL_TOO_LOW, "preference below the level fails with LEVEL_TOO_LOW");
	}
}

// A name from another category must never match: the catalogs are isolated.
static void test_category_isolation(void) {
	const char *a_kem = first_enabled(OQS_ALG_OP_KEM);
	const char *a_sig = first_enabled(OQS_ALG_OP_SIG);
	const char *a_stfl = first_enabled(OQS_ALG_OP_SIG_STFL);
	OQS_Algorithm result;

	if (a_kem != NULL && a_sig != NULL) {
		CHECK(OQS_algorithm_select(OQS_ALG_OP_SIG, a_kem, NULL, 0, &result) == OQS_ALG_SEL_UNKNOWN_NAME, "KEM name must not resolve as a signature");
		CHECK(OQS_algorithm_select(OQS_ALG_OP_KEM, a_sig, NULL, 0, &result) == OQS_ALG_SEL_UNKNOWN_NAME, "signature name must not resolve as a KEM");
		const char *const sig_pref[] = { a_kem, NULL };
		CHECK(OQS_algorithm_select(OQS_ALG_OP_SIG, NULL, sig_pref, 0, &result) == OQS_ALG_SEL_NO_CANDIDATE, "cross-category preference must be unusable");
	}
	if (a_kem != NULL && a_stfl != NULL) {
		CHECK(OQS_algorithm_select(OQS_ALG_OP_SIG_STFL, a_kem, NULL, 0, &result) == OQS_ALG_SEL_UNKNOWN_NAME, "KEM name must not resolve as a stateful signature");
		CHECK(OQS_algorithm_select(OQS_ALG_OP_KEM, a_stfl, NULL, 0, &result) == OQS_ALG_SEL_UNKNOWN_NAME, "stateful name must not resolve as a KEM");
	}
	if (a_sig != NULL && a_stfl != NULL) {
		CHECK(OQS_algorithm_select(OQS_ALG_OP_SIG_STFL, a_sig, NULL, 0, &result) == OQS_ALG_SEL_UNKNOWN_NAME, "stateless name must not resolve as a stateful signature");
		CHECK(OQS_algorithm_select(OQS_ALG_OP_SIG, a_stfl, NULL, 0, &result) == OQS_ALG_SEL_UNKNOWN_NAME, "stateful name must not resolve as a stateless signature");
	}
}

// The selection result must describe exactly what the legacy interfaces
// produce from the same build-time enabled set.
static void test_consistency_with_legacy_interfaces(OQS_AlgOperation operation) {
	size_t count = 0;
	switch (operation) {
	case OQS_ALG_OP_KEM:
		count = (size_t)OQS_KEM_alg_count();
		break;
	case OQS_ALG_OP_SIG:
		count = (size_t)OQS_SIG_alg_count();
		break;
	case OQS_ALG_OP_SIG_STFL:
		count = (size_t)OQS_SIG_STFL_alg_count();
		break;
	default:
		break;
	}
	for (size_t i = 0; i < count; i++) {
		const char *name = NULL;
		int enabled = 0;
		switch (operation) {
		case OQS_ALG_OP_KEM:
			name = OQS_KEM_alg_identifier(i);
			enabled = OQS_KEM_alg_is_enabled(name);
			break;
		case OQS_ALG_OP_SIG:
			name = OQS_SIG_alg_identifier(i);
			enabled = OQS_SIG_alg_is_enabled(name);
			break;
		case OQS_ALG_OP_SIG_STFL:
			name = OQS_SIG_STFL_alg_identifier(i);
			enabled = OQS_SIG_STFL_alg_is_enabled(name);
			break;
		default:
			break;
		}
		OQS_Algorithm result;
		OQS_AlgSelStatus status = OQS_algorithm_select(operation, name, NULL, 0, &result);
		if (enabled) {
			if (status != OQS_ALG_SEL_SUCCESS) {
				fprintf(stderr, "FAIL: enabled catalog entry %s not selectable (status %d)\n", name, (int)status);
				failures++;
			} else {
				checks++;
				CHECK(strcmp(result.algorithm_name, name) == 0, "selected canonical name equals catalog identifier");
				CHECK(strcmp(instance_method_name(operation, result.instance), name) == 0, "legacy new() and selection agree on the instance");
				free_instance(operation, result.instance);
			}
		} else {
			CHECK(status == OQS_ALG_SEL_NOT_ENABLED, "disabled catalog entry must be refused by selection");
		}
	}
}

static void test_typed_wrappers(void) {
	OQS_Algorithm result;
	const char *kem = first_enabled(OQS_ALG_OP_KEM);
	const char *sig = first_enabled(OQS_ALG_OP_SIG);
	const char *stfl = first_enabled(OQS_ALG_OP_SIG_STFL);

	if (kem != NULL) {
		CHECK(OQS_KEM_select(kem, NULL, 0, &result) == OQS_ALG_SEL_SUCCESS, "OQS_KEM_select succeeds for an enabled KEM");
		if (result.instance != NULL) {
			CHECK(result.operation == OQS_ALG_OP_KEM, "KEM wrapper tags the KEM category");
			OQS_KEM_free((OQS_KEM *)result.instance);
		}
	}
	if (sig != NULL) {
		CHECK(OQS_SIG_select(sig, NULL, 0, &result) == OQS_ALG_SEL_SUCCESS, "OQS_SIG_select succeeds for an enabled signature");
		if (result.instance != NULL) {
			CHECK(result.operation == OQS_ALG_OP_SIG, "SIG wrapper tags the SIG category");
			OQS_SIG_free((OQS_SIG *)result.instance);
		}
	}
	if (stfl != NULL) {
		CHECK(OQS_SIG_STFL_select(stfl, NULL, 0, &result) == OQS_ALG_SEL_SUCCESS, "OQS_SIG_STFL_select succeeds for an enabled stateful signature");
		if (result.instance != NULL) {
			CHECK(result.operation == OQS_ALG_OP_SIG_STFL, "STFL wrapper tags the SIG_STFL category");
			CHECK(result.claimed_nist_level == 0, "stateful results report level 0");
			OQS_SIG_STFL_free((OQS_SIG_STFL *)result.instance);
		}
	}

	// Wrappers inherit the same no-cross-category rule.
	if (sig != NULL) {
		CHECK(OQS_KEM_select(sig, NULL, 0, &result) == OQS_ALG_SEL_UNKNOWN_NAME, "KEM wrapper rejects a signature name");
	}
	if (kem != NULL) {
		CHECK(OQS_SIG_select(kem, NULL, 0, &result) == OQS_ALG_SEL_UNKNOWN_NAME, "SIG wrapper rejects a KEM name");
		CHECK(OQS_SIG_STFL_select(kem, NULL, 0, &result) == OQS_ALG_SEL_UNKNOWN_NAME, "STFL wrapper rejects a KEM name");
	}
}

int main(void) {
	OQS_init();
	printf("Testing joint algorithm selection with liboqs version %s\n", OQS_version());

	test_null_and_invalid_arguments();
	test_category_isolation();
	test_typed_wrappers();

	const OQS_AlgOperation categories[] = { OQS_ALG_OP_KEM, OQS_ALG_OP_SIG, OQS_ALG_OP_SIG_STFL };
	for (size_t c = 0; c < sizeof(categories) / sizeof(categories[0]); c++) {
		OQS_AlgOperation operation = categories[c];
		const char *enabled = first_enabled(operation);
		if (enabled == NULL) {
			printf("  category %d has no enabled algorithms in this build; skipping its cases\n", (int)operation);
			// Even with nothing enabled, an explicit catalog name must be
			// refused rather than silently succeeding.
			OQS_Algorithm result;
			CHECK(OQS_algorithm_select(operation, "anything", NULL, 0, &result) != OQS_ALG_SEL_SUCCESS, "empty category never returns an instance");
			continue;
		}
		test_explicit_name(operation, enabled);
		test_preferences(operation, enabled);
		test_consistency_with_legacy_interfaces(operation);
		if (operation != OQS_ALG_OP_SIG_STFL) {
			test_level_enforcement(operation, enabled);
		}
	}

	OQS_destroy();

	if (failures == 0) {
		printf("test_algorithm_selection: all %d checks passed\n", checks);
		return EXIT_SUCCESS;
	}
	fprintf(stderr, "test_algorithm_selection: %d/%d checks failed\n", failures, checks);
	return EXIT_FAILURE;
}
