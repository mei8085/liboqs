/**
 * \file algorithm_selection.h
 * \brief Joint algorithm selection across operation categories, names and
 * minimum security levels.
 *
 * The functions in this file resolve a single selection request against the
 * exact set of algorithms enabled in the running liboqs build.  A request
 * always carries:
 *
 * - the cryptographic operation category (KEM, signature or stateful
 *   signature);
 * - either an explicit algorithm name, or an ordered caller preference list
 *   used when no explicit name is given; and
 * - a minimum claimed NIST security level.
 *
 * Selection never falls back to an algorithm from another category, to an
 * algorithm with a similar (but not identical) name, to an entry of the
 * enumeration catalog that is disabled in this build, or to an algorithm
 * below the requested security level.  Every such request fails explicitly
 * with a dedicated OQS_ALG_SEL_* status.
 *
 * On success the returned instance, its canonical algorithm identifier and
 * its claimed NIST security level describe the same algorithm and reflect the
 * same build-time enabled set that OQS_*_alg_is_enabled and OQS_*_new
 * observe.
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef OQS_ALGORITHM_SELECTION_H
#define OQS_ALGORITHM_SELECTION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <oqs/common.h>

#if defined(__cplusplus)
extern "C" {
#endif

/**
 * Cryptographic operation category of a selection request.
 *
 * Only algorithms belonging to the requested category can match.  The
 * category also determines which typed wrapper (OQS_KEM_select,
 * OQS_SIG_select or OQS_SIG_STFL_select) can consume the result.
 */
typedef enum {
	/** Key encapsulation mechanism, instantiated as OQS_KEM. */
	OQS_ALG_OP_KEM = 1,
	/** (stateless) digital signature scheme, instantiated as OQS_SIG. */
	OQS_ALG_OP_SIG = 2,
	/** Stateful hash-based signature scheme, instantiated as OQS_SIG_STFL. */
	OQS_ALG_OP_SIG_STFL = 3,
} OQS_AlgOperation;

/**
 * Status of an algorithm selection request.
 *
 * OQS_ALG_SEL_SUCCESS is guaranteed to equal OQS_SUCCESS so callers can
 * reuse checks written against OQS_STATUS.  Every other value describes a
 * distinct way in which the request could not be satisfied; none of them
 * trigger an implicit fallback.
 */
typedef enum {
	/** The request was satisfied and the result fields are populated. */
	OQS_ALG_SEL_SUCCESS = 0,
	/** A pointer argument that must be non-NULL was NULL. */
	OQS_ALG_SEL_NULL_INPUT = -1,
	/** The operation category value is not one of OQS_AlgOperation. */
	OQS_ALG_SEL_INVALID_CATEGORY = -2,
	/** The requested minimum security level is outside the valid range. */
	OQS_ALG_SEL_INVALID_LEVEL = -3,
	/** The named algorithm is not part of the requested category's catalog. */
	OQS_ALG_SEL_UNKNOWN_NAME = -4,
	/** The named algorithm is known in the catalog but disabled at build time. */
	OQS_ALG_SEL_NOT_ENABLED = -5,
	/** Every candidate is below the requested minimum security level. */
	OQS_ALG_SEL_LEVEL_TOO_LOW = -6,
	/** No candidate was given: neither a name nor a usable preference. */
	OQS_ALG_SEL_NO_CANDIDATE = -7,
	/** Instance creation failed for an algorithm reported as enabled. */
	OQS_ALG_SEL_INSTANCE_ERROR = -8,
} OQS_AlgSelStatus;

/**
 * Result of a successful OQS_algorithm_select call.
 *
 * All pointers reference data owned by the library or by the returned
 * instance; the caller must not free them.  The instance itself is owned by
 * the caller and must be released with the free function of its category
 * (OQS_KEM_free, OQS_SIG_free or OQS_SIG_STFL_free).
 */
typedef struct OQS_Algorithm {
	/** The operation category the algorithm was selected from. */
	OQS_AlgOperation operation;

	/**
	 * Canonical algorithm identifier, exactly as returned by the
	 * OQS_*_alg_identifier enumeration of the selected category.  The
	 * spelling may differ in case from a name supplied by the caller.
	 */
	const char *algorithm_name;

	/** Claimed NIST security level (1..5); always 0 for stateful signatures. */
	uint8_t claimed_nist_level;

	/**
	 * The selected algorithm instance.  Cast to OQS_KEM *, OQS_SIG * or
	 * OQS_SIG_STFL * according to #operation.  Never NULL on success.
	 */
	void *instance;
} OQS_Algorithm;

/**
 * Selects one algorithm instance satisfying a joint request.
 *
 * If \p algorithm_name is non-NULL, it is normalized (case-insensitively)
 * and must identify exactly one enabled algorithm of the requested
 * category; the preference list is ignored.  An unknown name, a disabled
 * algorithm, a name belonging to another category, or an instance below
 * \p min_security_level makes the whole request fail with the corresponding
 * OQS_ALG_SEL_* status.
 *
 * If \p algorithm_name is NULL, the NULL-terminated \p preferences list is
 * consulted in order.  Each entry is normalized against the requested
 * category only: entries that are unknown, disabled or below the level are
 * skipped, and the first entry that yields an enabled instance at or above
 * \p min_security_level is selected.  If no entry can be used, the request
 * fails with OQS_ALG_SEL_NO_CANDIDATE.
 *
 * In both modes the selection only ever considers algorithms enabled in the
 * running build: changing build options changes both the enumeration and
 * the instances this function can return.
 *
 * @param[in] operation The cryptographic operation category.
 * @param[in] algorithm_name Explicit algorithm name, or NULL to use the
 *     preference list.
 * @param[in] preferences NULL-terminated ordered preference list, used only
 *     when \p algorithm_name is NULL; may itself be NULL.
 * @param[in] min_security_level Minimum acceptable claimed NIST level
 *     (0..5); pass 0 to accept any level.  Stateful signatures only accept
 *     0 because they carry no NIST level.
 * @param[out] result Result object; populated only on success.
 * @return OQS_ALG_SEL_SUCCESS, or one of the OQS_ALG_SEL_* error statuses.
 */
OQS_API OQS_AlgSelStatus OQS_algorithm_select(OQS_AlgOperation operation, const char *algorithm_name, const char *const *preferences, uint8_t min_security_level, OQS_Algorithm *result);

#if defined(__cplusplus)
} // extern "C"
#endif

#endif // OQS_ALGORITHM_SELECTION_H
