// SPDX-License-Identifier: MIT

/*
 * Failure-handling regressions for stateful signature secret-key
 * serialization/deserialization and the signing persistence contract.
 *
 * A stateful signature private key bundles sensitive material, a consumed
 * signature counter and an application persistence context. These tests pin
 * the following contracts:
 *
 *  - a rejected or resource-failed import never publishes a half-initialized
 *    secret key and never overwrites an object that already holds valid state;
 *  - every lock taken by the library is released again, including on failure
 *    paths;
 *  - a serialize/deserialize round-trip preserves the key identity and the
 *    consumed-signature state, and the original signature and secure-store
 *    callback contracts keep holding;
 *  - when the updated state cannot be persisted, no consumable (partial)
 *    signature is handed back to the caller.
 *
 * This test needs stateful key and signature generation, which is off by
 * default; otherwise it reports "Skipped." and exits 0.
 *
 * cmake -S . -B build -GNinja \
 *     -DOQS_ENABLE_SIG_STFL_LMS=ON \
 *     -DOQS_ENABLE_SIG_STFL_XMSS=ON \
 *     -DOQS_HAZARDOUS_EXPERIMENTAL_ENABLE_SIG_STFL_KEY_SIG_GEN=ON \
 * && ninja -C build \
 * && ./build/tests/test_sig_stfl_sk_handling
 */

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <oqs/oqs.h>

#if defined(OQS_ALLOW_STFL_KEY_AND_SIG_GEN) &&                                           \
    defined(OQS_ENABLE_SIG_STFL_LMS) && defined(OQS_ENABLE_SIG_STFL_lms_sha256_h5_w8) && \
    defined(OQS_ENABLE_SIG_STFL_XMSS) && defined(OQS_ENABLE_SIG_STFL_xmss_sha256_h10)
#define OQS_STFL_SK_HANDLING_ENABLED 1
#endif

static int failures = 0;

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL: %s\n", msg); \
		failures++; \
	} \
} while (0)

#define REQUIRE(cond, msg) do { \
	if (!(cond)) { \
		CHECK(false, msg); \
		goto cleanup; \
	} \
} while (0)

#ifdef OQS_STFL_SK_HANDLING_ENABLED

/* context points to a size_t counting how many times the callback ran */
static OQS_STATUS store_success(uint8_t *sk_buf, size_t sk_buf_len, void *context) {
	(void)sk_buf;
	(void)sk_buf_len;
	(*(size_t *)context)++;
	return OQS_SUCCESS;
}

static OQS_STATUS store_failure(uint8_t *sk_buf, size_t sk_buf_len, void *context) {
	(void)sk_buf;
	(void)sk_buf_len;
	(*(size_t *)context)++;
	return OQS_ERROR;
}

static bool all_bytes_equal(const uint8_t *buf, size_t len, uint8_t value) {
	for (size_t i = 0; i < len; i++) {
		if (buf[i] != value) {
			return false;
		}
	}
	return true;
}

/* Counting lock/unlock callbacks so tests can assert every acquired lock is
 * released, including on failure paths. */
static int sk_lock_acquisitions = 0;
static int sk_lock_releases = 0;

static OQS_STATUS counting_lock(void *mutex) {
	if (mutex == NULL) {
		return OQS_ERROR;
	}
	if (pthread_mutex_lock((pthread_mutex_t *)mutex)) {
		return OQS_ERROR;
	}
	sk_lock_acquisitions++;
	return OQS_SUCCESS;
}

static OQS_STATUS counting_unlock(void *mutex) {
	if (mutex == NULL) {
		return OQS_ERROR;
	}
	if (pthread_mutex_unlock((pthread_mutex_t *)mutex)) {
		return OQS_ERROR;
	}
	sk_lock_releases++;
	return OQS_SUCCESS;
}

static void attach_counting_lock(OQS_SIG_STFL_SECRET_KEY *sk, pthread_mutex_t *mutex) {
	pthread_mutex_init(mutex, NULL);
	OQS_SIG_STFL_SECRET_KEY_SET_lock(sk, counting_lock);
	OQS_SIG_STFL_SECRET_KEY_SET_unlock(sk, counting_unlock);
	OQS_SIG_STFL_SECRET_KEY_SET_mutex(sk, mutex);
}

/*
 * LMS import failure handling.
 */
static void test_lms_deserialize_failure(void) {
	static const char alg[] = OQS_SIG_STFL_alg_lms_sha256_h5_w8;
	OQS_SIG_STFL *sig = NULL;
	OQS_SIG_STFL_SECRET_KEY *good_sk = NULL;
	OQS_SIG_STFL_SECRET_KEY *target_sk = NULL;
	OQS_SIG_STFL_SECRET_KEY *occupied_sk = NULL;
	uint8_t *pk = NULL;
	uint8_t *serialized = NULL;
	size_t serialized_len = 0;
	pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;

	sig = OQS_SIG_STFL_new(alg);
	good_sk = OQS_SIG_STFL_SECRET_KEY_new(alg);
	target_sk = OQS_SIG_STFL_SECRET_KEY_new(alg);
	occupied_sk = OQS_SIG_STFL_SECRET_KEY_new(alg);
	REQUIRE(sig != NULL && good_sk != NULL && target_sk != NULL && occupied_sk != NULL,
	        "LMS failure test object construction");

	pk = OQS_MEM_malloc(sig->length_public_key);
	REQUIRE(pk != NULL, "LMS failure test pk allocation");

	REQUIRE(OQS_SIG_STFL_keypair(sig, pk, good_sk) == OQS_SUCCESS,
	        "LMS failure test keypair");
	REQUIRE(OQS_SIG_STFL_SECRET_KEY_serialize(&serialized, &serialized_len, good_sk) == OQS_SUCCESS,
	        "LMS failure test serialization");
	REQUIRE(serialized != NULL && serialized_len > 0, "LMS failure test serialized output");

	/* A blob shorter than the minimum private-key size must be rejected
	 * without publishing key data. (A serialized LMS blob consists of the
	 * fixed-size private key followed by optional aux data, so the rejection
	 * probe must cut below the private-key size, not merely trim aux bytes.) */
	{
		static const uint8_t tiny_blob[4] = { 0 };
		CHECK(OQS_SIG_STFL_SECRET_KEY_deserialize(target_sk, tiny_blob, sizeof(tiny_blob), NULL) == OQS_ERROR,
		      "LMS rejects a sub-minimum secret-key blob");
		CHECK(target_sk->secret_key_data == NULL,
		      "LMS rejected import leaves no half-initialized key behind");
		CHECK(target_sk->context == NULL,
		      "LMS rejected import does not install the persistence context");
	}

	/* A corrupted parameter set inside an otherwise well-sized blob is
	 * rejected as well. */
	{
		uint8_t *corrupt = OQS_MEM_malloc(serialized_len);
		REQUIRE(corrupt != NULL, "LMS failure test corrupt blob allocation");
		memcpy(corrupt, serialized, serialized_len);
		corrupt[0] ^= 0xFFU;
		CHECK(OQS_SIG_STFL_SECRET_KEY_deserialize(target_sk, corrupt, serialized_len, NULL) == OQS_ERROR,
		      "LMS rejects a blob with corrupted parameters");
		CHECK(target_sk->secret_key_data == NULL,
		      "LMS corrupted-import rejection leaves the object empty");
		OQS_MEM_insecure_free(corrupt);
	}

	/* A blob whose parameter set does not match the target variant is rejected. */
	{
		OQS_SIG_STFL_SECRET_KEY *foreign_sk = OQS_SIG_STFL_SECRET_KEY_new(OQS_SIG_STFL_alg_lms_sha256_h5_w1);
		REQUIRE(foreign_sk != NULL, "LMS foreign-variant object construction");
		CHECK(OQS_SIG_STFL_SECRET_KEY_deserialize(foreign_sk, serialized, serialized_len, NULL) == OQS_ERROR,
		      "LMS rejects cross-parameter secret-key blob");
		CHECK(foreign_sk->secret_key_data == NULL,
		      "LMS cross-parameter rejection leaves the object empty");
		OQS_SIG_STFL_SECRET_KEY_free(foreign_sk);
	}

	/* An object that already holds valid state must not be overwritten. */
	REQUIRE(OQS_SIG_STFL_SECRET_KEY_deserialize(occupied_sk, serialized, serialized_len, (void *)0x1) == OQS_SUCCESS,
	        "LMS baseline import into fresh object");
	REQUIRE(occupied_sk->secret_key_data != NULL, "LMS baseline import populated the object");
	CHECK(OQS_SIG_STFL_SECRET_KEY_deserialize(occupied_sk, serialized, serialized_len, (void *)0x2) == OQS_ERROR,
	      "LMS refuses to re-import over an existing key");
	CHECK(occupied_sk->context == (void *)0x1,
	      "LMS rejected re-import keeps the original persistence context");

	/* Serialize takes and releases the lock exactly once, also on the happy path. */
	attach_counting_lock(good_sk, &mutex);
	{
		uint8_t *again = NULL;
		size_t again_len = 0;
		int acq = sk_lock_acquisitions;
		int rel = sk_lock_releases;
		REQUIRE(OQS_SIG_STFL_SECRET_KEY_serialize(&again, &again_len, good_sk) == OQS_SUCCESS,
		        "LMS locked serialization");
		CHECK(sk_lock_acquisitions == acq + 1 && sk_lock_releases == rel + 1,
		      "LMS serialize releases the lock it acquired");
		OQS_MEM_secure_free(again, again_len);
	}
	pthread_mutex_destroy(&mutex);

cleanup:
	OQS_MEM_secure_free(serialized, serialized_len);
	OQS_MEM_insecure_free(pk);
	OQS_SIG_STFL_SECRET_KEY_free(occupied_sk);
	OQS_SIG_STFL_SECRET_KEY_free(target_sk);
	OQS_SIG_STFL_SECRET_KEY_free(good_sk);
	OQS_SIG_STFL_free(sig);
}

/*
 * Serialize/deserialize round-trip keeps the key identity and the consumed
 * signature state; signatures produced after the restore still verify against
 * the original public key and the store callback contract holds.
 */
static void test_lms_roundtrip_preserves_state(void) {
	static const char alg[] = OQS_SIG_STFL_alg_lms_sha256_h5_w8;
	static const uint8_t message[] = "stateful round-trip";
	OQS_SIG_STFL *sig = NULL;
	OQS_SIG_STFL_SECRET_KEY *sk = NULL;
	OQS_SIG_STFL_SECRET_KEY *restored_sk = NULL;
	uint8_t *pk = NULL;
	uint8_t *signature = NULL;
	uint8_t *serialized = NULL;
	uint8_t *restored_signature = NULL;
	size_t signature_len = 0, restored_signature_len = 0, serialized_len = 0;
	unsigned long long remaining_before = 0, remaining_after = 0, remaining_restored = 0;
	unsigned long long total = 0;
	size_t store_calls = 0;
	void *persistence_context = (void *)&store_calls;

	sig = OQS_SIG_STFL_new(alg);
	sk = OQS_SIG_STFL_SECRET_KEY_new(alg);
	restored_sk = OQS_SIG_STFL_SECRET_KEY_new(alg);
	REQUIRE(sig != NULL && sk != NULL && restored_sk != NULL,
	        "LMS round-trip object construction");

	pk = OQS_MEM_malloc(sig->length_public_key);
	signature = OQS_MEM_malloc(sig->length_signature);
	restored_signature = OQS_MEM_malloc(sig->length_signature);
	REQUIRE(pk != NULL && signature != NULL && restored_signature != NULL,
	        "LMS round-trip buffer allocation");

	REQUIRE(OQS_SIG_STFL_keypair(sig, pk, sk) == OQS_SUCCESS,
	        "LMS round-trip keypair");
	OQS_SIG_STFL_SECRET_KEY_SET_store_cb(sk, store_success, persistence_context);

	REQUIRE(OQS_SIG_STFL_sigs_total(sig, &total, sk) == OQS_SUCCESS && total > 1,
	        "LMS round-trip sigs_total");
	REQUIRE(OQS_SIG_STFL_sigs_remaining(sig, &remaining_before, sk) == OQS_SUCCESS,
	        "LMS round-trip initial remaining");

	/* Consume one leaf: the in-memory state advances and the store callback runs. */
	REQUIRE(OQS_SIG_STFL_sign(sig, signature, &signature_len,
	                          message, sizeof(message) - 1U, sk) == OQS_SUCCESS,
	        "LMS round-trip first sign");
	REQUIRE(store_calls == 1, "LMS round-trip store callback invoked once");
	REQUIRE(OQS_SIG_STFL_sigs_remaining(sig, &remaining_after, sk) == OQS_SUCCESS,
	        "LMS round-trip remaining after sign");
	REQUIRE(remaining_after == remaining_before - 1U,
	        "LMS round-trip consumes exactly one leaf");

	/* Export the advanced state and import it into a fresh object. */
	REQUIRE(OQS_SIG_STFL_SECRET_KEY_serialize(&serialized, &serialized_len, sk) == OQS_SUCCESS,
	        "LMS round-trip serialize");
	REQUIRE(OQS_SIG_STFL_SECRET_KEY_deserialize(restored_sk, serialized, serialized_len, persistence_context) == OQS_SUCCESS,
	        "LMS round-trip deserialize");

	/* The consumed state travels with the exported material. */
	REQUIRE(OQS_SIG_STFL_sigs_remaining(sig, &remaining_restored, restored_sk) == OQS_SUCCESS,
	        "LMS round-trip restored remaining");
	CHECK(remaining_restored == remaining_after,
	      "LMS round-trip preserves the consumed-signature state");
	CHECK(restored_sk->context == persistence_context,
	      "LMS round-trip preserves the persistence context");

	/* The restored identity still serves the original public key. */
	OQS_SIG_STFL_SECRET_KEY_SET_store_cb(restored_sk, store_success, persistence_context);
	REQUIRE(OQS_SIG_STFL_sign(sig, restored_signature, &restored_signature_len,
	                          message, sizeof(message) - 1U, restored_sk) == OQS_SUCCESS,
	        "LMS round-trip sign with restored key");
	CHECK(OQS_SIG_STFL_verify(sig, message, sizeof(message) - 1U,
	                          restored_signature, restored_signature_len, pk) == OQS_SUCCESS,
	      "LMS restored key signature verifies against the original public key");
	CHECK(OQS_SIG_STFL_verify(sig, message, sizeof(message) - 1U,
	                          signature, signature_len, pk) == OQS_SUCCESS,
	      "LMS pre-export signature still verifies");

cleanup:
	OQS_MEM_secure_free(serialized, serialized_len);
	OQS_MEM_insecure_free(restored_signature);
	OQS_MEM_insecure_free(signature);
	OQS_MEM_insecure_free(pk);
	OQS_SIG_STFL_SECRET_KEY_free(restored_sk);
	OQS_SIG_STFL_SECRET_KEY_free(sk);
	OQS_SIG_STFL_free(sig);
}

/*
 * When the persistence callback rejects the updated state, signing must fail
 * without delivering a consumable signature and must still release the lock.
 */
static void test_lms_store_failure_contract(void) {
	static const char alg[] = OQS_SIG_STFL_alg_lms_sha256_h5_w8;
	static const uint8_t message[] = "persistence rejection";
	OQS_SIG_STFL *sig = NULL;
	OQS_SIG_STFL_SECRET_KEY *sk = NULL;
	uint8_t *pk = NULL;
	uint8_t *signature = NULL;
	size_t signature_len = 0;
	size_t store_calls = 0;
	pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;

	sig = OQS_SIG_STFL_new(alg);
	sk = OQS_SIG_STFL_SECRET_KEY_new(alg);
	REQUIRE(sig != NULL && sk != NULL, "LMS store-failure object construction");

	pk = OQS_MEM_malloc(sig->length_public_key);
	signature = OQS_MEM_malloc(sig->length_signature);
	REQUIRE(pk != NULL && signature != NULL, "LMS store-failure buffer allocation");

	REQUIRE(OQS_SIG_STFL_keypair(sig, pk, sk) == OQS_SUCCESS,
	        "LMS store-failure keypair");
	OQS_SIG_STFL_SECRET_KEY_SET_store_cb(sk, store_failure, &store_calls);
	attach_counting_lock(sk, &mutex);

	memset(signature, 0xA5, sig->length_signature);
	signature_len = sig->length_signature;
	{
		int acq = sk_lock_acquisitions;
		int rel = sk_lock_releases;
		CHECK(OQS_SIG_STFL_sign(sig, signature, &signature_len,
		                        message, sizeof(message) - 1U, sk) == OQS_ERROR,
		      "LMS sign fails when the secure store rejects the update");
		CHECK(sk_lock_acquisitions == acq + 1 && sk_lock_releases == rel + 1,
		      "LMS store-failure path still releases the lock");
	}
	CHECK(store_calls == 1, "LMS failing store callback invoked once");
	CHECK(signature_len == 0, "LMS store failure reports no signature output");
	CHECK(all_bytes_equal(signature, sig->length_signature, 0),
	      "LMS store failure cleanses the produced signature");
	pthread_mutex_destroy(&mutex);

cleanup:
	OQS_MEM_insecure_free(signature);
	OQS_MEM_insecure_free(pk);
	OQS_SIG_STFL_SECRET_KEY_free(sk);
	OQS_SIG_STFL_free(sig);
}

/*
 * XMSS serialize failure handling and lock discipline, plus the signing
 * persistence contract.
 */
static void test_xmss_sk_handling(void) {
	static const char alg[] = OQS_SIG_STFL_alg_xmss_sha256_h10;
	static const uint8_t message[] = "xmss persistence";
	OQS_SIG_STFL *sig = NULL;
	OQS_SIG_STFL_SECRET_KEY *sk = NULL;
	OQS_SIG_STFL_SECRET_KEY *restored_sk = NULL;
	uint8_t *pk = NULL;
	uint8_t *signature = NULL;
	uint8_t *serialized = NULL;
	size_t signature_len = 0, serialized_len = 0;
	unsigned long long remaining_before = 0, remaining_after = 0, remaining_restored = 0;
	size_t store_calls = 0;
	pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
	void *persistence_context = (void *)&store_calls;

	sig = OQS_SIG_STFL_new(alg);
	sk = OQS_SIG_STFL_SECRET_KEY_new(alg);
	restored_sk = OQS_SIG_STFL_SECRET_KEY_new(alg);
	REQUIRE(sig != NULL && sk != NULL && restored_sk != NULL,
	        "XMSS handling object construction");

	pk = OQS_MEM_malloc(sig->length_public_key);
	signature = OQS_MEM_malloc(sig->length_signature);
	REQUIRE(pk != NULL && signature != NULL, "XMSS handling buffer allocation");

	REQUIRE(OQS_SIG_STFL_keypair(sig, pk, sk) == OQS_SUCCESS,
	        "XMSS handling keypair");
	OQS_SIG_STFL_SECRET_KEY_SET_store_cb(sk, store_success, persistence_context);
	attach_counting_lock(sk, &mutex);

	/* Serialize publishes no partial output and balances the lock. */
	{
		uint8_t *out = (uint8_t *)0x1;
		size_t out_len = (size_t)0xdeadbeef;
		int acq = sk_lock_acquisitions;
		int rel = sk_lock_releases;
		CHECK(OQS_SIG_STFL_SECRET_KEY_serialize(&out, &out_len, sk) == OQS_SUCCESS,
		      "XMSS serialize succeeds on a valid key");
		CHECK(out != NULL && out_len == sig->length_secret_key,
		      "XMSS serialize fills both output parameters");
		CHECK(sk_lock_acquisitions == acq + 1 && sk_lock_releases == rel + 1,
		      "XMSS serialize releases the lock it acquired");
		OQS_MEM_secure_free(out, out_len);
	}

	/* Bad length inputs are rejected without touching the object's state. */
	REQUIRE(OQS_SIG_STFL_SECRET_KEY_serialize(&serialized, &serialized_len, sk) == OQS_SUCCESS,
	        "XMSS baseline serialize");
	CHECK(OQS_SIG_STFL_SECRET_KEY_deserialize(restored_sk, serialized, serialized_len - 1U, NULL) == OQS_ERROR,
	      "XMSS rejects a wrong-length secret-key blob");

	/* A correct restore preserves identity, consumed state and context. */
	REQUIRE(OQS_SIG_STFL_sigs_remaining(sig, &remaining_before, sk) == OQS_SUCCESS,
	        "XMSS initial remaining");
	REQUIRE(OQS_SIG_STFL_sign(sig, signature, &signature_len,
	                          message, sizeof(message) - 1U, sk) == OQS_SUCCESS,
	        "XMSS first sign");
	REQUIRE(store_calls == 1, "XMSS store callback invoked once");
	REQUIRE(OQS_SIG_STFL_sigs_remaining(sig, &remaining_after, sk) == OQS_SUCCESS,
	        "XMSS remaining after sign");
	REQUIRE(remaining_after == remaining_before - 1U, "XMSS consumes one leaf");

	OQS_MEM_secure_free(serialized, serialized_len);
	serialized = NULL;
	serialized_len = 0;
	REQUIRE(OQS_SIG_STFL_SECRET_KEY_serialize(&serialized, &serialized_len, sk) == OQS_SUCCESS,
	        "XMSS serialize after sign");
	REQUIRE(OQS_SIG_STFL_SECRET_KEY_deserialize(restored_sk, serialized, serialized_len, persistence_context) == OQS_SUCCESS,
	        "XMSS deserialize into fresh object");
	REQUIRE(OQS_SIG_STFL_sigs_remaining(sig, &remaining_restored, restored_sk) == OQS_SUCCESS,
	        "XMSS restored remaining");
	CHECK(remaining_restored == remaining_after,
	      "XMSS round-trip preserves the consumed-signature state");
	CHECK(restored_sk->context == persistence_context,
	      "XMSS round-trip preserves the persistence context");
	CHECK(OQS_SIG_STFL_verify(sig, message, sizeof(message) - 1U,
	                          signature, signature_len, pk) == OQS_SUCCESS,
	      "XMSS pre-export signature verifies against the original public key");

	/* A failing store must not deliver a consumable signature. */
	{
		uint8_t *second_signature = OQS_MEM_malloc(sig->length_signature);
		size_t second_len = sig->length_signature;
		size_t failure_calls = 0;
		OQS_SIG_STFL_SECRET_KEY *failure_sk = OQS_SIG_STFL_SECRET_KEY_new(alg);
		REQUIRE(second_signature != NULL && failure_sk != NULL,
		        "XMSS store-failure object construction");
		REQUIRE(OQS_SIG_STFL_keypair(sig, pk, failure_sk) == OQS_SUCCESS,
		        "XMSS store-failure keypair");
		OQS_SIG_STFL_SECRET_KEY_SET_store_cb(failure_sk, store_failure, &failure_calls);
		memset(second_signature, 0xA5, sig->length_signature);
		CHECK(OQS_SIG_STFL_sign(sig, second_signature, &second_len,
		                        message, sizeof(message) - 1U, failure_sk) == OQS_ERROR,
		      "XMSS sign fails when the secure store rejects the update");
		CHECK(failure_calls == 1, "XMSS failing store callback invoked once");
		CHECK(second_len == 0, "XMSS store failure reports no signature output");
		CHECK(all_bytes_equal(second_signature, sig->length_signature, 0),
		      "XMSS store failure cleanses the produced signature");
		OQS_MEM_insecure_free(second_signature);
		OQS_SIG_STFL_SECRET_KEY_free(failure_sk);
	}
	pthread_mutex_destroy(&mutex);

cleanup:
	OQS_MEM_secure_free(serialized, serialized_len);
	OQS_MEM_insecure_free(signature);
	OQS_MEM_insecure_free(pk);
	OQS_SIG_STFL_SECRET_KEY_free(restored_sk);
	OQS_SIG_STFL_SECRET_KEY_free(sk);
	OQS_SIG_STFL_free(sig);
}

#endif /* OQS_STFL_SK_HANDLING_ENABLED */

int main(void) {
	OQS_init();
#ifdef OQS_STFL_SK_HANDLING_ENABLED
	test_lms_deserialize_failure();
	test_lms_roundtrip_preserves_state();
	test_lms_store_failure_contract();
	test_xmss_sk_handling();
	fputs(failures == 0 ? "Ok.\n" : "Failed.\n", stderr);
#else
	fputs("Skipped.\n", stderr);
#endif
	OQS_destroy();
	return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
