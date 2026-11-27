// SPDX-License-Identifier: MIT

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#if defined(_WIN32)
#include <string.h>
#define strcasecmp _stricmp
#else
#include <strings.h>
#endif

#include <oqs/oqs.h>
#include <oqs/sha3.h>
#if OQS_USE_PTHREADS
#include <pthread.h>
#endif

#ifdef OQS_ENABLE_KEM_ML_KEM
#define MLKEM_SECRET_LEN      32
#endif

#include "system_info.c"
#include "test_helpers.h"


#ifdef OQS_ENABLE_KEM_ML_KEM
/* mlkem rejection key testcase */
static bool mlkem_rej_testcase(OQS_KEM *kem, uint8_t *ciphertext, uint8_t *secret_key) {
	// sanity checks
	if ((kem == NULL) || (ciphertext == NULL) || (secret_key == NULL)) {
		fprintf(stderr, "ERROR: inputs NULL!\n");
		return false;
	}
	// Only run tests for ML-KEM
	if (!(strcasecmp(kem->method_name, OQS_KEM_alg_ml_kem_512) == 0 ||
	      strcasecmp(kem->method_name, OQS_KEM_alg_ml_kem_768) == 0 ||
	      strcasecmp(kem->method_name, OQS_KEM_alg_ml_kem_1024) == 0)) {
		return true;
	}
	// Buffer to hold z and c. z is always 32 bytes
	uint8_t *buff_z_c = NULL;
	bool retval = false;
	OQS_STATUS rc;
	int rv;
	size_t length_z_c = 32 + kem->length_ciphertext;
	buff_z_c = OQS_MEM_malloc(length_z_c);
	if (buff_z_c == NULL) {
		fprintf(stderr, "ERROR: OQS_MEM_malloc failed\n");
		return false;
	}
	// Scenario 1: Test rejection key by corrupting the secret key
	secret_key[0] += 1;
	uint8_t shared_secret_r[MLKEM_SECRET_LEN]; // expected output
	uint8_t shared_secret_d[MLKEM_SECRET_LEN]; // calculated output
	memcpy(buff_z_c, &secret_key[kem->length_secret_key - 32], 32);
	memcpy(&buff_z_c[MLKEM_SECRET_LEN], ciphertext, kem->length_ciphertext);
	// Calculate expected secret in case of corrupted cipher: shake256(z || c)
	OQS_SHA3_shake256(shared_secret_r, MLKEM_SECRET_LEN, buff_z_c, length_z_c);
	rc = OQS_KEM_decaps(kem, shared_secret_d, ciphertext, secret_key);
	OQS_TEST_CT_DECLASSIFY(&rc, sizeof(rc));
	if (rc != OQS_SUCCESS) {
		fprintf(stderr, "ERROR: OQS_KEM_decaps failed for rejection testcase scenario 1\n");
		goto cleanup;
	}
	OQS_TEST_CT_DECLASSIFY(shared_secret_d, MLKEM_SECRET_LEN);
	OQS_TEST_CT_DECLASSIFY(shared_secret_r, MLKEM_SECRET_LEN);
	rv = memcmp(shared_secret_d, shared_secret_r, MLKEM_SECRET_LEN);
	if (rv != 0) {
		fprintf(stderr, "ERROR: shared secrets are not equal for rejection key in decapsulation scenario 1\n");
		OQS_print_hex_string("shared_secret_d", shared_secret_d, MLKEM_SECRET_LEN);
		OQS_print_hex_string("shared_secret_r", shared_secret_r, MLKEM_SECRET_LEN);
		goto cleanup;
	}
	secret_key[0] -= 1; // Restore private key
	OQS_MEM_cleanse(buff_z_c, length_z_c); // Reset buffer

	// Scenario 2: Test rejection key by corrupting the ciphertext
	ciphertext[0] += 1;
	memcpy(buff_z_c, &secret_key[kem->length_secret_key - 32], 32);
	memcpy(&buff_z_c[MLKEM_SECRET_LEN], ciphertext, kem->length_ciphertext);

	// Calculate expected secret in case of corrupted cipher: shake256(z || c)
	OQS_SHA3_shake256(shared_secret_r, MLKEM_SECRET_LEN, buff_z_c, length_z_c);
	rc = OQS_KEM_decaps(kem, shared_secret_d, ciphertext, secret_key);
	OQS_TEST_CT_DECLASSIFY(&rc, sizeof(rc));
	if (rc != OQS_SUCCESS) {
		fprintf(stderr, "ERROR: OQS_KEM_decaps failed for rejection testcase scenario 2\n");
		goto cleanup;
	}
	OQS_TEST_CT_DECLASSIFY(shared_secret_d, MLKEM_SECRET_LEN);
	OQS_TEST_CT_DECLASSIFY(shared_secret_r, MLKEM_SECRET_LEN);
	rv = memcmp(shared_secret_d, shared_secret_r, MLKEM_SECRET_LEN);
	if (rv != 0) {
		fprintf(stderr, "ERROR: shared secrets are not equal for rejection key in decapsulation scenario 2\n");
		OQS_print_hex_string("shared_secret_d", shared_secret_d, MLKEM_SECRET_LEN);
		OQS_print_hex_string("shared_secret_r", shared_secret_r, MLKEM_SECRET_LEN);
		goto cleanup;
	}
	ciphertext[0] -= 1; // Restore ciphertext
	retval = true;
cleanup:
	if (buff_z_c) {
		OQS_MEM_secure_free(buff_z_c, length_z_c);
	}
	return retval;
}

/* Resolve the algorithm-specific decapsulation entry point for an ML-KEM
 * instance created through the generic OQS_KEM_new() interface. Returns NULL
 * for non-ML-KEM algorithms or if the variant is not compiled in. */
typedef OQS_STATUS (*mlkem_alg_decaps_fn)(uint8_t *shared_secret, const uint8_t *ciphertext, const uint8_t *secret_key);

static mlkem_alg_decaps_fn mlkem_alg_decaps(const OQS_KEM *kem) {
	if (strcasecmp(kem->method_name, OQS_KEM_alg_ml_kem_512) == 0) {
#if defined(OQS_ENABLE_KEM_ml_kem_512)
		return OQS_KEM_ml_kem_512_decaps;
#else
		return NULL;
#endif
	} else if (strcasecmp(kem->method_name, OQS_KEM_alg_ml_kem_768) == 0) {
#if defined(OQS_ENABLE_KEM_ml_kem_768)
		return OQS_KEM_ml_kem_768_decaps;
#else
		return NULL;
#endif
	} else if (strcasecmp(kem->method_name, OQS_KEM_alg_ml_kem_1024) == 0) {
#if defined(OQS_ENABLE_KEM_ml_kem_1024)
		return OQS_KEM_ml_kem_1024_decaps;
#else
		return NULL;
#endif
	}
	return NULL;
}

/* ML-KEM implicit-rejection binding testcase.
 *
 * FIPS 203 mandates implicit rejection for malformed ciphertexts: decapsulation
 * of an invalid, correctly-sized ciphertext still returns OQS_SUCCESS, but the
 * returned shared secret is the rejection value K' = H(z || c), where z is the
 * 32-byte rejection seed embedded in the recipient's secret key and c is the
 * complete received ciphertext. A success return code therefore does not mean
 * the ciphertext was valid; correctness must be established through the shared
 * secret itself.
 *
 * This test protects the key/ciphertext binding of the rejection material:
 *   1. a valid encapsulation still yields the original shared secret;
 *   2. the rejection value is deterministic for a fixed (key, ciphertext) pair
 *      and equals FIPS 203's H(z || c) construction;
 *   3. the rejection value changes when the ciphertext changes (no fixed or
 *      reused rejection output across ciphertexts);
 *   4. the rejection value changes when the recipient key identity changes
 *      (no reuse of one key's rejection output for another key);
 *   5. the generic OQS_KEM_decaps() entry and the algorithm-specific
 *      OQS_KEM_ml_kem_*_decaps() entry give identical semantics.
 * The caller's ciphertext and secret key buffers are never modified.
 */
static bool mlkem_rej_binding_testcase(OQS_KEM *kem, const uint8_t *ciphertext, const uint8_t *secret_key,
                                       const uint8_t *shared_secret_e) {
	// sanity checks
	if ((kem == NULL) || (ciphertext == NULL) || (secret_key == NULL) || (shared_secret_e == NULL)) {
		fprintf(stderr, "ERROR: inputs NULL!\n");
		return false;
	}
	// Only run tests for ML-KEM
	if (!(strcasecmp(kem->method_name, OQS_KEM_alg_ml_kem_512) == 0 ||
	      strcasecmp(kem->method_name, OQS_KEM_alg_ml_kem_768) == 0 ||
	      strcasecmp(kem->method_name, OQS_KEM_alg_ml_kem_1024) == 0)) {
		return true;
	}
	// ML-KEM shared secrets and rejection seeds are always 32 bytes
	if (kem->length_shared_secret != MLKEM_SECRET_LEN) {
		fprintf(stderr, "ERROR: unexpected ML-KEM shared secret length %zu\n", kem->length_shared_secret);
		return false;
	}

	bool retval = false;
	const size_t ss_len = kem->length_shared_secret;
	const size_t ct_len = kem->length_ciphertext;
	const size_t sk_len = kem->length_secret_key;
	const size_t z_off = sk_len - MLKEM_SECRET_LEN; // z is the final 32 bytes of sk
	const size_t z_c_len = MLKEM_SECRET_LEN + ct_len;

	uint8_t *ct_b = NULL;
	uint8_t *ct_c = NULL;
	uint8_t *z_c = NULL;
	uint8_t *ss_valid = NULL;
	uint8_t *ss_b_1 = NULL;
	uint8_t *ss_b_2 = NULL;
	uint8_t *ss_b_exp = NULL;
	uint8_t *ss_c_1 = NULL;
	uint8_t *ss_c_exp = NULL;
	uint8_t *ss_b_alg = NULL;
	uint8_t *ss_other = NULL;
	uint8_t *ss_other_exp = NULL;

	ct_b = OQS_MEM_malloc(ct_len);
	ct_c = OQS_MEM_malloc(ct_len);
	z_c = OQS_MEM_malloc(z_c_len);
	ss_valid = OQS_MEM_malloc(ss_len);
	ss_b_1 = OQS_MEM_malloc(ss_len);
	ss_b_2 = OQS_MEM_malloc(ss_len);
	ss_b_exp = OQS_MEM_malloc(ss_len);
	ss_c_1 = OQS_MEM_malloc(ss_len);
	ss_c_exp = OQS_MEM_malloc(ss_len);
	ss_b_alg = OQS_MEM_malloc(ss_len);
	ss_other = OQS_MEM_malloc(ss_len);
	ss_other_exp = OQS_MEM_malloc(ss_len);
	if ((ct_b == NULL) || (ct_c == NULL) || (z_c == NULL) ||
	    (ss_valid == NULL) || (ss_b_1 == NULL) || (ss_b_2 == NULL) || (ss_b_exp == NULL) ||
	    (ss_c_1 == NULL) || (ss_c_exp == NULL) || (ss_b_alg == NULL) || (ss_other == NULL) ||
	    (ss_other_exp == NULL)) {
		fprintf(stderr, "ERROR: OQS_MEM_malloc failed\n");
		goto cleanup;
	}

	// A second, independent key identity for the cross-key binding check
	OQS_KEM *kem_other = NULL;
	uint8_t *pk_other = NULL;
	uint8_t *sk_other = NULL;
	kem_other = OQS_KEM_new(kem->method_name);
	if (kem_other == NULL) {
		fprintf(stderr, "ERROR: OQS_KEM_new failed for second key identity\n");
		goto cleanup;
	}
	pk_other = OQS_MEM_malloc(kem_other->length_public_key);
	sk_other = OQS_MEM_malloc(kem_other->length_secret_key);
	if ((pk_other == NULL) || (sk_other == NULL)) {
		fprintf(stderr, "ERROR: OQS_MEM_malloc failed for second key identity\n");
		goto cleanup;
	}
	OQS_STATUS rc;
	rc = OQS_KEM_keypair(kem_other, pk_other, sk_other);
	OQS_TEST_CT_DECLASSIFY(&rc, sizeof(rc));
	if (rc != OQS_SUCCESS) {
		fprintf(stderr, "ERROR: OQS_KEM_keypair failed for second key identity\n");
		goto cleanup;
	}

	/* Build two distinct, correctly-sized invalid ciphertexts. Random byte
	 * strings are invalid with overwhelming probability; force a difference
	 * between them deterministically and make ct_b differ from the valid
	 * ciphertext handed in by the caller. */
	OQS_randombytes(ct_b, ct_len);
	OQS_TEST_CT_DECLASSIFY(ct_b, ct_len);
	memcpy(ct_c, ct_b, ct_len);
	ct_c[0] ^= 0x01;
	OQS_TEST_CT_DECLASSIFY(ct_c, ct_len);
	if (memcmp(ct_b, ciphertext, ct_len) == 0) {
		ct_b[0] ^= 0x01;
		ct_c[0] ^= 0x01; // keep ct_b and ct_c distinct
		OQS_TEST_CT_DECLASSIFY(ct_b, ct_len);
		OQS_TEST_CT_DECLASSIFY(ct_c, ct_len);
	}

	/* Baseline: the legitimate encapsulation keeps producing the original
	 * shared secret, through the generic entry point. */
	rc = OQS_KEM_decaps(kem, ss_valid, ciphertext, secret_key);
	OQS_TEST_CT_DECLASSIFY(&rc, sizeof(rc));
	if (rc != OQS_SUCCESS) {
		fprintf(stderr, "ERROR: OQS_KEM_decaps failed on the valid ciphertext\n");
		goto cleanup;
	}
	OQS_TEST_CT_DECLASSIFY(ss_valid, ss_len);
	OQS_TEST_CT_DECLASSIFY(shared_secret_e, ss_len);
	if (memcmp(ss_valid, shared_secret_e, ss_len) != 0) {
		fprintf(stderr, "ERROR: valid encapsulation no longer yields the original shared secret\n");
		goto cleanup;
	}

	/* Check 1: implicit rejection must not be signalled through the return
	 * code. An invalid, correctly-sized ciphertext still returns OQS_SUCCESS;
	 * the rejection is only observable in the shared secret value. */
	rc = OQS_KEM_decaps(kem, ss_b_1, ct_b, secret_key);
	OQS_TEST_CT_DECLASSIFY(&rc, sizeof(rc));
	if (rc != OQS_SUCCESS) {
		fprintf(stderr, "ERROR: implicit rejection must return OQS_SUCCESS for a correctly-sized invalid ciphertext\n");
		goto cleanup;
	}
	OQS_TEST_CT_DECLASSIFY(ss_b_1, ss_len);
	// A success code is not correctness: the rejection value must not match
	// the shared secret established with the valid ciphertext.
	if (memcmp(ss_b_1, shared_secret_e, ss_len) == 0) {
		fprintf(stderr, "ERROR: rejection output collides with the legitimate shared secret\n");
		goto cleanup;
	}

	/* Check 2: the rejection value must equal FIPS 203's H(z || c), where z
	 * is the rejection seed of this secret key and c is the full ciphertext. */
	memcpy(z_c, &secret_key[z_off], MLKEM_SECRET_LEN);
	memcpy(&z_c[MLKEM_SECRET_LEN], ct_b, ct_len);
	OQS_SHA3_shake256(ss_b_exp, ss_len, z_c, z_c_len);
	OQS_TEST_CT_DECLASSIFY(ss_b_exp, ss_len);
	if (memcmp(ss_b_1, ss_b_exp, ss_len) != 0) {
		fprintf(stderr, "ERROR: rejection output is not H(z || c) of the recipient key and full ciphertext\n");
		OQS_print_hex_string("decaps output", ss_b_1, ss_len);
		OQS_print_hex_string("H(z || c)   ", ss_b_exp, ss_len);
		goto cleanup;
	}

	/* Check 3: determinism for a fixed (key, ciphertext) pair. Repeating the
	 * same invalid decapsulation must give the identical rejection value. */
	rc = OQS_KEM_decaps(kem, ss_b_2, ct_b, secret_key);
	OQS_TEST_CT_DECLASSIFY(&rc, sizeof(rc));
	if (rc != OQS_SUCCESS) {
		fprintf(stderr, "ERROR: repeated implicit rejection did not return OQS_SUCCESS\n");
		goto cleanup;
	}
	OQS_TEST_CT_DECLASSIFY(ss_b_2, ss_len);
	if (memcmp(ss_b_1, ss_b_2, ss_len) != 0) {
		fprintf(stderr, "ERROR: rejection output is not deterministic for a fixed key/ciphertext pair\n");
		goto cleanup;
	}

	/* Check 4: ciphertext binding. The second invalid ciphertext must yield a
	 * different rejection value, and it must again equal H(z || c) computed
	 * from that exact ciphertext - the first rejection output must not be
	 * reused for a different ciphertext. */
	rc = OQS_KEM_decaps(kem, ss_c_1, ct_c, secret_key);
	OQS_TEST_CT_DECLASSIFY(&rc, sizeof(rc));
	if (rc != OQS_SUCCESS) {
		fprintf(stderr, "ERROR: implicit rejection on second ciphertext did not return OQS_SUCCESS\n");
		goto cleanup;
	}
	OQS_TEST_CT_DECLASSIFY(ss_c_1, ss_len);
	memcpy(z_c, &secret_key[z_off], MLKEM_SECRET_LEN);
	memcpy(&z_c[MLKEM_SECRET_LEN], ct_c, ct_len);
	OQS_SHA3_shake256(ss_c_exp, ss_len, z_c, z_c_len);
	OQS_TEST_CT_DECLASSIFY(ss_c_exp, ss_len);
	if (memcmp(ss_c_1, ss_c_exp, ss_len) != 0) {
		fprintf(stderr, "ERROR: rejection output for second ciphertext is not H(z || c)\n");
		goto cleanup;
	}
	if (memcmp(ss_c_1, ss_b_1, ss_len) == 0) {
		fprintf(stderr, "ERROR: rejection output was reused across different ciphertexts\n");
		goto cleanup;
	}

	/* Check 5: key-identity binding. Decapsulating the same invalid ciphertext
	 * under a different secret key must use that key's own rejection seed z;
	 * one key identity's rejection output must never be reused for another. */
	rc = OQS_KEM_decaps(kem_other, ss_other, ct_b, sk_other);
	OQS_TEST_CT_DECLASSIFY(&rc, sizeof(rc));
	if (rc != OQS_SUCCESS) {
		fprintf(stderr, "ERROR: implicit rejection under second key did not return OQS_SUCCESS\n");
		goto cleanup;
	}
	OQS_TEST_CT_DECLASSIFY(ss_other, ss_len);
	memcpy(z_c, &sk_other[kem_other->length_secret_key - MLKEM_SECRET_LEN], MLKEM_SECRET_LEN);
	memcpy(&z_c[MLKEM_SECRET_LEN], ct_b, ct_len);
	OQS_SHA3_shake256(ss_other_exp, ss_len, z_c, z_c_len);
	OQS_TEST_CT_DECLASSIFY(ss_other_exp, ss_len);
	if (memcmp(ss_other, ss_other_exp, ss_len) != 0) {
		fprintf(stderr, "ERROR: rejection output under second key is not H(z_other || c)\n");
		goto cleanup;
	}
	if (memcmp(ss_other, ss_b_1, ss_len) == 0) {
		fprintf(stderr, "ERROR: rejection output was reused across different key identities\n");
		goto cleanup;
	}

	/* Check 6: entry-point equivalence. The algorithm-specific
	 * OQS_KEM_ml_kem_*_decaps() entry must return the same rejection value as
	 * the generic OQS_KEM_decaps() entry on identical inputs. */
	mlkem_alg_decaps_fn alg_decaps = mlkem_alg_decaps(kem);
	if (alg_decaps == NULL) {
		fprintf(stderr, "ERROR: could not resolve algorithm-specific decapsulation entry point\n");
		goto cleanup;
	}
	rc = alg_decaps(ss_b_alg, ct_b, secret_key);
	OQS_TEST_CT_DECLASSIFY(&rc, sizeof(rc));
	if (rc != OQS_SUCCESS) {
		fprintf(stderr, "ERROR: algorithm-specific decaps entry did not return OQS_SUCCESS on invalid ciphertext\n");
		goto cleanup;
	}
	OQS_TEST_CT_DECLASSIFY(ss_b_alg, ss_len);
	if (memcmp(ss_b_alg, ss_b_1, ss_len) != 0) {
		fprintf(stderr, "ERROR: generic and algorithm-specific decaps entries give different rejection outputs\n");
		OQS_print_hex_string("generic entry ", ss_b_1, ss_len);
		OQS_print_hex_string("alg-specific  ", ss_b_alg, ss_len);
		goto cleanup;
	}
	// And identical semantics for the legitimate ciphertext as well
	rc = alg_decaps(ss_b_alg, ciphertext, secret_key);
	OQS_TEST_CT_DECLASSIFY(&rc, sizeof(rc));
	if (rc != OQS_SUCCESS) {
		fprintf(stderr, "ERROR: algorithm-specific decaps entry failed on the valid ciphertext\n");
		goto cleanup;
	}
	OQS_TEST_CT_DECLASSIFY(ss_b_alg, ss_len);
	if (memcmp(ss_b_alg, shared_secret_e, ss_len) != 0) {
		fprintf(stderr, "ERROR: algorithm-specific entry does not recover the original shared secret\n");
		goto cleanup;
	}

	retval = true;

cleanup:
	if (kem_other != NULL) {
		OQS_MEM_secure_free(sk_other, kem_other->length_secret_key);
		OQS_MEM_insecure_free(pk_other);
		OQS_KEM_free(kem_other);
	}
	OQS_MEM_insecure_free(ct_b);
	OQS_MEM_insecure_free(ct_c);
	OQS_MEM_secure_free(z_c, z_c_len);
	OQS_MEM_secure_free(ss_valid, ss_len);
	OQS_MEM_secure_free(ss_b_1, ss_len);
	OQS_MEM_secure_free(ss_b_2, ss_len);
	OQS_MEM_secure_free(ss_b_exp, ss_len);
	OQS_MEM_secure_free(ss_c_1, ss_len);
	OQS_MEM_secure_free(ss_c_exp, ss_len);
	OQS_MEM_secure_free(ss_b_alg, ss_len);
	OQS_MEM_secure_free(ss_other, ss_len);
	OQS_MEM_secure_free(ss_other_exp, ss_len);
	return retval;
}
#endif //OQS_ENABLE_KEM_ML_KEM

typedef struct magic_s {
	uint8_t val[31];
} magic_t;

static OQS_STATUS kem_test_correctness(const char *method_name, bool derand) {

	OQS_KEM *kem = NULL;
	uint8_t *public_key = NULL;
	uint8_t *secret_key = NULL;
	uint8_t *ciphertext = NULL;
	uint8_t *shared_secret_e = NULL;
	uint8_t *shared_secret_d = NULL;
	uint8_t *keypair_seed = NULL;
	uint8_t *encaps_seed = NULL;
	OQS_STATUS rc, ret = OQS_ERROR;
	int rv;

	//The magic numbers are random values.
	//The length of the magic number was chosen to be 31 to break alignment
	magic_t magic;
	OQS_randombytes(magic.val, sizeof(magic_t));

	kem = OQS_KEM_new(method_name);
	if (kem == NULL) {
		fprintf(stderr, "ERROR: OQS_KEM_new failed\n");
		goto err;
	}

	if (!derand) {
		printf("================================================================================\n");
		printf("sample computation for KEM %s\n", kem->method_name);
		printf("Version source: %s\n", kem->alg_version);
		printf("================================================================================\n");
	}

	/* pk, sk, ciphertext, shared secret, and shared secret cmp are needed
	 * regardless of derand or not
	 */
	public_key = OQS_MEM_malloc(kem->length_public_key + 2 * sizeof(magic_t));
	secret_key = OQS_MEM_malloc(kem->length_secret_key + 2 * sizeof(magic_t));
	ciphertext = OQS_MEM_malloc(kem->length_ciphertext + 2 * sizeof(magic_t));
	shared_secret_e = OQS_MEM_malloc(kem->length_shared_secret + 2 * sizeof(magic_t));
	shared_secret_d = OQS_MEM_malloc(kem->length_shared_secret + 2 * sizeof(magic_t));
	if ((public_key == NULL) || (secret_key == NULL) || (ciphertext == NULL) || (shared_secret_e == NULL) || (shared_secret_d == NULL)) {
		fprintf(stderr, "ERROR: OQS_MEM_malloc failed\n");
		goto err;
	}
	memcpy(public_key, magic.val, sizeof(magic_t));
	memcpy(secret_key, magic.val, sizeof(magic_t));
	memcpy(ciphertext, magic.val, sizeof(magic_t));
	memcpy(shared_secret_e, magic.val, sizeof(magic_t));
	memcpy(shared_secret_d, magic.val, sizeof(magic_t));
	public_key += sizeof(magic_t);
	secret_key += sizeof(magic_t);
	ciphertext += sizeof(magic_t);
	shared_secret_e += sizeof(magic_t);
	shared_secret_d += sizeof(magic_t);
	memcpy(public_key + kem->length_public_key, magic.val, sizeof(magic_t));
	memcpy(secret_key + kem->length_secret_key, magic.val, sizeof(magic_t));
	memcpy(ciphertext + kem->length_ciphertext, magic.val, sizeof(magic_t));
	memcpy(shared_secret_e + kem->length_shared_secret, magic.val, sizeof(magic_t));
	memcpy(shared_secret_d + kem->length_shared_secret, magic.val, sizeof(magic_t));

	if (derand) {
		/* keypair_seed and encaps_seed are only needed if derand */
		keypair_seed = malloc(kem->length_keypair_seed + 2 * sizeof(magic_t));
		if (!keypair_seed) {
			fprintf(stderr, "Failed to allocate %zu bytes for keypair seed\n",
			        kem->length_keypair_seed);
			goto err;
		}
		encaps_seed = malloc(kem->length_encaps_seed + 2 * sizeof(magic_t));
		if (!encaps_seed) {
			fprintf(stderr, "Failed to allocate %zu bytes for encaps seed\n",
			        kem->length_encaps_seed);
			goto err;
		}
		memcpy(keypair_seed, magic.val, sizeof(magic_t));
		memcpy(encaps_seed, magic.val, sizeof(magic_t));
		keypair_seed += sizeof(magic_t);
		encaps_seed += sizeof(magic_t);
		memcpy(keypair_seed + kem->length_keypair_seed, magic.val,
		       sizeof(magic_t));
		memcpy(encaps_seed + kem->length_encaps_seed, magic.val,
		       sizeof(magic_t));
	}


	if (derand) {
		// On some systems, getentropy fails if given a zero-length array
		if (kem->length_keypair_seed > 0) {
			OQS_randombytes(keypair_seed, kem->length_keypair_seed);
		}
		rc = OQS_KEM_keypair_derand(kem, public_key, secret_key, keypair_seed);
		OQS_TEST_CT_DECLASSIFY(&rc, sizeof(rc));
		if (kem->length_keypair_seed == 0) {
			// If length_keypair_seed is set to 0 for this KEM scheme, a failure is expected
			if (rc != OQS_ERROR) {
				fprintf(stderr, "ERROR: OQS_KEM_keypair_derand succeeded but expected a failure\n");
				goto err;
			}
			printf("OQS_KEM_keypair_derand failed, as expected\n");
			ret = OQS_SUCCESS;
			goto cleanup;
		} else {
			if (rc != OQS_SUCCESS) {
				fprintf(stderr, "ERROR: OQS_KEM_keypair_derand failed\n");
				goto err;
			}
		}
	} else {
		rc = OQS_KEM_keypair(kem, public_key, secret_key);
		OQS_TEST_CT_DECLASSIFY(&rc, sizeof(rc));
		if (rc != OQS_SUCCESS) {
			fprintf(stderr, "ERROR: OQS_KEM_keypair failed\n");
			goto err;
		}
	}

	OQS_TEST_CT_DECLASSIFY(public_key, kem->length_public_key);
	if (derand) {
		// On some systems, getentropy fails if given a zero-length array
		if (kem->length_encaps_seed > 0) {
			OQS_randombytes(encaps_seed, kem->length_encaps_seed);
		}
		rc = OQS_KEM_encaps_derand(kem, ciphertext, shared_secret_e, public_key, encaps_seed);
		OQS_TEST_CT_DECLASSIFY(&rc, sizeof(rc));
		if (kem->length_encaps_seed == 0) {
			// If length_encaps_seed is set to 0 for this KEM scheme, a failure is expected
			if (rc != OQS_ERROR) {
				fprintf(stderr, "ERROR: OQS_KEM_encaps_derand succeeded but expected a failure\n");
				goto err;
			}
			printf("OQS_KEM_encaps_derand failed, as expected\n");
			ret = OQS_SUCCESS;
			goto cleanup;
		} else {
			if (rc != OQS_SUCCESS) {
				fprintf(stderr, "ERROR: OQS_KEM_encaps_derand failed\n");
				goto err;
			}
		}
	} else {
		rc = OQS_KEM_encaps(kem, ciphertext, shared_secret_e, public_key);
		OQS_TEST_CT_DECLASSIFY(&rc, sizeof(rc));
		if (rc != OQS_SUCCESS) {
			fprintf(stderr, "ERROR: OQS_KEM_encaps failed\n");
			goto err;
		}
	}

	OQS_TEST_CT_DECLASSIFY(ciphertext, kem->length_ciphertext);
	rc = OQS_KEM_decaps(kem, shared_secret_d, ciphertext, secret_key);
	OQS_TEST_CT_DECLASSIFY(&rc, sizeof(rc));
	if (rc != OQS_SUCCESS) {
		fprintf(stderr, "ERROR: OQS_KEM_decaps failed\n");
		goto err;
	}

	OQS_TEST_CT_DECLASSIFY(shared_secret_d, kem->length_shared_secret);
	OQS_TEST_CT_DECLASSIFY(shared_secret_e, kem->length_shared_secret);
	rv = memcmp(shared_secret_e, shared_secret_d, kem->length_shared_secret);
	if (rv != 0) {
		fprintf(stderr, "ERROR: shared secrets are not equal\n");
		OQS_print_hex_string("shared_secret_e", shared_secret_e, kem->length_shared_secret);
		OQS_print_hex_string("shared_secret_d", shared_secret_d, kem->length_shared_secret);
		goto err;
	} else {
		printf("shared secrets are equal\n");
	}

#ifdef OQS_ENABLE_KEM_ML_KEM
	/* check mlkem rejection testcases. returns true for all other kem algos */
	if (false == mlkem_rej_testcase(kem, ciphertext, secret_key)) {
		goto err;
	}
	/* check that the implicit-rejection output stays bound to this secret
	 * key's rejection material and to the full received ciphertext, and that
	 * generic and algorithm-specific entries agree. no-op for other KEMs */
	if (false == mlkem_rej_binding_testcase(kem, ciphertext, secret_key, shared_secret_e)) {
		goto err;
	}
#endif

	// test invalid encapsulation (call should either fail or result in invalid shared secret)
	OQS_randombytes(ciphertext, kem->length_ciphertext);
	OQS_TEST_CT_DECLASSIFY(ciphertext, kem->length_ciphertext);
	rc = OQS_KEM_decaps(kem, shared_secret_d, ciphertext, secret_key);
	OQS_TEST_CT_DECLASSIFY(shared_secret_d, kem->length_shared_secret);
	OQS_TEST_CT_DECLASSIFY(&rc, sizeof(rc));
	if (rc == OQS_SUCCESS && memcmp(shared_secret_e, shared_secret_d, kem->length_shared_secret) == 0) {
		fprintf(stderr, "ERROR: OQS_KEM_decaps succeeded on wrong input\n");
		goto err;
	}

#ifndef OQS_ENABLE_TEST_CONSTANT_TIME
	rv = memcmp(public_key + kem->length_public_key, magic.val, sizeof(magic_t));
	rv |= memcmp(secret_key + kem->length_secret_key, magic.val, sizeof(magic_t));
	rv |= memcmp(ciphertext + kem->length_ciphertext, magic.val, sizeof(magic_t));
	rv |= memcmp(shared_secret_e + kem->length_shared_secret, magic.val, sizeof(magic_t));
	rv |= memcmp(shared_secret_d + kem->length_shared_secret, magic.val, sizeof(magic_t));
	rv |= memcmp(public_key - sizeof(magic_t), magic.val, sizeof(magic_t));
	rv |= memcmp(secret_key - sizeof(magic_t), magic.val, sizeof(magic_t));
	rv |= memcmp(ciphertext - sizeof(magic_t), magic.val, sizeof(magic_t));
	rv |= memcmp(shared_secret_e - sizeof(magic_t), magic.val, sizeof(magic_t));
	rv |= memcmp(shared_secret_d - sizeof(magic_t), magic.val, sizeof(magic_t));
	if (derand) {
		rv |= memcmp(keypair_seed + kem->length_keypair_seed, magic.val, sizeof(magic_t));
		rv |= memcmp(encaps_seed + kem->length_encaps_seed, magic.val, sizeof(magic_t));
		rv |= memcmp(keypair_seed - sizeof(magic_t), magic.val, sizeof(magic_t));
		rv |= memcmp(encaps_seed - sizeof(magic_t), magic.val, sizeof(magic_t));
	}
	if (rv != 0) {
		fprintf(stderr, "ERROR: Magic numbers do not match\n");
		goto err;
	}
#endif

	ret = OQS_SUCCESS;
	goto cleanup;

err:
	ret = OQS_ERROR;

cleanup:
	if ((secret_key) && (kem != NULL)) {
		OQS_MEM_secure_free(secret_key - sizeof(magic_t), kem->length_secret_key + 2 * sizeof(magic_t));
	}
	if ((shared_secret_e) && (kem != NULL)) {
		OQS_MEM_secure_free(shared_secret_e - sizeof(magic_t), kem->length_shared_secret + 2 * sizeof(magic_t));
	}
	if ((shared_secret_d) && (kem != NULL)) {
		OQS_MEM_secure_free(shared_secret_d - sizeof(magic_t), kem->length_shared_secret + 2 * sizeof(magic_t));
	}
	if (public_key) {
		OQS_MEM_insecure_free(public_key - sizeof(magic_t));
	}
	if (ciphertext) {
		OQS_MEM_insecure_free(ciphertext - sizeof(magic_t));
	}
	if ((keypair_seed) && (kem != NULL)) {
		OQS_MEM_secure_free(keypair_seed - sizeof(magic_t), kem->length_keypair_seed + 2 * sizeof(magic_t));
	}
	if ((encaps_seed) && (kem != NULL)) {
		OQS_MEM_secure_free(encaps_seed - sizeof(magic_t), kem->length_encaps_seed + 2 * sizeof(magic_t));
	}
	OQS_KEM_free(kem);

	return ret;
}

#ifdef OQS_ENABLE_TEST_CONSTANT_TIME
static void TEST_KEM_randombytes(uint8_t *random_array, size_t bytes_to_read) {
	// We can't make direct calls to the system randombytes on some platforms,
	// so we have to swap out the OQS_randombytes provider.
	(void)OQS_randombytes_switch_algorithm("system");
	OQS_randombytes(random_array, bytes_to_read);
	OQS_randombytes_custom_algorithm(&TEST_KEM_randombytes);

	// OQS_TEST_CT_CLASSIFY tells Valgrind's memcheck tool to issue a warning if
	// the program branches on any byte that depends on random_array. This helps us
	// identify timing side-channels, as these bytes often contain secret data.
	OQS_TEST_CT_CLASSIFY(random_array, bytes_to_read);
}
#endif

#if OQS_USE_PTHREADS
struct thread_data {
	char *alg_name;
	OQS_STATUS rc;
};

void *test_wrapper(void *arg) {
	struct thread_data *td = arg;
	td->rc = kem_test_correctness(td->alg_name, false);
	if (td->rc == OQS_SUCCESS) {
		// test derandomized operations
		td->rc = kem_test_correctness(td->alg_name, true);
	}
	OQS_thread_stop();
	return NULL;
}
#endif

int main(int argc, char **argv) {
	OQS_STATUS rc;
	OQS_init();

	printf("Testing KEM algorithms using liboqs version %s\n", OQS_version());

	if (argc != 2) {
		fprintf(stderr, "Usage: test_kem algname\n");
		fprintf(stderr, "  algname: ");
		for (size_t i = 0; i < OQS_KEM_algs_length; i++) {
			if (i > 0) {
				fprintf(stderr, ", ");
			}
			fprintf(stderr, "%s", OQS_KEM_alg_identifier(i));
		}
		fprintf(stderr, "\n");
		OQS_destroy();
		return EXIT_FAILURE;
	}

	print_system_info();

	char *alg_name = argv[1];
	if (!OQS_KEM_alg_is_enabled(alg_name)) {
		printf("KEM algorithm %s not enabled!\n", alg_name);
		OQS_destroy();
		return EXIT_FAILURE;
	}

#ifdef OQS_ENABLE_TEST_CONSTANT_TIME
	OQS_randombytes_custom_algorithm(&TEST_KEM_randombytes);
#else
	rc = OQS_randombytes_switch_algorithm("system");
	if (rc != OQS_SUCCESS) {
		printf("Could not generate random data with system RNG\n");
		OQS_destroy();
		return EXIT_FAILURE;
	}
#endif

#if OQS_USE_PTHREADS
#define MAX_LEN_KEM_NAME_ 64
	// don't run Classic McEliece in threads because of large stack usage
	char no_thread_kem_patterns[][MAX_LEN_KEM_NAME_] = { "Classic-McEliece", "HQC-256-" };
	int test_in_thread = 1;
	for (size_t i = 0; i < sizeof(no_thread_kem_patterns) / MAX_LEN_KEM_NAME_; ++i) {
		if (strstr(alg_name, no_thread_kem_patterns[i]) != NULL) {
			test_in_thread = 0;
			break;
		}
	}
	if (test_in_thread) {
		pthread_t thread;
		struct thread_data td;
		td.alg_name = alg_name;
		int trc = pthread_create(&thread, NULL, test_wrapper, &td);
		if (trc) {
			fprintf(stderr, "ERROR: Creating pthread\n");
			OQS_destroy();
			return EXIT_FAILURE;
		}
		pthread_join(thread, NULL);
		rc = td.rc;
	} else {
		rc = kem_test_correctness(alg_name, false);
		if (rc == OQS_SUCCESS) {
			// test with derandomized keygen
			rc = kem_test_correctness(alg_name, true);
		}
	}
#else
	rc = kem_test_correctness(alg_name, false);
	if (rc == OQS_SUCCESS) {
		// test with derandomized keygen
		rc = kem_test_correctness(alg_name, true);
	}
#endif
	if (rc != OQS_SUCCESS) {
		OQS_destroy();
		return EXIT_FAILURE;
	}
	OQS_destroy();
	return EXIT_SUCCESS;
}
