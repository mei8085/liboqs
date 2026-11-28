// SPDX-License-Identifier: MIT

/*
 * Checks that the deterministic NIST DRBG is per thread.
 *
 * Each worker thread seeds the DRBG with its own entropy, then performs a
 * fixed sequence of KEM and signature operations, including saving and
 * restoring the DRBG state in the middle of the sequence. Every thread must
 * obtain exactly the material prescribed by its own seed and call sequence,
 * no matter how the threads interleave. A further thread draws randomness
 * without seeding at all; it must not disturb the workers.
 *
 * The test needs pthreads and the ML-KEM-768 and ML-DSA-65 algorithms; if any
 * of these is unavailable it reports "Skipped." and exits 0.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <oqs/oqs.h>
#include <oqs/rand_nist.h>
#include <oqs/sha3.h>

#if OQS_USE_PTHREADS
#include <pthread.h>
#endif

#if OQS_USE_PTHREADS && defined(OQS_ENABLE_KEM_ml_kem_768) && defined(OQS_ENABLE_SIG_ml_dsa_65)
#define RAND_THREAD_TEST_ENABLED 1
#endif

#ifdef RAND_THREAD_TEST_ENABLED

#define NUM_WORKERS 4
#define NUM_ROUNDS 4
#define DIGEST_LEN 32
#define NOISE_DRAWS 50000
#define MESSAGE_LEN 64

typedef struct {
	pthread_mutex_t mutex;
	pthread_cond_t cond;
	unsigned count;
	unsigned waiting;
	unsigned generation;
} simple_barrier;

static int simple_barrier_init(simple_barrier *barrier, unsigned count) {
	barrier->count = count;
	barrier->waiting = 0;
	barrier->generation = 0;
	if (pthread_mutex_init(&barrier->mutex, NULL) != 0) {
		return -1;
	}
	if (pthread_cond_init(&barrier->cond, NULL) != 0) {
		pthread_mutex_destroy(&barrier->mutex);
		return -1;
	}
	return 0;
}

static void simple_barrier_destroy(simple_barrier *barrier) {
	pthread_cond_destroy(&barrier->cond);
	pthread_mutex_destroy(&barrier->mutex);
}

/* Reusable barrier: every participant leaves only once all have arrived. */
static void simple_barrier_wait(simple_barrier *barrier) {
	unsigned generation;

	pthread_mutex_lock(&barrier->mutex);
	generation = barrier->generation;
	barrier->waiting++;
	if (barrier->waiting == barrier->count) {
		barrier->waiting = 0;
		barrier->generation++;
		pthread_cond_broadcast(&barrier->cond);
	} else {
		while (generation == barrier->generation) {
			pthread_cond_wait(&barrier->cond, &barrier->mutex);
		}
	}
	pthread_mutex_unlock(&barrier->mutex);
}

static void stall(simple_barrier *barrier) {
	if (barrier != NULL) {
		simple_barrier_wait(barrier);
	}
}

/* Deterministic entropy for one (worker, round) pair, 48 bytes as the DRBG requires. */
static void derive_entropy(unsigned worker, unsigned round, uint8_t entropy[48]) {
	for (size_t i = 0; i < 48; i++) {
		entropy[i] = (uint8_t)(worker * 77u + round * 31u + i);
	}
}

static void absorb(OQS_SHA3_sha3_256_inc_ctx *hash, const void *data, size_t len) {
	OQS_SHA3_sha3_256_inc_absorb(hash, (const uint8_t *)data, len);
}

/*
 * Run one fixed sequence of cryptographic operations on the calling thread's
 * DRBG state: seed, KEM keypair, KEM encaps (twice, replaying the state saved
 * in between), KEM decaps, signature keypair, sign and verify. The SHA3-256
 * digest of all produced material is written to digest.
 *
 * With check_state_restore, the second encapsulation must reproduce the first
 * one from the saved state. With a barrier, the thread stalls at three fixed
 * points so that the workers interleave their DRBG use.
 *
 * Returns false and sets *stage on failure. Allocation failure is fatal: the
 * other workers would wait forever at the barrier.
 */
static bool run_sequence(const OQS_KEM *kem, const OQS_SIG *sig, const uint8_t entropy[48],
                         uint8_t digest[DIGEST_LEN], bool check_state_restore,
                         simple_barrier *barrier, const char **stage) {
	uint8_t *public_key = OQS_MEM_malloc(kem->length_public_key);
	uint8_t *secret_key = OQS_MEM_malloc(kem->length_secret_key);
	uint8_t *ciphertext = OQS_MEM_malloc(kem->length_ciphertext);
	uint8_t *ciphertext_replay = OQS_MEM_malloc(kem->length_ciphertext);
	uint8_t *shared_secret = OQS_MEM_malloc(kem->length_shared_secret);
	uint8_t *shared_secret_dec = OQS_MEM_malloc(kem->length_shared_secret);
	uint8_t *shared_secret_replay = OQS_MEM_malloc(kem->length_shared_secret);
	uint8_t *sig_public_key = OQS_MEM_malloc(sig->length_public_key);
	uint8_t *sig_secret_key = OQS_MEM_malloc(sig->length_secret_key);
	uint8_t *signature = OQS_MEM_malloc(sig->length_signature);
	uint8_t message[MESSAGE_LEN];
	uint8_t signature_len_bytes[sizeof(size_t)];
	OQS_SHA3_sha3_256_inc_ctx hash;
	OQS_NIST_DRBG_struct saved_state;
	size_t signature_len = 0;
	bool ok = true;

	*stage = NULL;
	if ((public_key == NULL) || (secret_key == NULL) || (ciphertext == NULL) ||
	    (ciphertext_replay == NULL) || (shared_secret == NULL) || (shared_secret_dec == NULL) ||
	    (shared_secret_replay == NULL) || (sig_public_key == NULL) || (sig_secret_key == NULL) ||
	    (signature == NULL)) {
		fprintf(stderr, "ERROR: out of memory\n");
		exit(EXIT_FAILURE);
	}
	memset(public_key, 0, kem->length_public_key);
	memset(secret_key, 0, kem->length_secret_key);
	memset(ciphertext, 0, kem->length_ciphertext);
	memset(ciphertext_replay, 0, kem->length_ciphertext);
	memset(shared_secret, 0, kem->length_shared_secret);
	memset(shared_secret_dec, 0, kem->length_shared_secret);
	memset(shared_secret_replay, 0, kem->length_shared_secret);
	memset(sig_public_key, 0, sig->length_public_key);
	memset(sig_secret_key, 0, sig->length_secret_key);
	memset(signature, 0, sig->length_signature);
	memset(message, 0x42, sizeof(message));

	OQS_randombytes_nist_kat_init_256bit(entropy, NULL);

	if (OQS_KEM_keypair(kem, public_key, secret_key) != OQS_SUCCESS) {
		ok = false;
		*stage = "KEM keypair";
	}
	stall(barrier);

	if (check_state_restore) {
		OQS_randombytes_nist_kat_get_state(&saved_state);
	}
	if (OQS_KEM_encaps(kem, ciphertext, shared_secret, public_key) != OQS_SUCCESS) {
		ok = false;
		*stage = "KEM encapsulation";
	}
	if (check_state_restore) {
		OQS_randombytes_nist_kat_set_state(&saved_state);
		if (OQS_KEM_encaps(kem, ciphertext_replay, shared_secret_replay, public_key) != OQS_SUCCESS) {
			ok = false;
			*stage = "KEM encapsulation after state restore";
		} else if ((memcmp(ciphertext, ciphertext_replay, kem->length_ciphertext) != 0) ||
		           (memcmp(shared_secret, shared_secret_replay, kem->length_shared_secret) != 0)) {
			ok = false;
			*stage = "KEM material differs after state restore";
		}
	}
	if (OQS_KEM_decaps(kem, shared_secret_dec, ciphertext, secret_key) != OQS_SUCCESS) {
		ok = false;
		*stage = "KEM decapsulation";
	} else if (memcmp(shared_secret, shared_secret_dec, kem->length_shared_secret) != 0) {
		ok = false;
		*stage = "KEM shared secrets differ";
	}
	stall(barrier);

	if (OQS_SIG_keypair(sig, sig_public_key, sig_secret_key) != OQS_SUCCESS) {
		ok = false;
		*stage = "signature keypair";
	}
	stall(barrier);

	if (OQS_SIG_sign(sig, signature, &signature_len, message, sizeof(message), sig_secret_key) != OQS_SUCCESS) {
		ok = false;
		*stage = "signing";
	} else if (OQS_SIG_verify(sig, message, sizeof(message), signature, signature_len, sig_public_key) != OQS_SUCCESS) {
		ok = false;
		*stage = "signature verification";
	}

	memcpy(signature_len_bytes, &signature_len, sizeof(signature_len));
	OQS_SHA3_sha3_256_inc_init(&hash);
	absorb(&hash, public_key, kem->length_public_key);
	absorb(&hash, secret_key, kem->length_secret_key);
	absorb(&hash, ciphertext, kem->length_ciphertext);
	absorb(&hash, shared_secret, kem->length_shared_secret);
	absorb(&hash, sig_public_key, sig->length_public_key);
	absorb(&hash, sig_secret_key, sig->length_secret_key);
	absorb(&hash, signature_len_bytes, sizeof(signature_len_bytes));
	absorb(&hash, signature, signature_len);
	OQS_SHA3_sha3_256_inc_finalize(digest, &hash);

	OQS_MEM_secure_free(secret_key, kem->length_secret_key);
	OQS_MEM_secure_free(shared_secret, kem->length_shared_secret);
	OQS_MEM_secure_free(shared_secret_dec, kem->length_shared_secret);
	OQS_MEM_secure_free(shared_secret_replay, kem->length_shared_secret);
	OQS_MEM_secure_free(sig_secret_key, sig->length_secret_key);
	OQS_MEM_insecure_free(public_key);
	OQS_MEM_insecure_free(ciphertext);
	OQS_MEM_insecure_free(ciphertext_replay);
	OQS_MEM_insecure_free(sig_public_key);
	OQS_MEM_insecure_free(signature);

	return ok;
}

typedef struct {
	unsigned worker;
	const OQS_KEM *kem;
	const OQS_SIG *sig;
	const uint8_t *expected; /* NUM_ROUNDS digests for this worker */
	simple_barrier *barrier;
	bool ok;
	unsigned failed_round;
	char reason[64];
} worker_args;

static void *worker_main(void *arg) {
	worker_args *args = arg;
	uint8_t entropy[48];
	uint8_t digest[DIGEST_LEN];
	const char *stage;

	args->ok = true;
	args->failed_round = 0;
	args->reason[0] = '\0';
	for (unsigned round = 0; round < NUM_ROUNDS; round++) {
		derive_entropy(args->worker, round, entropy);
		stage = NULL;
		if (!run_sequence(args->kem, args->sig, entropy, digest, true, args->barrier, &stage)) {
			args->ok = false;
			args->failed_round = round;
			snprintf(args->reason, sizeof(args->reason), "%s", (stage != NULL) ? stage : "operation");
		}
		if (memcmp(digest, &args->expected[round * DIGEST_LEN], DIGEST_LEN) != 0) {
			args->ok = false;
			args->failed_round = round;
			snprintf(args->reason, sizeof(args->reason), "material differs from the reference");
		}
	}
	OQS_thread_stop();
	return NULL;
}

/* Draws randomness from an unseeded DRBG; must not affect the workers. */
static void *noise_main(void *arg) {
	uint8_t buffer[64];

	(void)arg;
	for (size_t i = 0; i < NOISE_DRAWS; i++) {
		OQS_randombytes(buffer, sizeof(buffer));
	}
	OQS_thread_stop();
	return NULL;
}

#endif /* RAND_THREAD_TEST_ENABLED */

int main(void) {
	OQS_init();
	printf("Testing per-thread deterministic randomness using liboqs version %s\n", OQS_version());

#ifndef RAND_THREAD_TEST_ENABLED
	printf("Skipped: requires pthreads, ML-KEM-768, and ML-DSA-65.\n");
	OQS_destroy();
	return EXIT_SUCCESS;
#else
	OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
	OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
	uint8_t expected[NUM_WORKERS * NUM_ROUNDS * DIGEST_LEN];
	uint8_t entropy[48];
	worker_args args[NUM_WORKERS];
	pthread_t workers[NUM_WORKERS];
	pthread_t noise;
	simple_barrier barrier;
	const char *stage;
	bool ok = true;

	if ((kem == NULL) || (sig == NULL)) {
		fprintf(stderr, "ERROR: ML-KEM-768 or ML-DSA-65 is not enabled\n");
		OQS_KEM_free(kem);
		OQS_SIG_free(sig);
		OQS_destroy();
		return EXIT_FAILURE;
	}

	/* Deterministic randomness for every thread, as the KAT binaries do. */
	OQS_randombytes_custom_algorithm(&OQS_randombytes_nist_kat);

	/* Reference material, computed one sequence at a time on this thread. */
	for (unsigned worker = 0; worker < NUM_WORKERS; worker++) {
		for (unsigned round = 0; round < NUM_ROUNDS; round++) {
			derive_entropy(worker, round, entropy);
			stage = NULL;
			if (!run_sequence(kem, sig, entropy,
			                  &expected[(worker * NUM_ROUNDS + round) * DIGEST_LEN],
			                  true, NULL, &stage)) {
				fprintf(stderr, "ERROR: reference sequence for worker %u round %u failed (%s)\n",
				        worker, round, (stage != NULL) ? stage : "operation");
				ok = false;
			}
		}
	}
	if (memcmp(expected, &expected[NUM_ROUNDS * DIGEST_LEN], DIGEST_LEN) == 0) {
		fprintf(stderr, "ERROR: different seeds produced identical material; the test is inconclusive\n");
		ok = false;
	}

	/*
	 * Repeat the sequences concurrently. The workers stall at fixed points so
	 * that their DRBG use interleaves; the noise thread draws from an unseeded
	 * DRBG at the same time.
	 */
	if (ok) {
		if (simple_barrier_init(&barrier, NUM_WORKERS) != 0) {
			fprintf(stderr, "ERROR: cannot create the thread barrier\n");
			ok = false;
		}
	}
	if (ok) {
		for (unsigned i = 0; i < NUM_WORKERS; i++) {
			args[i].worker = i;
			args[i].kem = kem;
			args[i].sig = sig;
			args[i].expected = &expected[i * NUM_ROUNDS * DIGEST_LEN];
			args[i].barrier = &barrier;
			args[i].ok = false;
			if (pthread_create(&workers[i], NULL, worker_main, &args[i]) != 0) {
				fprintf(stderr, "ERROR: cannot create worker thread %u\n", i);
				exit(EXIT_FAILURE);
			}
		}
		if (pthread_create(&noise, NULL, noise_main, NULL) != 0) {
			fprintf(stderr, "ERROR: cannot create the noise thread\n");
			exit(EXIT_FAILURE);
		}
		for (unsigned i = 0; i < NUM_WORKERS; i++) {
			pthread_join(workers[i], NULL);
		}
		pthread_join(noise, NULL);
		simple_barrier_destroy(&barrier);

		for (unsigned i = 0; i < NUM_WORKERS; i++) {
			if (!args[i].ok) {
				fprintf(stderr, "ERROR: worker %u round %u: %s\n", i, args[i].failed_round, args[i].reason);
				ok = false;
			}
		}
	}

	OQS_KEM_free(kem);
	OQS_SIG_free(sig);
	OQS_destroy();

	if (!ok) {
		fprintf(stderr, "FAILED\n");
		return EXIT_FAILURE;
	}
	printf("PASSED\n");
	return EXIT_SUCCESS;
#endif
}
