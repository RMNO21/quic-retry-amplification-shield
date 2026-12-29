/*
 * Native C11 / OpenSSL 3 hot-path benchmark for QUIC-Retry-Amplification-Shield.
 * Compile: gcc -O3 -Wall -Wextra -std=c11 native/quic_crypto_bench.c -lcrypto -lm -o native/quic_crypto_bench
 * Emits raw JSON telemetry on stdout (20 trials x samples_per_trial, post-warmup).
 */
#define _POSIX_C_SOURCE 200809L

#include <math.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define DEFAULT_TRIALS 20
#define DEFAULT_SAMPLES 1000
#define DEFAULT_WARMUP 100
#define PKT_LEN 1200

static inline double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

static double percentile(const double *sorted, int n, double pct) {
    if (n <= 0) return 0.0;
    if (n == 1) return sorted[0];
    double pos = (pct / 100.0) * (double)(n - 1);
    int lo = (int)floor(pos);
    int hi = lo + 1;
    if (hi >= n) hi = n - 1;
    double frac = pos - (double)lo;
    return sorted[lo] * (1.0 - frac) + sorted[hi] * frac;
}

static void emit_stats(const char *op, const char *suite,
                       const double *all_samples, int total,
                       const double *trial_means, int trials,
                       int comma) {
    double *sorted = (double *)malloc((size_t)total * sizeof(double));
    if (!sorted) exit(2);
    memcpy(sorted, all_samples, (size_t)total * sizeof(double));
    qsort(sorted, (size_t)total, sizeof(double), cmp_double);

    double sum = 0.0;
    for (int i = 0; i < total; i++) sum += all_samples[i];
    double mean = sum / (double)total;

    double tsum = 0.0;
    for (int i = 0; i < trials; i++) tsum += trial_means[i];
    double tmean = tsum / (double)trials;
    double tvar = 0.0;
    for (int i = 0; i < trials; i++) {
        double d = trial_means[i] - tmean;
        tvar += d * d;
    }
    double tstd = (trials > 1) ? sqrt(tvar / (double)(trials - 1)) : 0.0;
    /* t_{0.975, df=19} = 2.093024054 */
    double tcrit = (trials == 20) ? 2.093024054 : 1.96;
    double hw = (trials > 1) ? (tcrit * tstd / sqrt((double)trials)) : 0.0;

    double p50 = percentile(sorted, total, 50.0);
    double p95 = percentile(sorted, total, 95.0);
    double p99 = percentile(sorted, total, 99.0);
    double ops = (mean > 0.0) ? (1e6 / mean) : 0.0;

    printf("    {\"operation\": \"%s\", \"suite\": \"%s\", \"trials\": %d, "
           "\"samples_per_trial\": %d, \"mean_us\": %.4f, "
           "\"ci95_t_low_us\": %.4f, \"ci95_t_high_us\": %.4f, "
           "\"p50_us\": %.4f, \"p95_us\": %.4f, \"p99_us\": %.4f, "
           "\"throughput_ops_s\": %.1f}%s\n",
           op, suite, trials, total / trials, mean,
           tmean - hw, tmean + hw, p50, p95, p99, ops, comma ? "," : "");
    free(sorted);
}

static int hkdf_extract_sha256(const uint8_t *salt, size_t salt_len,
                               const uint8_t *ikm, size_t ikm_len,
                               uint8_t out[32]) {
    unsigned int out_len = 32;
    return HMAC(EVP_sha256(), salt, (int)salt_len, ikm, ikm_len, out, &out_len) != NULL;
}

static int hkdf_expand_label(const uint8_t secret[32], const char *label,
                             uint8_t *out, size_t out_len) {
    /* RFC 8446 / RFC 9001 HKDF-Expand-Label with empty context */
    uint8_t info[64];
    size_t l_len = strlen(label);
    size_t idx = 0;
    info[idx++] = (uint8_t)((out_len >> 8) & 0xFF);
    info[idx++] = (uint8_t)(out_len & 0xFF);
    info[idx++] = (uint8_t)(6 + l_len);
    memcpy(info + idx, "tls13 ", 6);
    idx += 6;
    memcpy(info + idx, label, l_len);
    idx += l_len;
    info[idx++] = 0; /* context length = 0 */

    /* Single-block HMAC-SHA256 (out_len <= 32) */
    uint8_t buf[65];
    memcpy(buf, info, idx);
    buf[idx] = 0x01;
    uint8_t digest[32];
    unsigned int dlen = 32;
    if (!HMAC(EVP_sha256(), secret, 32, buf, idx + 1, digest, &dlen)) return 0;
    memcpy(out, digest, out_len);
    return 1;
}

static void bench_aead_pair(const EVP_CIPHER *cipher, int key_len,
                            const char *suite_name, int trials, int samples, int warmup,
                            int trailing_comma) {
    uint8_t key[32], nonce[12], aad[32], pt[PKT_LEN], ct[PKT_LEN + 32], dec[PKT_LEN], tag[16];
    memset(key, 0x42, sizeof(key));
    memset(nonce, 0x11, sizeof(nonce));
    memset(aad, 0xAA, sizeof(aad));
    memset(pt, 0x55, sizeof(pt));

    int total = trials * samples;
    double *seal_all = (double *)malloc((size_t)total * sizeof(double));
    double *open_all = (double *)malloc((size_t)total * sizeof(double));
    double *seal_tm = (double *)malloc((size_t)trials * sizeof(double));
    double *open_tm = (double *)malloc((size_t)trials * sizeof(double));

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) exit(3);

    int outl = 0, finl = 0;
    /* Warmup */
    for (int i = 0; i < warmup; i++) {
        EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL);
        EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce);
        EVP_EncryptUpdate(ctx, NULL, &outl, aad, 32);
        EVP_EncryptUpdate(ctx, ct, &outl, pt, PKT_LEN);
        EVP_EncryptFinal_ex(ctx, ct + outl, &finl);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag);
    }

    int idx = 0;
    for (int t = 0; t < trials; t++) {
        double ts = 0.0;
        for (int s = 0; s < samples; s++) {
            nonce[11] = (uint8_t)(s & 0xFF);
            double t0 = now_us();
            EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL);
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL);
            EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce);
            EVP_EncryptUpdate(ctx, NULL, &outl, aad, 32);
            EVP_EncryptUpdate(ctx, ct, &outl, pt, PKT_LEN);
            EVP_EncryptFinal_ex(ctx, ct + outl, &finl);
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag);
            double dt = now_us() - t0;
            seal_all[idx++] = dt;
            ts += dt;
        }
        seal_tm[t] = ts / (double)samples;
    }

    /* Prepare ciphertext/tag for open with fixed nonce */
    nonce[11] = 0x77;
    EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL);
    EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce);
    EVP_EncryptUpdate(ctx, NULL, &outl, aad, 32);
    EVP_EncryptUpdate(ctx, ct, &outl, pt, PKT_LEN);
    EVP_EncryptFinal_ex(ctx, ct + outl, &finl);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag);

    for (int i = 0; i < warmup; i++) {
        EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL);
        EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce);
        EVP_DecryptUpdate(ctx, NULL, &outl, aad, 32);
        EVP_DecryptUpdate(ctx, dec, &outl, ct, PKT_LEN);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag);
        volatile int ok = EVP_DecryptFinal_ex(ctx, dec + outl, &finl);
        (void)ok;
    }

    idx = 0;
    for (int t = 0; t < trials; t++) {
        double ts = 0.0;
        for (int s = 0; s < samples; s++) {
            double t0 = now_us();
            EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL);
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL);
            EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce);
            EVP_DecryptUpdate(ctx, NULL, &outl, aad, 32);
            EVP_DecryptUpdate(ctx, dec, &outl, ct, PKT_LEN);
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag);
            int ok = EVP_DecryptFinal_ex(ctx, dec + outl, &finl);
            double dt = now_us() - t0;
            if (ok != 1) {
                fprintf(stderr, "AEAD verify failed for %s\n", suite_name);
                exit(4);
            }
            open_all[idx++] = dt;
            ts += dt;
        }
        open_tm[t] = ts / (double)samples;
    }

    emit_stats("aead_seal_1200b", suite_name, seal_all, total, seal_tm, trials, 1);
    emit_stats("aead_open_1200b", suite_name, open_all, total, open_tm, trials, trailing_comma);

    (void)key_len;
    EVP_CIPHER_CTX_free(ctx);
    free(seal_all);
    free(open_all);
    free(seal_tm);
    free(open_tm);
}

static void bench_retry_tag_verify(int trials, int samples, int warmup) {
    /* RFC 9001 Sec. 5.8 v1 Retry Integrity Key & Nonce */
    static const uint8_t retry_key[16] = {
        0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
        0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e
    };
    static const uint8_t retry_nonce[12] = {
        0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2,
        0x23, 0x98, 0x25, 0xbb
    };
    uint8_t pseudo[104], tag[16], dummy[16];
    memset(pseudo, 0x33, sizeof(pseudo));
    int outl = 0, finl = 0;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL);
    EVP_EncryptInit_ex(ctx, NULL, NULL, retry_key, retry_nonce);
    EVP_EncryptUpdate(ctx, NULL, &outl, pseudo, sizeof(pseudo));
    EVP_EncryptFinal_ex(ctx, dummy, &finl);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag);

    for (int i = 0; i < warmup; i++) {
        EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL);
        EVP_DecryptInit_ex(ctx, NULL, NULL, retry_key, retry_nonce);
        EVP_DecryptUpdate(ctx, NULL, &outl, pseudo, sizeof(pseudo));
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag);
        volatile int ok = EVP_DecryptFinal_ex(ctx, dummy, &finl);
        (void)ok;
    }

    int total = trials * samples;
    double *all = (double *)malloc((size_t)total * sizeof(double));
    double *tm = (double *)malloc((size_t)trials * sizeof(double));
    int idx = 0;
    for (int t = 0; t < trials; t++) {
        double ts = 0.0;
        for (int s = 0; s < samples; s++) {
            double t0 = now_us();
            EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL);
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL);
            EVP_DecryptInit_ex(ctx, NULL, NULL, retry_key, retry_nonce);
            EVP_DecryptUpdate(ctx, NULL, &outl, pseudo, sizeof(pseudo));
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag);
            int ok = EVP_DecryptFinal_ex(ctx, dummy, &finl);
            double dt = now_us() - t0;
            if (ok != 1) exit(5);
            all[idx++] = dt;
            ts += dt;
        }
        tm[t] = ts / (double)samples;
    }
    emit_stats("retry_tag_verify", "aes128_gcm", all, total, tm, trials, 1);
    EVP_CIPHER_CTX_free(ctx);
    free(all);
    free(tm);
}

static void bench_derive_initial_keys(int trials, int samples, int warmup) {
    static const uint8_t salt_v1[20] = {
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
        0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a
    };
    uint8_t dcid[8] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
    uint8_t init_sec[32], cli_sec[32], srv_sec[32];
    uint8_t ck[16], civ[12], chp[16], sk[16], siv[12], shp[16];

    for (int i = 0; i < warmup; i++) {
        hkdf_extract_sha256(salt_v1, 20, dcid, 8, init_sec);
        hkdf_expand_label(init_sec, "client in", cli_sec, 32);
        hkdf_expand_label(init_sec, "server in", srv_sec, 32);
        hkdf_expand_label(cli_sec, "quic key", ck, 16);
        hkdf_expand_label(cli_sec, "quic iv", civ, 12);
        hkdf_expand_label(cli_sec, "quic hp", chp, 16);
        hkdf_expand_label(srv_sec, "quic key", sk, 16);
        hkdf_expand_label(srv_sec, "quic iv", siv, 12);
        hkdf_expand_label(srv_sec, "quic hp", shp, 16);
    }

    int total = trials * samples;
    double *all = (double *)malloc((size_t)total * sizeof(double));
    double *tm = (double *)malloc((size_t)trials * sizeof(double));
    int idx = 0;
    for (int t = 0; t < trials; t++) {
        double ts = 0.0;
        for (int s = 0; s < samples; s++) {
            dcid[7] = (uint8_t)(s & 0xFF);
            double t0 = now_us();
            hkdf_extract_sha256(salt_v1, 20, dcid, 8, init_sec);
            hkdf_expand_label(init_sec, "client in", cli_sec, 32);
            hkdf_expand_label(init_sec, "server in", srv_sec, 32);
            hkdf_expand_label(cli_sec, "quic key", ck, 16);
            hkdf_expand_label(cli_sec, "quic iv", civ, 12);
            hkdf_expand_label(cli_sec, "quic hp", chp, 16);
            hkdf_expand_label(srv_sec, "quic key", sk, 16);
            hkdf_expand_label(srv_sec, "quic iv", siv, 12);
            hkdf_expand_label(srv_sec, "quic hp", shp, 16);
            double dt = now_us() - t0;
            all[idx++] = dt;
            ts += dt;
        }
        tm[t] = ts / (double)samples;
    }
    emit_stats("derive_initial_keys", "hkdf_sha256", all, total, tm, trials, 0);
    free(all);
    free(tm);
}

int main(int argc, char **argv) {
    int trials = (argc > 1) ? atoi(argv[1]) : DEFAULT_TRIALS;
    int samples = (argc > 2) ? atoi(argv[2]) : DEFAULT_SAMPLES;
    int warmup = (argc > 3) ? atoi(argv[3]) : DEFAULT_WARMUP;
    if (trials < 2) trials = 2;
    if (samples < 10) samples = 10;

    printf("{\n");
    printf("  \"openssl_version\": \"%s\",\n", OpenSSL_version(OPENSSL_VERSION));
    printf("  \"compiler\": \"gcc -O3 -std=c11 -lcrypto\",\n");
    printf("  \"payload_bytes\": %d,\n", PKT_LEN);
    printf("  \"results\": [\n");
    bench_aead_pair(EVP_aes_128_gcm(), 16, "aes128_gcm", trials, samples, warmup, 1);
    bench_aead_pair(EVP_aes_256_gcm(), 32, "aes256_gcm", trials, samples, warmup, 1);
    bench_aead_pair(EVP_chacha20_poly1305(), 32, "chacha20_poly1305", trials, samples, warmup, 1);
    bench_retry_tag_verify(trials, samples, warmup);
    bench_derive_initial_keys(trials, samples, warmup);
    printf("  ]\n");
    printf("}\n");
    return 0;
}
