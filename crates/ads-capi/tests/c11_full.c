#if defined(_WIN32)
#include <windows.h>
#else
#include <pthread.h>
#endif

#include "angryscan.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                             \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__,  \
                    #cond);                                                     \
            return 1;                                                           \
        }                                                                       \
    } while (0)

#define WORKER_CHECK(cond)                                                      \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "WORKER CHECK FAILED at %s:%d: %s\n", __FILE__,     \
                    __LINE__, #cond);                                           \
            args->failed = 1;                                                   \
            return 0;                                                           \
        }                                                                       \
    } while (0)

static int hex_nibble(char c, uint8_t* out) {
    if (c >= '0' && c <= '9') {
        *out = (uint8_t)(c - '0');
        return 1;
    }
    if (c >= 'a' && c <= 'f') {
        *out = (uint8_t)(10 + (c - 'a'));
        return 1;
    }
    if (c >= 'A' && c <= 'F') {
        *out = (uint8_t)(10 + (c - 'A'));
        return 1;
    }
    return 0;
}

static int load_pubkey_hex_file(const char* path, ads_pubkey_t* out_pk) {
    FILE* f = fopen(path, "rb");
    if (!f) {
        return 0;
    }
    uint8_t raw[128];
    size_t len = fread(raw, 1, sizeof(raw), f);
    fclose(f);
    while (len > 0 && (raw[len - 1] == '\n' || raw[len - 1] == '\r')) {
        len--;
    }
    if (len != 64) {
        return 0;
    }
    for (size_t i = 0; i < 32; i++) {
        uint8_t hi = 0;
        uint8_t lo = 0;
        if (!hex_nibble((char)raw[i * 2], &hi) ||
            !hex_nibble((char)raw[i * 2 + 1], &lo)) {
            return 0;
        }
        out_pk->bytes[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

typedef struct worker_args_t {
    const ads_plan_t* plan;
    uint16_t card_plan_id;
    uint16_t custom_plan_id;
    uint16_t inn_plan_id;
    uint16_t sec_plan_id;
    int failed;
} worker_args_t;

static int run_worker_body(worker_args_t* args) {
    ads_scratch_t* scratch = NULL;
    if (ads_scratch_new(args->plan, 0, &scratch) != ADS_OK || scratch == NULL) {
        return 0;
    }

    const char* text =
        "card 4276 3800 1234 5679 and CORP-391827 and TOK-A1B2C3D4 and 500100732259";
    const char* rec_inn = "500100732259";
    const char* rec_notes = "500100732259";
    ads_field_t fields[2] = {
        {(const uint8_t*)"inn", 3, (const uint8_t*)rec_inn, strlen(rec_inn)},
        {(const uint8_t*)"notes", 5, (const uint8_t*)rec_notes, strlen(rec_notes)},
    };

    for (int iter = 0; iter < 15; iter++) {
        ads_findings_t* tf = NULL;
        WORKER_CHECK(ads_scan_text(args->plan, scratch, (const uint8_t*)text,
                                   strlen(text), &tf) == ADS_OK);
        WORKER_CHECK(ads_findings_len(tf) == 3);

        int saw_card = 0;
        int saw_custom = 0;
        int saw_sec = 0;
        for (size_t i = 0; i < 3; i++) {
            ads_finding_view_t v;
            WORKER_CHECK(ads_findings_get(tf, i, &v) == ADS_OK);
            WORKER_CHECK(v.field_index == ADS_FIELD_INDEX_NONE);

            uint8_t key_buf[64] = {0};
            size_t key_len = 0;
            WORKER_CHECK(ads_plan_detector_key(args->plan, v.detector_id, key_buf,
                                               sizeof(key_buf), &key_len) == ADS_OK);

            if (v.detector_id == args->card_plan_id) {
                saw_card = 1;
                WORKER_CHECK(key_len == 8 && memcmp(key_buf, "card.pan", 8) == 0);
                WORKER_CHECK(v.severity == ADS_SEVERITY_CRITICAL);
                WORKER_CHECK(v.flags == 0);
                WORKER_CHECK(v.validator_strength == ADS_STRENGTH_CHECKSUM_CRYPTO);
            } else if (v.detector_id == args->custom_plan_id) {
                saw_custom = 1;
                WORKER_CHECK(key_len == 14 &&
                             memcmp(key_buf, "custom.corp_id", 14) == 0);
                WORKER_CHECK((v.flags & ADS_FLAG_UNVERIFIED_PLUGIN_ERROR) != 0);
                WORKER_CHECK(v.validator_strength == ADS_STRENGTH_STRUCTURAL);
            } else if (v.detector_id == args->sec_plan_id) {
                saw_sec = 1;
                WORKER_CHECK(key_len == 13 &&
                             memcmp(key_buf, "sec.api_token", 13) == 0);
                WORKER_CHECK(v.flags == 0);
            }
        }
        WORKER_CHECK(saw_card && saw_custom && saw_sec);
        ads_findings_free(tf);

        ads_findings_t* rf = NULL;
        WORKER_CHECK(ads_scan_record(args->plan, scratch, fields, 2, &rf) == ADS_OK);
        WORKER_CHECK(ads_findings_len(rf) == 1);
        ads_finding_view_t rv;
        WORKER_CHECK(ads_findings_get(rf, 0, &rv) == ADS_OK);
        WORKER_CHECK(rv.detector_id == args->inn_plan_id);
        WORKER_CHECK(rv.field_index == 0);
        WORKER_CHECK(rv.validator_strength == ADS_STRENGTH_CHECKSUM_CRYPTO);
        ads_findings_free(rf);
    }

    ads_scratch_free(scratch);
    return 1;
}

#if defined(_WIN32)
static DWORD WINAPI worker_thread_win(LPVOID raw) {
    worker_args_t* args = (worker_args_t*)raw;
    if (!run_worker_body(args)) {
        args->failed = 1;
    }
    return 0;
}
#else
static void* worker_thread_posix(void* raw) {
    worker_args_t* args = (worker_args_t*)raw;
    if (!run_worker_body(args)) {
        args->failed = 1;
    }
    return NULL;
}
#endif

int main(int argc, char** argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <fixture.adspack> <fixture.pub>\n", argv[0]);
        return 2;
    }
    const char* pack_path = argv[1];
    const char* pub_path = argv[2];

    CHECK(ads_abi_version() == 1u);
    CHECK(ads_findings_len(NULL) == 0);
    ads_plan_free(NULL);
    ads_scratch_free(NULL);
    ads_findings_free(NULL);

    ads_pubkey_t valid_pk;
    CHECK(load_pubkey_hex_file(pub_path, &valid_pk));

    ads_pack_t* pack = NULL;
    CHECK(ads_pack_load_file(pack_path, &valid_pk, 1, ADS_TRUST_REPLACE_BUILTIN, &pack) ==
          ADS_OK);
    CHECK(pack != NULL);

    /* Pack has 5 detectors including pcre2; sec.api_token is at pack_id 4 */
    size_t pack_count = 0;
    CHECK(ads_pack_detector_count(pack, &pack_count) == ADS_OK);
    CHECK(pack_count == 5);
    uint16_t sec_pack_id = 0;
    CHECK(ads_pack_find_detector(pack, (const uint8_t*)"sec.api_token", 13, &sec_pack_id) ==
          ADS_OK);
    CHECK(sec_pack_id == 4);

    /* Compile plan, then free pack immediately to prove Arc ownership */
    ads_plan_t* plan = NULL;
    ads_plan_t* plan2 = NULL;
    CHECK(ads_plan_new(NULL, &plan) == ADS_ERR_INVALID_ARGUMENT);
    CHECK(ads_plan_new(pack, NULL) == ADS_ERR_INVALID_ARGUMENT);
    CHECK(ads_plan_new(pack, &plan) == ADS_OK);
    CHECK(ads_plan_new(pack, &plan2) == ADS_OK);
    ads_pack_free(pack);
    pack = NULL;

    /* Plan skips ru.passport.pcre2 -> count == 4, sec.api_token shifts 4 -> 3 */
    size_t plan_count = 0;
    CHECK(ads_plan_detector_count(plan, &plan_count) == ADS_OK);
    CHECK(plan_count == 4);

    uint16_t card_plan_id = 0xFFFFu;
    uint16_t custom_plan_id = 0xFFFFu;
    uint16_t inn_plan_id = 0xFFFFu;
    uint16_t sec_plan_id = 0xFFFFu;
    uint16_t pcre2_plan_id = 0xFFFFu;
    CHECK(ads_plan_find_detector(plan, (const uint8_t*)"card.pan", 8, &card_plan_id) ==
          ADS_OK);
    CHECK(ads_plan_find_detector(plan, (const uint8_t*)"custom.corp_id", 14,
                                 &custom_plan_id) == ADS_OK);
    CHECK(ads_plan_find_detector(plan, (const uint8_t*)"ru.inn.12", 9, &inn_plan_id) ==
          ADS_OK);
    CHECK(ads_plan_find_detector(plan, (const uint8_t*)"sec.api_token", 13,
                                 &sec_plan_id) == ADS_OK);
    CHECK(ads_plan_find_detector(plan, (const uint8_t*)"ru.passport.pcre2", 17,
                                 &pcre2_plan_id) == ADS_ERR_DETECTOR_NOT_FOUND);
    CHECK(card_plan_id == 0 && custom_plan_id == 1 && inn_plan_id == 2 && sec_plan_id == 3);

    size_t key_len = 0;
    uint8_t key_buf[32] = {0};
    CHECK(ads_plan_detector_key(plan, sec_plan_id, NULL, 0, &key_len) ==
          ADS_ERR_BUFFER_TOO_SMALL);
    CHECK(key_len == 13);
    CHECK(ads_plan_detector_key(plan, sec_plan_id, key_buf, sizeof(key_buf), &key_len) ==
          ADS_OK);
    CHECK(key_len == 13 && memcmp(key_buf, "sec.api_token", 13) == 0);

    /* Scratch budget checks */
    ads_scratch_t* too_small_scratch = NULL;
    CHECK(ads_scratch_new(plan, 100, &too_small_scratch) == ADS_ERR_RESOURCE_LIMIT);
    CHECK(too_small_scratch == NULL);

    /* Multi-threaded parallel scanning with shared plan + per-thread scratch */
    worker_args_t wargs[4];
#if defined(_WIN32)
    HANDLE threads[4];
#else
    pthread_t threads[4];
#endif
    for (int t = 0; t < 4; t++) {
        wargs[t].plan = plan;
        wargs[t].card_plan_id = card_plan_id;
        wargs[t].custom_plan_id = custom_plan_id;
        wargs[t].inn_plan_id = inn_plan_id;
        wargs[t].sec_plan_id = sec_plan_id;
        wargs[t].failed = 0;
#if defined(_WIN32)
        threads[t] = CreateThread(NULL, 0, worker_thread_win, &wargs[t], 0, NULL);
        CHECK(threads[t] != NULL);
#else
        CHECK(pthread_create(&threads[t], NULL, worker_thread_posix, &wargs[t]) == 0);
#endif
    }
    for (int t = 0; t < 4; t++) {
#if defined(_WIN32)
        WaitForSingleObject(threads[t], INFINITE);
        CloseHandle(threads[t]);
#else
        CHECK(pthread_join(threads[t], NULL) == 0);
#endif
        CHECK(wargs[t].failed == 0);
    }

    /* Plan mismatch check */
    ads_scratch_t* scratch = NULL;
    CHECK(ads_scratch_new(plan, 0, &scratch) == ADS_OK);
    ads_findings_t* findings = NULL;
    CHECK(ads_scan_text(plan2, scratch, (const uint8_t*)"hello", 5, &findings) ==
          ADS_ERR_INVALID_ARGUMENT);
    ads_plan_free(plan2);

    /* Dense candidate input (>= 256 candidates) overflows 4096 B scratch -> ADS_ERR_RESOURCE_LIMIT */
    ads_scratch_t* min_scratch = NULL;
    CHECK(ads_scratch_new(plan, ADS_SCRATCH_MIN_BYTES, &min_scratch) == ADS_OK);
    const char* token = "TOK-A1B2C3D4 ";
    size_t token_len = strlen(token);
    size_t repeats = 300;
    char* dense = (char*)malloc(repeats * token_len + 1);
    CHECK(dense != NULL);
    for (size_t i = 0; i < repeats; i++) {
        memcpy(dense + i * token_len, token, token_len);
    }
    dense[repeats * token_len] = '\0';
    ads_findings_t* dense_findings = NULL;
    CHECK(ads_scan_text(plan, min_scratch, (const uint8_t*)dense, repeats * token_len,
                        &dense_findings) == ADS_ERR_RESOURCE_LIMIT);
    free(dense);
    ads_scratch_free(min_scratch);

    /* Empty text scan with (NULL, 0) + findings lifetime outliving plan and scratch */
    CHECK(ads_scan_text(plan, scratch, NULL, 0, &findings) == ADS_OK);
    CHECK(ads_findings_len(findings) == 0);
    ads_findings_free(findings);

    const char* sample = "pay 4276 3800 1234 5679 now";
    CHECK(ads_scan_text(plan, scratch, (const uint8_t*)sample, strlen(sample), &findings) ==
          ADS_OK);
    ads_scratch_free(scratch);
    ads_plan_free(plan);
    scratch = NULL;
    plan = NULL;

    CHECK(ads_findings_len(findings) == 1);
    ads_finding_view_t view;
    CHECK(ads_findings_get(findings, 0, &view) == ADS_OK);
    CHECK(view.detector_id == card_plan_id && view.start == 4 && view.end == 23);
    CHECK(ads_findings_get(findings, 1, &view) == ADS_ERR_INVALID_ARGUMENT);
    ads_findings_free(findings);

#ifdef ADS_FFI_TEST_HOOKS
    CHECK(ads_test_trigger_panic() == ADS_ERR_INTERNAL_PANIC);
    size_t err_len = 0;
    CHECK(ads_last_error_message(NULL, 0, &err_len) == ADS_ERR_BUFFER_TOO_SMALL);
    CHECK(err_len > 1);
#endif

    return 0;
}
