#if defined(_WIN32)
#include <windows.h>
#else
#include <pthread.h>
#endif

#include "angryscan.h"

#include <math.h>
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
    if (argc != 7) {
        fprintf(stderr,
                "usage: %s <fixture.adspack> <fixture.pub> <m1_ru.adspack> <m1_us.adspack> <m1.pub> <m2_calib.adspack>\n",
                argv[0]);
        return 2;
    }
    const char* pack_path = argv[1];
    const char* pub_path = argv[2];
    const char* m1_ru_path = argv[3];
    const char* m1_us_path = argv[4];
    const char* m1_pub_path = argv[5];
    const char* m2_calib_path = argv[6];

    CHECK(ads_abi_version() == 1u);
    CHECK(sizeof(size_t) != 8 || sizeof(ads_finding_view_t) == 40);
    CHECK(sizeof(size_t) != 8 || sizeof(ads_candidate_view_t) == 48);
    CHECK(ads_findings_len(NULL) == 0);
    CHECK(ads_candidates_len(NULL) == 0);
    ads_plan_free(NULL);
    ads_scratch_free(NULL);
    ads_findings_free(NULL);
    ads_candidates_free(NULL);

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

    /* Re-export check: ads_pack_id and ads_pack_detector_meta also exported from libangryscan */
    ads_pack_t* fixture_pack = NULL;
    CHECK(ads_pack_load_file(pack_path, &valid_pk, 1, ADS_TRUST_REPLACE_BUILTIN, &fixture_pack) ==
          ADS_OK);
    size_t fix_id_len = 99;
    CHECK(ads_pack_id(fixture_pack, NULL, 0, &fix_id_len) == ADS_OK);
    CHECK(fix_id_len == 0);
    ads_detector_meta_t fix_meta;
    memset(&fix_meta, 0, sizeof(fix_meta));
    fix_meta.struct_size = sizeof(fix_meta);
    CHECK(ads_pack_detector_meta(fixture_pack, 0, &fix_meta) == ADS_OK);

    ads_pubkey_t m1_pk;
    CHECK(load_pubkey_hex_file(m1_pub_path, &m1_pk));
    ads_pack_t* ru_pack = NULL;
    ads_pack_t* us_pack = NULL;
    CHECK(ads_pack_load_file(m1_ru_path, &m1_pk, 1, ADS_TRUST_REPLACE_BUILTIN, &ru_pack) ==
          ADS_OK);
    CHECK(ads_pack_load_file(m1_us_path, &m1_pk, 1, ADS_TRUST_REPLACE_BUILTIN, &us_pack) ==
          ADS_OK);

    /* ads_plan_new_multi validation errors */
    ads_plan_t* bad_plan = NULL;
    CHECK(ads_plan_new_multi(NULL, 0, NULL, NULL) == ADS_ERR_INVALID_ARGUMENT);
    CHECK(ads_plan_new_multi(NULL, 1, NULL, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);

    ads_pack_entry_t bad_null_pack = {NULL, ADS_PACK_SOURCE_EXTERNAL, 0};
    CHECK(ads_plan_new_multi(&bad_null_pack, 1, NULL, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);
    ads_pack_entry_t bad_reserved = {ru_pack, ADS_PACK_SOURCE_EXTERNAL, 1};
    CHECK(ads_plan_new_multi(&bad_reserved, 1, NULL, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);
    ads_pack_entry_t bad_source = {ru_pack, 99u, 0};
    CHECK(ads_plan_new_multi(&bad_source, 1, NULL, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);

    ads_pack_entry_t entries[3] = {
        {fixture_pack, ADS_PACK_SOURCE_BUILTIN, 0},
        {ru_pack, ADS_PACK_SOURCE_EXTERNAL, 0},
        {us_pack, ADS_PACK_SOURCE_EXTERNAL, 0},
    };

    ads_plan_options_t bad_opts;
    memset(&bad_opts, 0, sizeof(bad_opts));
    bad_opts.struct_size = sizeof(bad_opts) - 1;
    CHECK(ads_plan_new_multi(entries, 3, &bad_opts, &bad_plan) == ADS_ERR_INVALID_STRUCT_SIZE);

    ads_user_signature_t bad_sig_size;
    memset(&bad_sig_size, 0, sizeof(bad_sig_size));
    bad_sig_size.struct_size = sizeof(bad_sig_size) - 1;
    bad_sig_size.key_utf8 = (ads_slice_t){(const uint8_t*)"user.k", 6};
    bad_sig_size.literal_utf8 = (ads_slice_t){(const uint8_t*)"val", 3};
    bad_sig_size.severity = ADS_SEVERITY_HIGH;
    memset(&bad_opts, 0, sizeof(bad_opts));
    bad_opts.struct_size = sizeof(bad_opts);
    bad_opts.user_signatures = &bad_sig_size;
    bad_opts.num_user_signatures = 1;
    CHECK(ads_plan_new_multi(entries, 3, &bad_opts, &bad_plan) == ADS_ERR_INVALID_STRUCT_SIZE);

    /* Key collision with pack detector (even us.tag which would be filtered out) -> ADS_ERR_INVALID_ARGUMENT */
    ads_user_signature_t collide_sig;
    memset(&collide_sig, 0, sizeof(collide_sig));
    collide_sig.struct_size = sizeof(collide_sig);
    collide_sig.key_utf8 = (ads_slice_t){(const uint8_t*)"us.tag", 6};
    collide_sig.literal_utf8 = (ads_slice_t){(const uint8_t*)"val", 3};
    collide_sig.severity = ADS_SEVERITY_HIGH;
    collide_sig.boundary_mode = ADS_USER_SIG_BOUNDARY_SUBSTRING;
    bad_opts.user_signatures = &collide_sig;
    bad_opts.num_user_signatures = 1;
    CHECK(ads_plan_new_multi(entries, 3, &bad_opts, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);

    /* Unknown flag bit in user_signature -> ADS_ERR_INVALID_ARGUMENT */
    ads_user_signature_t bad_flag_sig = collide_sig;
    bad_flag_sig.key_utf8 = (ads_slice_t){(const uint8_t*)"user.ok", 7};
    bad_flag_sig.flags = (1u << 5);
    bad_opts.user_signatures = &bad_flag_sig;
    CHECK(ads_plan_new_multi(entries, 3, &bad_opts, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);

    /* Duplicate user signature key, empty key/literal, bad severity/boundary -> ADS_ERR_INVALID_ARGUMENT */
    ads_user_signature_t dup_sigs[2];
    dup_sigs[0] = collide_sig;
    dup_sigs[0].key_utf8 = (ads_slice_t){(const uint8_t*)"user.dup", 8};
    dup_sigs[1] = dup_sigs[0];
    bad_opts.user_signatures = dup_sigs;
    bad_opts.num_user_signatures = 2;
    CHECK(ads_plan_new_multi(entries, 3, &bad_opts, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);

    ads_user_signature_t empty_key_sig = collide_sig;
    empty_key_sig.key_utf8 = (ads_slice_t){NULL, 0};
    bad_opts.user_signatures = &empty_key_sig;
    bad_opts.num_user_signatures = 1;
    CHECK(ads_plan_new_multi(entries, 3, &bad_opts, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);

    ads_user_signature_t empty_lit_sig = collide_sig;
    empty_lit_sig.key_utf8 = (ads_slice_t){(const uint8_t*)"user.ok", 7};
    empty_lit_sig.literal_utf8 = (ads_slice_t){NULL, 0};
    bad_opts.user_signatures = &empty_lit_sig;
    CHECK(ads_plan_new_multi(entries, 3, &bad_opts, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);

    ads_user_signature_t bad_mask_strat_sig = collide_sig;
    bad_mask_strat_sig.key_utf8 = (ads_slice_t){(const uint8_t*)"user.ok", 7};
    bad_mask_strat_sig.mask_cfg = (ads_mask_config_t){99u, 0, 0, (uint32_t)'*'};
    bad_opts.user_signatures = &bad_mask_strat_sig;
    CHECK(ads_plan_new_multi(entries, 3, &bad_opts, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);

    ads_user_signature_t bad_mask_char_sig = collide_sig;
    bad_mask_char_sig.key_utf8 = (ads_slice_t){(const uint8_t*)"user.ok", 7};
    bad_mask_char_sig.mask_cfg = (ads_mask_config_t){ADS_MASK_REDACT, 0, 0, 0xD800u};
    bad_opts.user_signatures = &bad_mask_char_sig;
    CHECK(ads_plan_new_multi(entries, 3, &bad_opts, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);

    /* (NULL, non-zero count) for filter slices and user_signatures in ads_plan_options_t */
    ads_plan_options_t null_slice_opts;
    memset(&null_slice_opts, 0, sizeof(null_slice_opts));
    null_slice_opts.struct_size = sizeof(null_slice_opts);
    null_slice_opts.num_include_keys = 1;
    CHECK(ads_plan_new_multi(entries, 3, &null_slice_opts, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);
    null_slice_opts.num_include_keys = 0;
    null_slice_opts.num_exclude_keys = 1;
    CHECK(ads_plan_new_multi(entries, 3, &null_slice_opts, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);
    null_slice_opts.num_exclude_keys = 0;
    null_slice_opts.num_include_categories = 1;
    CHECK(ads_plan_new_multi(entries, 3, &null_slice_opts, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);
    null_slice_opts.num_include_categories = 0;
    null_slice_opts.num_include_jurisdictions = 1;
    CHECK(ads_plan_new_multi(entries, 3, &null_slice_opts, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);
    null_slice_opts.num_include_jurisdictions = 0;
    null_slice_opts.num_user_signatures = 1;
    CHECK(ads_plan_new_multi(entries, 3, &null_slice_opts, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);

    ads_user_signature_t bad_sev_sig = collide_sig;
    bad_sev_sig.key_utf8 = (ads_slice_t){(const uint8_t*)"user.ok", 7};
    bad_sev_sig.severity = 99;
    bad_opts.user_signatures = &bad_sev_sig;
    CHECK(ads_plan_new_multi(entries, 3, &bad_opts, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);

    ads_user_signature_t bad_bm_sig = collide_sig;
    bad_bm_sig.key_utf8 = (ads_slice_t){(const uint8_t*)"user.ok", 7};
    bad_bm_sig.boundary_mode = 99;
    bad_opts.user_signatures = &bad_bm_sig;
    CHECK(ads_plan_new_multi(entries, 3, &bad_opts, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);

    /* include_keys + include_categories filtering */
    ads_slice_t inc_keys[2] = {
        {(const uint8_t*)"ru.inn.12", 9},
        {(const uint8_t*)"ru.secret.kv", 12},
    };
    ads_slice_t inc_cats[1] = {
        {(const uint8_t*)"secret", 6},
    };
    ads_plan_options_t filter_opts;
    memset(&filter_opts, 0, sizeof(filter_opts));
    filter_opts.struct_size = sizeof(filter_opts);
    filter_opts.include_keys = inc_keys;
    filter_opts.num_include_keys = 2;
    filter_opts.include_categories = inc_cats;
    filter_opts.num_include_categories = 1;
    ads_plan_t* filtered_plan = NULL;
    CHECK(ads_plan_new_multi(entries, 3, &filter_opts, &filtered_plan) == ADS_OK);
    size_t filtered_count = 0;
    CHECK(ads_plan_detector_count(filtered_plan, &filtered_count) == ADS_OK);
    CHECK(filtered_count == 1);
    uint16_t only_id = 0xFFFFu;
    CHECK(ads_plan_find_detector(filtered_plan, (const uint8_t*)"ru.secret.kv", 12, &only_id) ==
          ADS_OK);
    ads_plan_free(filtered_plan);

    /* Valid user-signature-only plan (0 pack entries) */
    ads_user_signature_t sigs[2];
    memset(sigs, 0, sizeof(sigs));
    sigs[0].struct_size = sizeof(sigs[0]);
    sigs[0].key_utf8 = (ads_slice_t){(const uint8_t*)"user.project_codename", 21};
    sigs[0].literal_utf8 = (ads_slice_t){(const uint8_t*)"ProjectAurora", 13};
    sigs[0].severity = ADS_SEVERITY_HIGH;
    sigs[0].boundary_mode = ADS_USER_SIG_BOUNDARY_WHOLE_WORD;
    sigs[0].flags = ADS_USER_SIG_CASE_INSENSITIVE;
    /* mask_cfg.strategy == 0 -> default redact('*') */

    sigs[1].struct_size = sizeof(sigs[1]);
    sigs[1].key_utf8 = (ads_slice_t){(const uint8_t*)"user.prefix_token", 17};
    sigs[1].literal_utf8 = (ads_slice_t){(const uint8_t*)"XTOK_", 5};
    sigs[1].severity = ADS_SEVERITY_MEDIUM;
    sigs[1].boundary_mode = ADS_USER_SIG_BOUNDARY_WORD_PREFIX;
    sigs[1].flags = 0;
    sigs[1].mask_cfg = (ads_mask_config_t){ADS_MASK_KEEP_FIRST, 2, 0, (uint32_t)'*'};

    ads_plan_options_t sig_only_opts;
    memset(&sig_only_opts, 0, sizeof(sig_only_opts));
    sig_only_opts.struct_size = sizeof(sig_only_opts);
    sig_only_opts.user_signatures = sigs;
    sig_only_opts.num_user_signatures = 2;

    ads_plan_t* sig_only_plan = NULL;
    CHECK(ads_plan_new_multi(NULL, 0, &sig_only_opts, &sig_only_plan) == ADS_OK);
    size_t sig_only_count = 0;
    CHECK(ads_plan_detector_count(sig_only_plan, &sig_only_count) == ADS_OK);
    CHECK(sig_only_count == 2);
    ads_plan_free(sig_only_plan);

    /* Forward-compatible extended ads_user_signature_t stride across count == 2 */
    typedef struct ext_user_sig_t {
        ads_user_signature_t base;
        size_t future_field;
    } ext_user_sig_t;
    ext_user_sig_t ext_sigs[2];
    memset(ext_sigs, 0, sizeof(ext_sigs));
    ext_sigs[0].base = sigs[0];
    ext_sigs[0].base.struct_size = sizeof(ext_user_sig_t);
    ext_sigs[0].future_field = 111;
    ext_sigs[1].base = sigs[1];
    ext_sigs[1].base.struct_size = sizeof(ext_user_sig_t);
    ext_sigs[1].future_field = 222;

    ads_plan_options_t ext_opts;
    memset(&ext_opts, 0, sizeof(ext_opts));
    ext_opts.struct_size = sizeof(ext_opts);
    ext_opts.user_signatures = &ext_sigs[0].base;
    ext_opts.num_user_signatures = 2;
    ads_plan_t* ext_plan = NULL;
    CHECK(ads_plan_new_multi(NULL, 0, &ext_opts, &ext_plan) == ADS_OK);
    uint16_t ext_id0 = 0xFFFFu;
    uint16_t ext_id1 = 0xFFFFu;
    CHECK(ads_plan_find_detector(ext_plan, (const uint8_t*)"user.project_codename", 21,
                                 &ext_id0) == ADS_OK);
    CHECK(ads_plan_find_detector(ext_plan, (const uint8_t*)"user.prefix_token", 17,
                                 &ext_id1) == ADS_OK);
    ads_plan_free(ext_plan);

    /* Mismatched struct_size on second element -> ADS_ERR_INVALID_ARGUMENT */
    ext_sigs[1].base.struct_size = sizeof(ads_user_signature_t);
    CHECK(ads_plan_new_multi(NULL, 0, &ext_opts, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);
    /* Too-small struct_size on second element -> ADS_ERR_INVALID_STRUCT_SIZE */
    ext_sigs[1].base.struct_size = sizeof(ads_user_signature_t) - 1;
    CHECK(ads_plan_new_multi(NULL, 0, &ext_opts, &bad_plan) == ADS_ERR_INVALID_STRUCT_SIZE);
    /* Unaligned stride on first element -> ADS_ERR_INVALID_ARGUMENT */
    ads_user_signature_t unaligned_sig = sigs[0];
    unaligned_sig.struct_size = sizeof(ads_user_signature_t) + 1;
    ext_opts.user_signatures = &unaligned_sig;
    ext_opts.num_user_signatures = 1;
    CHECK(ads_plan_new_multi(NULL, 0, &ext_opts, &bad_plan) == ADS_ERR_INVALID_ARGUMENT);

    /* Multi-pack plan with jurisdiction + exclude_keys filters + user_signatures */
    ads_slice_t jurisdictions[2] = {
        {(const uint8_t*)"ru", 2},
        {(const uint8_t*)"global", 6},
    };
    ads_slice_t excludes[1] = {
        {(const uint8_t*)"sec.api_token", 13},
    };
    ads_plan_options_t multi_opts;
    memset(&multi_opts, 0, sizeof(multi_opts));
    multi_opts.struct_size = sizeof(multi_opts);
    multi_opts.exclude_keys = excludes;
    multi_opts.num_exclude_keys = 1;
    multi_opts.include_jurisdictions = jurisdictions;
    multi_opts.num_include_jurisdictions = 2;
    multi_opts.user_signatures = sigs;
    multi_opts.num_user_signatures = 2;

    ads_plan_t* mplan = NULL;
    CHECK(ads_plan_new_multi(entries, 3, &multi_opts, &mplan) == ADS_OK);
    ads_pack_free(fixture_pack);
    ads_pack_free(ru_pack);
    ads_pack_free(us_pack);

    /* Expected active detectors: card.pan, custom.corp_id, ru.inn.12, ru.secret.kv + 2 user sigs = 6 */
    size_t mcount = 0;
    CHECK(ads_plan_detector_count(mplan, &mcount) == ADS_OK);
    CHECK(mcount == 6);

    uint16_t m_inn_id = 0xFFFFu;
    uint16_t m_kv_id = 0xFFFFu;
    uint16_t m_proj_id = 0xFFFFu;
    uint16_t m_pref_id = 0xFFFFu;
    uint16_t m_missing_id = 0xFFFFu;
    CHECK(ads_plan_find_detector(mplan, (const uint8_t*)"ru.inn.12", 9, &m_inn_id) == ADS_OK);
    CHECK(ads_plan_find_detector(mplan, (const uint8_t*)"ru.secret.kv", 12, &m_kv_id) == ADS_OK);
    CHECK(ads_plan_find_detector(mplan, (const uint8_t*)"user.project_codename", 21,
                                 &m_proj_id) == ADS_OK);
    CHECK(ads_plan_find_detector(mplan, (const uint8_t*)"user.prefix_token", 17,
                                 &m_pref_id) == ADS_OK);
    CHECK(ads_plan_find_detector(mplan, (const uint8_t*)"us.tag", 6, &m_missing_id) ==
          ADS_ERR_DETECTOR_NOT_FOUND);
    CHECK(ads_plan_find_detector(mplan, (const uint8_t*)"sec.api_token", 13, &m_missing_id) ==
          ADS_ERR_DETECTOR_NOT_FOUND);

    uint8_t ukey_buf[64] = {0};
    size_t ukey_len = 0;
    CHECK(ads_plan_detector_key(mplan, m_proj_id, ukey_buf, sizeof(ukey_buf), &ukey_len) ==
          ADS_OK);
    CHECK(ukey_len == 21 && memcmp(ukey_buf, "user.project_codename", 21) == 0);

    /* ads_scan_text_ex & ads_scan_record_ex option validation and profile switching */
    ads_scratch_t* mscratch = NULL;
    CHECK(ads_scratch_new(mplan, 0, &mscratch) == ADS_OK);

    const char* ex_text = "raw 500100732259 projectaurora XTOK_99 api_key = \"SEC-AB1234\"";
    ads_findings_t* f_ex = NULL;

    ads_scan_options_t bad_scan_opts;
    memset(&bad_scan_opts, 0, sizeof(bad_scan_opts));
    bad_scan_opts.struct_size = sizeof(bad_scan_opts) - 1;
    CHECK(ads_scan_text_ex(mplan, mscratch, (const uint8_t*)ex_text, strlen(ex_text),
                           &bad_scan_opts, &f_ex) == ADS_ERR_INVALID_STRUCT_SIZE);

    bad_scan_opts.struct_size = sizeof(bad_scan_opts);
    bad_scan_opts.flags = 1u;
    CHECK(ads_scan_text_ex(mplan, mscratch, (const uint8_t*)ex_text, strlen(ex_text),
                           &bad_scan_opts, &f_ex) == ADS_ERR_INVALID_ARGUMENT);

    bad_scan_opts.flags = 0;
    bad_scan_opts.profile = 99u;
    CHECK(ads_scan_text_ex(mplan, mscratch, (const uint8_t*)ex_text, strlen(ex_text),
                           &bad_scan_opts, &f_ex) == ADS_ERR_INVALID_ARGUMENT);

    /* Balanced: finds projectaurora, XTOK_, and SEC-AB1234 (3), does NOT find bare 500100732259 */
    ads_scan_options_t balanced_opts = {sizeof(ads_scan_options_t), ADS_PROFILE_BALANCED, 0};
    CHECK(ads_scan_text_ex(mplan, mscratch, (const uint8_t*)ex_text, strlen(ex_text),
                           &balanced_opts, &f_ex) == ADS_OK);
    CHECK(ads_findings_len(f_ex) == 3);
    ads_findings_free(f_ex);
    f_ex = NULL;

    /* HighRecall on the SAME plan/scratch without recompiling: also finds ru.inn.12 (4) */
    ads_scan_options_t high_recall_opts = {sizeof(ads_scan_options_t), ADS_PROFILE_HIGH_RECALL, 0};
    CHECK(ads_scan_text_ex(mplan, mscratch, (const uint8_t*)ex_text, strlen(ex_text),
                           &high_recall_opts, &f_ex) == ADS_OK);
    CHECK(ads_findings_len(f_ex) == 4);
    int saw_inn_hr = 0;
    int saw_kv_hr = 0;
    int saw_proj_hr = 0;
    int saw_pref_hr = 0;
    for (size_t i = 0; i < 4; i++) {
        ads_finding_view_t v;
        CHECK(ads_findings_get(f_ex, i, &v) == ADS_OK);
        if (v.detector_id == m_inn_id) saw_inn_hr = 1;
        if (v.detector_id == m_kv_id) saw_kv_hr = 1;
        if (v.detector_id == m_proj_id) saw_proj_hr = 1;
        if (v.detector_id == m_pref_id) saw_pref_hr = 1;
    }
    CHECK(saw_inn_hr && saw_kv_hr && saw_proj_hr && saw_pref_hr);
    ads_findings_free(f_ex);
    f_ex = NULL;

    /* ads_scan_record_ex: invalid options, Balanced -> 0 on notes:"500100732259", HighRecall -> 1 */
    const char* raw_inn_val = "500100732259";
    ads_field_t rec_ex_fields[1] = {
        {(const uint8_t*)"notes", 5, (const uint8_t*)raw_inn_val, strlen(raw_inn_val)},
    };
    bad_scan_opts.struct_size = sizeof(bad_scan_opts) - 1;
    bad_scan_opts.flags = 0;
    bad_scan_opts.profile = ADS_PROFILE_BALANCED;
    CHECK(ads_scan_record_ex(mplan, mscratch, rec_ex_fields, 1, &bad_scan_opts, &f_ex) ==
          ADS_ERR_INVALID_STRUCT_SIZE);

    bad_scan_opts.struct_size = sizeof(bad_scan_opts);
    bad_scan_opts.flags = 1u;
    CHECK(ads_scan_record_ex(mplan, mscratch, rec_ex_fields, 1, &bad_scan_opts, &f_ex) ==
          ADS_ERR_INVALID_ARGUMENT);

    bad_scan_opts.flags = 0;
    bad_scan_opts.profile = 99u;
    CHECK(ads_scan_record_ex(mplan, mscratch, rec_ex_fields, 1, &bad_scan_opts, &f_ex) ==
          ADS_ERR_INVALID_ARGUMENT);

    CHECK(ads_scan_record_ex(mplan, mscratch, rec_ex_fields, 1, &balanced_opts, &f_ex) == ADS_OK);
    CHECK(ads_findings_len(f_ex) == 0);
    ads_findings_free(f_ex);
    f_ex = NULL;

    CHECK(ads_scan_record_ex(mplan, mscratch, rec_ex_fields, 1, &high_recall_opts, &f_ex) ==
          ADS_OK);
    CHECK(ads_findings_len(f_ex) == 1);
    ads_finding_view_t rec_v;
    CHECK(ads_findings_get(f_ex, 0, &rec_v) == ADS_OK);
    CHECK(rec_v.detector_id == m_inn_id && rec_v.field_index == 0);
    ads_findings_free(f_ex);
    f_ex = NULL;

    /* ads_scan_record <= 32 stack fast-path & > 32 Vec fallback + exact UTF-8 error message */
    ads_field_t wide_fields[40];
    for (size_t i = 0; i < 40; i++) {
        wide_fields[i].name = (const uint8_t*)"col";
        wide_fields[i].name_len = 3;
        wide_fields[i].value = (const uint8_t*)"clean";
        wide_fields[i].value_len = 5;
    }
    wide_fields[31].name = (const uint8_t*)"inn";
    wide_fields[31].name_len = 3;
    wide_fields[31].value = (const uint8_t*)raw_inn_val;
    wide_fields[31].value_len = strlen(raw_inn_val);
    wide_fields[39].name = (const uint8_t*)"inn";
    wide_fields[39].name_len = 3;
    wide_fields[39].value = (const uint8_t*)raw_inn_val;
    wide_fields[39].value_len = strlen(raw_inn_val);

    CHECK(ads_scan_record(mplan, mscratch, wide_fields, 32, &f_ex) == ADS_OK);
    CHECK(ads_findings_len(f_ex) == 1);
    CHECK(ads_findings_get(f_ex, 0, &rec_v) == ADS_OK);
    CHECK(rec_v.detector_id == m_inn_id && rec_v.field_index == 31);
    ads_findings_free(f_ex);
    f_ex = NULL;

    CHECK(ads_scan_record(mplan, mscratch, wide_fields, 40, &f_ex) == ADS_OK);
    CHECK(ads_findings_len(f_ex) == 2);
    CHECK(ads_findings_get(f_ex, 0, &rec_v) == ADS_OK);
    CHECK(rec_v.detector_id == m_inn_id && rec_v.field_index == 31);
    CHECK(ads_findings_get(f_ex, 1, &rec_v) == ADS_OK);
    CHECK(rec_v.detector_id == m_inn_id && rec_v.field_index == 39);
    ads_findings_free(f_ex);
    f_ex = NULL;

    const uint8_t bad_rec_utf8 = 0xFEu;
    wide_fields[35].value = &bad_rec_utf8;
    wide_fields[35].value_len = 1;
    CHECK(ads_scan_record(mplan, mscratch, wide_fields, 40, &f_ex) == ADS_ERR_INVALID_ARGUMENT);
    uint8_t rec_err_buf[64] = {0};
    size_t rec_err_len = 0;
    CHECK(ads_last_error_message(rec_err_buf, sizeof(rec_err_buf), &rec_err_len) == ADS_OK);
    CHECK(strcmp((const char*)rec_err_buf, "fields[35].value contains invalid UTF-8") == 0);

    /* 4096 B ScratchBudget overflow with ads_scan_text_ex -> ADS_ERR_RESOURCE_LIMIT */
    ads_scratch_t* mmin_scratch = NULL;
    CHECK(ads_scratch_new(mplan, ADS_SCRATCH_MIN_BYTES, &mmin_scratch) == ADS_OK);
    const char* u_tok = "projectaurora ";
    size_t u_tok_len = strlen(u_tok);
    size_t u_rep = 300;
    char* u_dense = (char*)malloc(u_rep * u_tok_len + 1);
    CHECK(u_dense != NULL);
    for (size_t i = 0; i < u_rep; i++) {
        memcpy(u_dense + i * u_tok_len, u_tok, u_tok_len);
    }
    u_dense[u_rep * u_tok_len] = '\0';
    CHECK(ads_scan_text_ex(mplan, mmin_scratch, (const uint8_t*)u_dense, u_rep * u_tok_len,
                           NULL, &f_ex) == ADS_ERR_RESOURCE_LIMIT);
    free(u_dense);
    ads_scratch_free(mmin_scratch);

    ads_scratch_free(mscratch);
    ads_plan_free(mplan);

    /* M2.5f sub-threshold CalibrationCandidate C-ABI checks */
    ads_pack_t* calib_pack = NULL;
    CHECK(ads_pack_load_file(m2_calib_path, &m1_pk, 1, ADS_TRUST_REPLACE_BUILTIN, &calib_pack) ==
          ADS_OK);
    ads_pack_entry_t calib_entries[1] = {
        {calib_pack, ADS_PACK_SOURCE_EXTERNAL, 0},
    };
    ads_plan_options_t calib_opts;
    memset(&calib_opts, 0, sizeof(calib_opts));
    calib_opts.struct_size = sizeof(calib_opts);
    calib_opts.user_signatures = &sigs[0];
    calib_opts.num_user_signatures = 1;

    ads_plan_t* cplan = NULL;
    CHECK(ads_plan_new_multi(calib_entries, 1, &calib_opts, &cplan) == ADS_OK);
    ads_pack_free(calib_pack);

    uint16_t c_inn_id = 0xFFFFu;
    uint16_t c_snils_id = 0xFFFFu;
    uint16_t c_peer_id = 0xFFFFu;
    uint16_t c_user_id = 0xFFFFu;
    CHECK(ads_plan_find_detector(cplan, (const uint8_t*)"ru.inn.12", 9, &c_inn_id) == ADS_OK);
    CHECK(ads_plan_find_detector(cplan, (const uint8_t*)"ru.snils", 8, &c_snils_id) == ADS_OK);
    CHECK(ads_plan_find_detector(cplan, (const uint8_t*)"ru.snils_peer", 13, &c_peer_id) ==
          ADS_OK);
    CHECK(ads_plan_find_detector(cplan, (const uint8_t*)"user.project_codename", 21, &c_user_id) ==
          ADS_OK);

    ads_scratch_t* cscratch = NULL;
    CHECK(ads_scratch_new(cplan, 0, &cscratch) == ADS_OK);

    const char* c_text = "ProjectAurora 112-233-445 95 112-233-445 00";
    ads_candidates_t* tc = (ads_candidates_t*)(uintptr_t)0x1;

    /* Error paths zero out *out_candidates when non-NULL */
    bad_scan_opts.struct_size = sizeof(bad_scan_opts) - 1;
    bad_scan_opts.flags = 0;
    bad_scan_opts.profile = ADS_PROFILE_BALANCED;
    CHECK(ads_scan_text_candidates(cplan, cscratch, (const uint8_t*)c_text, strlen(c_text),
                                   &bad_scan_opts, &tc) == ADS_ERR_INVALID_STRUCT_SIZE);
    CHECK(tc == NULL);

    tc = (ads_candidates_t*)(uintptr_t)0x1;
    bad_scan_opts.struct_size = sizeof(bad_scan_opts);
    bad_scan_opts.flags = 1u;
    CHECK(ads_scan_text_candidates(cplan, cscratch, (const uint8_t*)c_text, strlen(c_text),
                                   &bad_scan_opts, &tc) == ADS_ERR_INVALID_ARGUMENT);
    CHECK(tc == NULL);

    /* Text scan with options = NULL (Balanced default) + UserSignature */
    CHECK(ads_scan_text_candidates(cplan, cscratch, (const uint8_t*)c_text, strlen(c_text), NULL,
                                   &tc) == ADS_OK);
    CHECK(tc != NULL);
    CHECK(ads_candidates_len(tc) == 2);

    ads_candidate_view_t cv0;
    ads_candidate_view_t cv1;
    CHECK(ads_candidates_get(tc, 0, &cv0) == ADS_OK);
    CHECK(ads_candidates_get(tc, 1, &cv1) == ADS_OK);
    CHECK(ads_candidates_get(tc, 2, &cv0) == ADS_ERR_INVALID_ARGUMENT);
    CHECK(ads_candidates_get(NULL, 0, &cv0) == ADS_ERR_INVALID_ARGUMENT);
    CHECK(ads_candidates_get(tc, 0, NULL) == ADS_ERR_INVALID_ARGUMENT);

    /* Deterministic order: ProjectAurora (0..13) then valid SNILS (14..28) */
    CHECK(cv0.detector_id == c_user_id);
    CHECK(cv0.field_index == ADS_FIELD_INDEX_NONE);
    CHECK(cv0.start == 0 && cv0.end == 13);
    CHECK(cv0.confidence_bp == 10000);
    CHECK(fabs(cv0.raw_logit - 20.0) < 1e-12);
    CHECK(cv0.candidate_flags ==
          (ADS_CANDIDATE_FLAG_PASSED_THRESHOLD | ADS_CANDIDATE_FLAG_SURVIVED_ARBITRATION));

    CHECK(cv1.detector_id == c_snils_id);
    CHECK(cv1.field_index == ADS_FIELD_INDEX_NONE);
    CHECK(cv1.start == 14 && cv1.end == 28);
    CHECK(cv1.validator_strength == ADS_STRENGTH_CHECKSUM_CRYPTO);
    CHECK(fabs(cv1.raw_logit - (-2.0)) < 1e-12);
    CHECK(cv1.candidate_flags == 0);
    ads_candidates_free(tc);
    tc = NULL;

    /* Text scan with explicit ADS_PROFILE_BALANCED matches options = NULL */
    CHECK(ads_scan_text_candidates(cplan, cscratch, (const uint8_t*)c_text, strlen(c_text),
                                   &balanced_opts, &tc) == ADS_OK);
    CHECK(ads_candidates_len(tc) == 2);
    ads_candidates_free(tc);
    tc = NULL;

    /* Record scan: sub-threshold valid SNILS with peer_detector_weights + invalid SNILS + Confirmed_1 isolation */
    const char* c_rec0 = "112-233-445 95 and 112-233-445 00";
    const char* c_rec1 = "SNILSPEER-1234";
    const char* c_rec2 = "500100732259";
    ads_field_t calib_fields[3] = {
        {(const uint8_t*)"notes", 5, (const uint8_t*)c_rec0, strlen(c_rec0)},
        {(const uint8_t*)"col1", 4, (const uint8_t*)c_rec1, strlen(c_rec1)},
        {(const uint8_t*)"inn", 3, (const uint8_t*)c_rec2, strlen(c_rec2)},
    };
    ads_candidates_t* rc = NULL;
    CHECK(ads_scan_record_candidates(cplan, cscratch, calib_fields, 3, &balanced_opts, &rc) ==
          ADS_OK);
    CHECK(ads_candidates_len(rc) == 3);

    ads_candidate_view_t rcv0;
    ads_candidate_view_t rcv1;
    ads_candidate_view_t rcv2;
    CHECK(ads_candidates_get(rc, 0, &rcv0) == ADS_OK);
    CHECK(ads_candidates_get(rc, 1, &rcv1) == ADS_OK);
    CHECK(ads_candidates_get(rc, 2, &rcv2) == ADS_OK);
    CHECK(ads_candidates_get(rc, 3, &rcv0) == ADS_ERR_INVALID_ARGUMENT);

    /* Field 0: valid SNILS gets Phase-2 +1.25 boost from ru.inn.12 (-2.0 + 1.25 = -0.75), still sub-threshold; invalid SNILS filtered */
    CHECK(rcv0.detector_id == c_snils_id);
    CHECK(rcv0.field_index == 0);
    CHECK(rcv0.start == 0 && rcv0.end == 14);
    CHECK(rcv0.validator_strength == ADS_STRENGTH_CHECKSUM_CRYPTO);
    CHECK(fabs(rcv0.raw_logit - (-0.75)) < 1e-12);
    CHECK(rcv0.confidence_bp == 3208);
    CHECK(rcv0.candidate_flags == 0);

    /* Field 1: ru.snils_peer gets NO Phase-2 boost from sub-threshold SNILS -> stays at -1.5, candidate_flags == 0 */
    CHECK(rcv1.detector_id == c_peer_id);
    CHECK(rcv1.field_index == 1);
    CHECK(fabs(rcv1.raw_logit - (-1.5)) < 1e-12);
    CHECK(rcv1.candidate_flags == 0);

    /* Field 2: ru.inn.12 confirmed -> raw_logit == 1.0, passed & survived */
    CHECK(rcv2.detector_id == c_inn_id);
    CHECK(rcv2.field_index == 2);
    CHECK(fabs(rcv2.raw_logit - 1.0) < 1e-12);
    CHECK(rcv2.candidate_flags ==
          (ADS_CANDIDATE_FLAG_PASSED_THRESHOLD | ADS_CANDIDATE_FLAG_SURVIVED_ARBITRATION));

    ads_candidates_free(rc);

    /* 4096 B ScratchBudget overflow with ads_scan_text_candidates -> ADS_ERR_RESOURCE_LIMIT + NULL out */
    ads_scratch_t* cmin_scratch = NULL;
    CHECK(ads_scratch_new(cplan, ADS_SCRATCH_MIN_BYTES, &cmin_scratch) == ADS_OK);
    const char* c_dense_tok = "ProjectAurora ";
    size_t c_dense_tok_len = strlen(c_dense_tok);
    size_t c_dense_rep = 300;
    char* c_dense = (char*)malloc(c_dense_rep * c_dense_tok_len + 1);
    CHECK(c_dense != NULL);
    for (size_t i = 0; i < c_dense_rep; i++) {
        memcpy(c_dense + i * c_dense_tok_len, c_dense_tok, c_dense_tok_len);
    }
    c_dense[c_dense_rep * c_dense_tok_len] = '\0';
    tc = (ads_candidates_t*)(uintptr_t)0x1;
    CHECK(ads_scan_text_candidates(cplan, cmin_scratch, (const uint8_t*)c_dense,
                                   c_dense_rep * c_dense_tok_len, NULL,
                                   &tc) == ADS_ERR_RESOURCE_LIMIT);
    CHECK(tc == NULL);
    free(c_dense);
    ads_scratch_free(cmin_scratch);

    ads_scratch_free(cscratch);
    ads_plan_free(cplan);

    return 0;
}
