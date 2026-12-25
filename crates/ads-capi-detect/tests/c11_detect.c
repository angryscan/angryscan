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

static int read_entire_file(const char* path, uint8_t** out_data, size_t* out_len) {
    FILE* f = fopen(path, "rb");
    if (!f) {
        return 0;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return 0;
    }
    long sz = ftell(f);
    if (sz < 0) {
        fclose(f);
        return 0;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return 0;
    }
    size_t len = (size_t)sz;
    uint8_t* buf = (uint8_t*)malloc(len > 0 ? len : 1);
    if (!buf) {
        fclose(f);
        return 0;
    }
    if (len > 0 && fread(buf, 1, len, f) != len) {
        free(buf);
        fclose(f);
        return 0;
    }
    fclose(f);
    *out_data = buf;
    *out_len = len;
    return 1;
}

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
    uint8_t* raw = NULL;
    size_t len = 0;
    if (!read_entire_file(path, &raw, &len)) {
        return 0;
    }
    while (len > 0 && (raw[len - 1] == '\n' || raw[len - 1] == '\r')) {
        len--;
    }
    if (len != 64) {
        free(raw);
        return 0;
    }
    for (size_t i = 0; i < 32; i++) {
        uint8_t hi = 0;
        uint8_t lo = 0;
        if (!hex_nibble((char)raw[i * 2], &hi) ||
            !hex_nibble((char)raw[i * 2 + 1], &lo)) {
            free(raw);
            return 0;
        }
        out_pk->bytes[i] = (uint8_t)((hi << 4) | lo);
    }
    free(raw);
    return 1;
}

int main(int argc, char** argv) {
    if (argc != 6) {
        fprintf(stderr,
                "usage: %s <fixture.adspack> <fixture.pub> <m1.adspack> <m1.pub> <abi_v3.adspack>\n",
                argv[0]);
        return 2;
    }
    const char* pack_path = argv[1];
    const char* pub_path = argv[2];
    const char* m1_pack_path = argv[3];
    const char* m1_pub_path = argv[4];
    const char* abi_v3_path = argv[5];

    CHECK(ads_abi_version() == 1u);

    /* Empty TLS slot behavior + argument checks (read-only) */
    size_t err_len = 0;
    CHECK(ads_last_error_message(NULL, 0, &err_len) == ADS_ERR_BUFFER_TOO_SMALL);
    CHECK(err_len == 1);
    uint8_t empty_err[4] = {0xAA, 0xAA, 0xAA, 0xAA};
    CHECK(ads_last_error_message(empty_err, 1, &err_len) == ADS_OK);
    CHECK(err_len == 1);
    CHECK(empty_err[0] == '\0');
    CHECK(ads_last_error_message(NULL, 4, &err_len) == ADS_ERR_INVALID_ARGUMENT);
    CHECK(ads_last_error_message(empty_err, 4, NULL) == ADS_ERR_INVALID_ARGUMENT);

    /* Builtin pack missing -> ADS_ERR_NO_BUILTIN_PACK + read-only TLS checks */
    ads_pack_t* pack = NULL;
    CHECK(ads_pack_builtin(NULL) == ADS_ERR_INVALID_ARGUMENT);
    CHECK(ads_pack_builtin(&pack) == ADS_ERR_NO_BUILTIN_PACK);
    CHECK(pack == NULL);

    size_t probe_err_len = 0;
    CHECK(ads_last_error_message(NULL, 0, &probe_err_len) == ADS_ERR_BUFFER_TOO_SMALL);
    CHECK(probe_err_len > 1);

    uint8_t small_err[2] = {0};
    size_t small_out_len = 0;
    CHECK(ads_last_error_message(small_err, sizeof(small_err), &small_out_len) ==
          ADS_ERR_BUFFER_TOO_SMALL);
    CHECK(small_out_len == probe_err_len);

    uint8_t* err_msg1 = (uint8_t*)malloc(probe_err_len);
    uint8_t* err_msg2 = (uint8_t*)malloc(probe_err_len);
    CHECK(err_msg1 != NULL && err_msg2 != NULL);
    size_t err_out1 = 0;
    size_t err_out2 = 0;
    CHECK(ads_last_error_message(err_msg1, probe_err_len, &err_out1) == ADS_OK);
    CHECK(err_out1 == probe_err_len);
    CHECK(err_msg1[probe_err_len - 1] == '\0');
    CHECK(ads_last_error_message(NULL, 4, &err_out2) == ADS_ERR_INVALID_ARGUMENT);
    CHECK(ads_last_error_message(err_msg2, probe_err_len, &err_out2) == ADS_OK);
    CHECK(err_out2 == probe_err_len);
    CHECK(strcmp((const char*)err_msg1, (const char*)err_msg2) == 0);
    free(err_msg1);
    free(err_msg2);

    /* Free NULL is a safe no-op */
    ads_pack_free(NULL);

    /* Load pubkey + pack bytes */
    ads_pubkey_t valid_pk;
    CHECK(load_pubkey_hex_file(pub_path, &valid_pk));
    ads_pubkey_t wrong_pk;
    memset(&wrong_pk, 0, sizeof(wrong_pk));
    wrong_pk.bytes[0] = 1; /* identity compressed point y=1 is valid Ed25519 but wrong key_id */

    uint8_t* pack_bytes = NULL;
    size_t pack_bytes_len = 0;
    CHECK(read_entire_file(pack_path, &pack_bytes, &pack_bytes_len));

    /* NULL / length / trust_flags validation */
    CHECK(ads_pack_load_bytes(NULL, 16, &valid_pk, 1, ADS_TRUST_REPLACE_BUILTIN, &pack) ==
          ADS_ERR_INVALID_ARGUMENT);
    CHECK(ads_pack_load_bytes(NULL, 0, &valid_pk, 1, ADS_TRUST_REPLACE_BUILTIN, &pack) ==
          ADS_ERR_PACK_FORMAT);
    CHECK(ads_pack_load_bytes(pack_bytes, pack_bytes_len, &valid_pk, 0,
                              ADS_TRUST_REPLACE_BUILTIN, &pack) ==
          ADS_ERR_INVALID_ARGUMENT);
    CHECK(ads_pack_load_bytes(pack_bytes, pack_bytes_len, NULL, 1,
                              ADS_TRUST_REPLACE_BUILTIN, &pack) ==
          ADS_ERR_INVALID_ARGUMENT);
    CHECK(ads_pack_load_bytes(pack_bytes, pack_bytes_len, &valid_pk, 1, 99u, &pack) ==
          ADS_ERR_INVALID_ARGUMENT);
    CHECK(ads_pack_load_bytes(pack_bytes, pack_bytes_len, &valid_pk, 1,
                              ADS_TRUST_REPLACE_BUILTIN, NULL) ==
          ADS_ERR_INVALID_ARGUMENT);

    /* Missing file -> ADS_ERR_IO */
    CHECK(ads_pack_load_file("/nonexistent/ads/path/missing.adspack", &valid_pk, 1,
                             ADS_TRUST_REPLACE_BUILTIN, &pack) == ADS_ERR_IO);

    /* Unknown signing key -> ADS_ERR_UNKNOWN_SIGNING_KEY */
    CHECK(ads_pack_load_file(pack_path, &wrong_pk, 1, ADS_TRUST_REPLACE_BUILTIN, &pack) ==
          ADS_ERR_UNKNOWN_SIGNING_KEY);

    /* Valid load from file (and verify TLS cleared on ADS_OK) */
    CHECK(ads_pack_load_file(pack_path, &valid_pk, 1, ADS_TRUST_REPLACE_BUILTIN, &pack) ==
          ADS_OK);
    CHECK(pack != NULL);
    CHECK(ads_last_error_message(empty_err, 1, &err_len) == ADS_OK);
    CHECK(err_len == 1 && empty_err[0] == '\0');
    ads_pack_free(pack);
    pack = NULL;

    /* Valid load from bytes */
    CHECK(ads_pack_load_bytes(pack_bytes, pack_bytes_len, &valid_pk, 1,
                              ADS_TRUST_REPLACE_BUILTIN, &pack) == ADS_OK);
    CHECK(pack != NULL);
    free(pack_bytes);

    /* Pack introspection */
    size_t det_count = 0;
    CHECK(ads_pack_detector_count(pack, &det_count) == ADS_OK);
    CHECK(det_count == 5);

    uint16_t card_id = 0xFFFFu;
    uint16_t custom_id = 0xFFFFu;
    uint16_t inn_id = 0xFFFFu;
    uint16_t pcre2_id = 0xFFFFu;
    uint16_t sec_id = 0xFFFFu;
    uint16_t dummy_id = 0;
    CHECK(ads_pack_find_detector(pack, (const uint8_t*)"card.pan", 8, &card_id) == ADS_OK);
    CHECK(ads_pack_find_detector(pack, (const uint8_t*)"custom.corp_id", 14, &custom_id) ==
          ADS_OK);
    CHECK(ads_pack_find_detector(pack, (const uint8_t*)"ru.inn.12", 9, &inn_id) == ADS_OK);
    CHECK(ads_pack_find_detector(pack, (const uint8_t*)"ru.passport.pcre2", 17, &pcre2_id) ==
          ADS_OK);
    CHECK(ads_pack_find_detector(pack, (const uint8_t*)"sec.api_token", 13, &sec_id) ==
          ADS_OK);
    CHECK(card_id == 0 && custom_id == 1 && inn_id == 2 && pcre2_id == 3 && sec_id == 4);
    CHECK(ads_pack_find_detector(pack, (const uint8_t*)"no.such.key", 11, &dummy_id) ==
          ADS_ERR_DETECTOR_NOT_FOUND);

    size_t key_len = 0;
    CHECK(ads_pack_detector_key(pack, card_id, NULL, 0, &key_len) ==
          ADS_ERR_BUFFER_TOO_SMALL);
    CHECK(key_len == 8);
    uint8_t key_buf[32] = {0};
    CHECK(ads_pack_detector_key(pack, card_id, key_buf, sizeof(key_buf), &key_len) == ADS_OK);
    CHECK(key_len == 8 && memcmp(key_buf, "card.pan", 8) == 0);
    CHECK(ads_pack_detector_key(pack, 999u, key_buf, sizeof(key_buf), &key_len) ==
          ADS_ERR_DETECTOR_NOT_FOUND);

    /* Legacy M0 pack_id -> ADS_OK and len == 0 even with (NULL, 0) */
    size_t m0_id_len = 999;
    CHECK(ads_pack_id(NULL, NULL, 0, &m0_id_len) == ADS_ERR_INVALID_ARGUMENT);
    CHECK(ads_pack_id(pack, NULL, 0, NULL) == ADS_ERR_INVALID_ARGUMENT);
    CHECK(ads_pack_id(pack, NULL, 4, &m0_id_len) == ADS_ERR_INVALID_ARGUMENT);
    CHECK(ads_pack_id(pack, NULL, 0, &m0_id_len) == ADS_OK);
    CHECK(m0_id_len == 0);

    /* ads_pack_detector_meta on legacy M0 pack */
    ads_detector_meta_t dmeta;
    memset(&dmeta, 0, sizeof(dmeta));
    CHECK(ads_pack_detector_meta(NULL, card_id, &dmeta) == ADS_ERR_INVALID_ARGUMENT);
    CHECK(ads_pack_detector_meta(pack, card_id, NULL) == ADS_ERR_INVALID_ARGUMENT);
    dmeta.struct_size = sizeof(dmeta) - 1;
    CHECK(ads_pack_detector_meta(pack, card_id, &dmeta) == ADS_ERR_INVALID_STRUCT_SIZE);
    dmeta.struct_size = sizeof(dmeta);
    CHECK(ads_pack_detector_meta(pack, 999u, &dmeta) == ADS_ERR_DETECTOR_NOT_FOUND);

    CHECK(ads_pack_detector_meta(pack, card_id, &dmeta) == ADS_OK);
    CHECK(dmeta.struct_size == sizeof(ads_detector_meta_t));
    CHECK(dmeta.severity == ADS_SEVERITY_CRITICAL);
    CHECK(dmeta._reserved == 0);
    CHECK(dmeta.flags == 0);
    CHECK(dmeta.category_utf8.len == 7 && memcmp(dmeta.category_utf8.ptr, "finance", 7) == 0);
    CHECK(dmeta.jurisdiction_utf8.len == 6 &&
          memcmp(dmeta.jurisdiction_utf8.ptr, "global", 6) == 0);

    CHECK(ads_pack_detector_meta(pack, inn_id, &dmeta) == ADS_OK);
    CHECK(dmeta.severity == ADS_SEVERITY_HIGH);
    CHECK((dmeta.flags & ADS_META_REQUIRES_CONTEXT) != 0);

    /* Export pattern */
    ads_exported_meta_t meta;
    size_t pat_len = 0;
    CHECK(ads_export_pattern(pack, card_id, ADS_DIALECT_RE2, NULL, 0, &pat_len, &meta) ==
          ADS_ERR_BUFFER_TOO_SMALL);
    CHECK(pat_len > 0);
    uint8_t* pat_buf = (uint8_t*)malloc(pat_len);
    CHECK(pat_buf != NULL);
    CHECK(ads_export_pattern(pack, card_id, ADS_DIALECT_RE2, pat_buf, pat_len, &pat_len,
                             &meta) == ADS_OK);
    CHECK(meta.max_match_bytes == 19);
    CHECK(meta.left_boundary_kind == ADS_BOUNDARY_DIGIT);
    CHECK(meta.right_boundary_kind == ADS_BOUNDARY_DIGIT);
    free(pat_buf);

    CHECK(ads_export_pattern(pack, pcre2_id, ADS_DIALECT_RE2, NULL, 0, &pat_len, &meta) ==
          ADS_ERR_UNSUPPORTED_DIALECT);
    CHECK(ads_export_pattern(pack, pcre2_id, ADS_DIALECT_PCRE2, NULL, 0, &pat_len, &meta) ==
          ADS_ERR_BUFFER_TOO_SMALL);
    uint8_t* pcre_buf = (uint8_t*)malloc(pat_len);
    CHECK(pcre_buf != NULL);
    CHECK(ads_export_pattern(pack, pcre2_id, ADS_DIALECT_PCRE2, pcre_buf, pat_len, &pat_len,
                             &meta) == ADS_OK);
    CHECK(meta.max_match_bytes == 32);
    free(pcre_buf);

    /* ads_refine_span */
    size_t vs = 0;
    size_t ve = 0;
    const char* quoted = "\"4276 3800 1234 5679\"";
    CHECK(ads_refine_span(pack, card_id, (const uint8_t*)quoted, strlen(quoted), 0,
                          strlen(quoted), ADS_REFINE_TRIM_WRAPPER, &vs, &ve) == ADS_OK);
    CHECK(vs == 1 && ve == 20);

    const char* eof_space = "id: 4276 3800 1234 5679 ";
    CHECK(ads_refine_span(pack, card_id, (const uint8_t*)eof_space, strlen(eof_space), 4,
                          strlen(eof_space), ADS_REFINE_TRIM_WRAPPER, &vs, &ve) == ADS_OK);
    CHECK(vs == 4 && ve == 23);

    const char* bare = "4276 3800 1234 5679";
    CHECK(ads_refine_span(pack, card_id, (const uint8_t*)bare, strlen(bare), 0, strlen(bare),
                          ADS_REFINE_TRIM_WRAPPER, &vs, &ve) == ADS_OK);
    CHECK(vs == 0 && ve == 19);

    const char* bad_bound = "id: 94276 3800 1234 5679 ";
    CHECK(ads_refine_span(pack, card_id, (const uint8_t*)bad_bound, strlen(bad_bound), 5,
                          strlen(bad_bound), ADS_REFINE_TRIM_WRAPPER, &vs, &ve) ==
          ADS_ERR_BOUNDARY_MISMATCH);

    /* flags == 0: boundary-only check without trimming */
    CHECK(ads_refine_span(pack, card_id, (const uint8_t*)bare, strlen(bare), 0, strlen(bare),
                          0, &vs, &ve) == ADS_OK);
    CHECK(vs == 0 && ve == 19);
    CHECK(ads_refine_span(pack, card_id, (const uint8_t*)quoted, strlen(quoted), 0,
                          strlen(quoted), 0, &vs, &ve) == ADS_ERR_BOUNDARY_MISMATCH);
    CHECK(ads_refine_span(pack, card_id, (const uint8_t*)quoted, strlen(quoted), 1, 20, 0, &vs,
                          &ve) == ADS_OK);
    CHECK(vs == 1 && ve == 20);
    CHECK(ads_refine_span(pack, card_id, (const uint8_t*)bad_bound, strlen(bad_bound), 5, 24,
                          0, &vs, &ve) == ADS_ERR_BOUNDARY_MISMATCH);

    /* pcre2 -> ADS_ERR_UNSUPPORTED_DIALECT under ADS_REFINE_TRIM_WRAPPER */
    const char* passport_sample = "4509123456";
    CHECK(ads_refine_span(pack, pcre2_id, (const uint8_t*)passport_sample,
                          strlen(passport_sample), 0, strlen(passport_sample),
                          ADS_REFINE_TRIM_WRAPPER, &vs, &ve) ==
          ADS_ERR_UNSUPPORTED_DIALECT);

    /* ads_verify and ads_verify_batch */
    ads_verdict_result_t vr;
    CHECK(ads_verify(pack, card_id, (const uint8_t*)bare, strlen(bare), &vr) == ADS_OK);
    CHECK(vr.verdict == ADS_VERDICT_PASS && vr.strength == ADS_STRENGTH_CHECKSUM_CRYPTO);

    const char* bad_card = "4276 3800 1234 5670";
    CHECK(ads_verify(pack, card_id, (const uint8_t*)bad_card, strlen(bad_card), &vr) == ADS_OK);
    CHECK(vr.verdict == ADS_VERDICT_FAIL && vr.strength == ADS_STRENGTH_NONE);

    const char* corp_tp = "CORP-391827";
    CHECK(ads_verify(pack, custom_id, (const uint8_t*)corp_tp, strlen(corp_tp), &vr) == ADS_OK);
    CHECK(vr.verdict == ADS_VERDICT_UNKNOWN && vr.strength == ADS_STRENGTH_STRUCTURAL);

    const char* corp_fp = "CORP-000000";
    CHECK(ads_verify(pack, custom_id, (const uint8_t*)corp_fp, strlen(corp_fp), &vr) == ADS_OK);
    CHECK(vr.verdict == ADS_VERDICT_FAIL && vr.strength == ADS_STRENGTH_NONE);

    const char* inn_tp = "500100732259";
    const char* inn_fp = "500100732250";
    ads_slice_t batch_items[2] = {
        {(const uint8_t*)inn_tp, strlen(inn_tp)},
        {(const uint8_t*)inn_fp, strlen(inn_fp)},
    };
    ads_verdict_result_t batch_out[2];
    CHECK(ads_verify_batch(pack, inn_id, batch_items, 2, batch_out) == ADS_OK);
    CHECK(batch_out[0].verdict == ADS_VERDICT_PASS &&
          batch_out[0].strength == ADS_STRENGTH_CHECKSUM_CRYPTO);
    CHECK(batch_out[1].verdict == ADS_VERDICT_FAIL &&
          batch_out[1].strength == ADS_STRENGTH_NONE);

    /* ads_verify_batch atomic 2-pass UTF-8 validation: mid-batch error leaves out_verdicts untouched */
    const uint8_t bad_utf8_byte = 0xFFu;
    ads_slice_t atomic_items[3] = {
        {(const uint8_t*)inn_tp, strlen(inn_tp)},
        {(const uint8_t*)inn_fp, strlen(inn_fp)},
        {&bad_utf8_byte, 1},
    };
    ads_verdict_result_t atomic_out[3] = {
        {0xDEADBEEFu, 0xCAFEBABEu},
        {0xDEADBEEFu, 0xCAFEBABEu},
        {0xDEADBEEFu, 0xCAFEBABEu},
    };
    CHECK(ads_verify_batch(pack, inn_id, atomic_items, 3, atomic_out) ==
          ADS_ERR_INVALID_ARGUMENT);
    for (size_t i = 0; i < 3; i++) {
        CHECK(atomic_out[i].verdict == 0xDEADBEEFu && atomic_out[i].strength == 0xCAFEBABEu);
    }
    uint8_t batch_err_buf[64] = {0};
    size_t batch_err_len = 0;
    CHECK(ads_last_error_message(batch_err_buf, sizeof(batch_err_buf), &batch_err_len) == ADS_OK);
    CHECK(strcmp((const char*)batch_err_buf, "items[2] contains invalid UTF-8") == 0);

    /* Two-step ads_mask + required == 0 + invalid mask_char/strategy */
    ads_mask_config_t mask_cfg = {ADS_MASK_PRESERVE_FORMAT, 4, 4, (uint32_t)'*'};
    uint8_t small_mask[4] = {0};
    size_t mask_len = 0;
    CHECK(ads_mask(&mask_cfg, (const uint8_t*)bare, strlen(bare), small_mask, 4, &mask_len) ==
          ADS_ERR_BUFFER_TOO_SMALL);
    CHECK(mask_len == 19);

    uint8_t full_mask[32] = {0};
    CHECK(ads_mask(&mask_cfg, (const uint8_t*)bare, strlen(bare), full_mask, 19, &mask_len) ==
          ADS_OK);
    CHECK(mask_len == 19 && memcmp(full_mask, "4276 **** **** 5679", 19) == 0);

    size_t empty_mask_len = 999;
    CHECK(ads_mask(&mask_cfg, NULL, 0, NULL, 0, &empty_mask_len) == ADS_OK);
    CHECK(empty_mask_len == 0);

    ads_mask_config_t bad_char_cfg = {ADS_MASK_REDACT, 0, 0, 0xD800u};
    CHECK(ads_mask(&bad_char_cfg, (const uint8_t*)bare, strlen(bare), full_mask, 32,
                   &mask_len) == ADS_ERR_INVALID_ARGUMENT);
    ads_mask_config_t bad_strat_cfg = {99u, 0, 0, (uint32_t)'*'};
    CHECK(ads_mask(&bad_strat_cfg, (const uint8_t*)bare, strlen(bare), full_mask, 32,
                   &mask_len) == ADS_ERR_INVALID_ARGUMENT);

    /* ADS_MASK_REDACT_LABEL via ads_mask -> "[REDACTED]" (length 10) */
    ads_mask_config_t redact_label_cfg = {ADS_MASK_REDACT_LABEL, 0, 0, (uint32_t)'*'};
    CHECK(ads_mask(&redact_label_cfg, (const uint8_t*)bare, strlen(bare), small_mask, 4,
                   &mask_len) == ADS_ERR_BUFFER_TOO_SMALL);
    CHECK(mask_len == 10);
    memset(full_mask, 0, sizeof(full_mask));
    CHECK(ads_mask(&redact_label_cfg, (const uint8_t*)bare, strlen(bare), full_mask, 10,
                   &mask_len) == ADS_OK);
    CHECK(mask_len == 10 && memcmp(full_mask, "[REDACTED]", 10) == 0);

    /* ads_mask_detector */
    memset(full_mask, 0, sizeof(full_mask));
    CHECK(ads_mask_detector(pack, card_id, (const uint8_t*)bare, strlen(bare), full_mask, 19,
                            &mask_len) == ADS_OK);
    CHECK(mask_len == 19 && memcmp(full_mask, "4276 **** **** 5679", 19) == 0);

#ifdef ADS_FFI_TEST_HOOKS
    CHECK(ads_test_trigger_panic() == ADS_ERR_INTERNAL_PANIC);
    size_t panic_err_len = 0;
    CHECK(ads_last_error_message(NULL, 0, &panic_err_len) == ADS_ERR_BUFFER_TOO_SMALL);
    CHECK(panic_err_len > 1);
    uint8_t* panic_buf = (uint8_t*)malloc(panic_err_len);
    CHECK(panic_buf != NULL);
    CHECK(ads_last_error_message(panic_buf, panic_err_len, &panic_err_len) == ADS_OK);
    CHECK(strstr((const char*)panic_buf, "panic") != NULL);
    free(panic_buf);
#endif

    ads_pack_free(pack);

    /* M1 pack_id, ADS_META_REQUIRES_CONTEXT on KeyValueAssign, and min_engine_abi=3 -> ADS_ERR_ABI_VERSION */
    ads_pubkey_t m1_pk;
    CHECK(load_pubkey_hex_file(m1_pub_path, &m1_pk));

    ads_pack_t* abi_v3_pack = NULL;
    CHECK(ads_pack_load_file(abi_v3_path, &m1_pk, 1, ADS_TRUST_REPLACE_BUILTIN, &abi_v3_pack) ==
          ADS_ERR_ABI_VERSION);
    CHECK(abi_v3_pack == NULL);

    uint8_t* abi_v3_bytes = NULL;
    size_t abi_v3_len = 0;
    CHECK(read_entire_file(abi_v3_path, &abi_v3_bytes, &abi_v3_len));
    CHECK(ads_pack_load_bytes(abi_v3_bytes, abi_v3_len, &m1_pk, 1, ADS_TRUST_REPLACE_BUILTIN,
                              &abi_v3_pack) == ADS_ERR_ABI_VERSION);
    free(abi_v3_bytes);

    ads_pack_t* m1_pack = NULL;
    CHECK(ads_pack_load_file(m1_pack_path, &m1_pk, 1, ADS_TRUST_REPLACE_BUILTIN, &m1_pack) ==
          ADS_OK);
    CHECK(m1_pack != NULL);

    size_t m1_id_len = 0;
    CHECK(ads_pack_id(m1_pack, NULL, 0, &m1_id_len) == ADS_ERR_BUFFER_TOO_SMALL);
    CHECK(m1_id_len == 11);
    uint8_t small_id[4] = {0};
    size_t small_id_len = 0;
    CHECK(ads_pack_id(m1_pack, small_id, sizeof(small_id), &small_id_len) ==
          ADS_ERR_BUFFER_TOO_SMALL);
    CHECK(small_id_len == 11);
    uint8_t full_id[16] = {0};
    CHECK(ads_pack_id(m1_pack, full_id, 11, &m1_id_len) == ADS_OK);
    CHECK(m1_id_len == 11 && memcmp(full_id, "ads.finance", 11) == 0);

    uint16_t m1_card_id = 0xFFFFu;
    uint16_t m1_kv_id = 0xFFFFu;
    CHECK(ads_pack_find_detector(m1_pack, (const uint8_t*)"finance.card_test", 17, &m1_card_id) ==
          ADS_OK);
    CHECK(ads_pack_find_detector(m1_pack, (const uint8_t*)"ru.secret.kv", 12, &m1_kv_id) ==
          ADS_OK);

    ads_detector_meta_t m1_meta;
    memset(&m1_meta, 0, sizeof(m1_meta));
    m1_meta.struct_size = sizeof(m1_meta);
    CHECK(ads_pack_detector_meta(m1_pack, m1_card_id, &m1_meta) == ADS_OK);
    CHECK(m1_meta.flags == 0);
    CHECK(m1_meta.category_utf8.len == 7 &&
          memcmp(m1_meta.category_utf8.ptr, "finance", 7) == 0);
    CHECK(m1_meta.jurisdiction_utf8.len == 6 &&
          memcmp(m1_meta.jurisdiction_utf8.ptr, "global", 6) == 0);

    memset(&m1_meta, 0, sizeof(m1_meta));
    m1_meta.struct_size = sizeof(m1_meta);
    CHECK(ads_pack_detector_meta(m1_pack, m1_kv_id, &m1_meta) == ADS_OK);
    CHECK(m1_meta.severity == ADS_SEVERITY_HIGH);
    CHECK((m1_meta.flags & ADS_META_REQUIRES_CONTEXT) != 0);
    CHECK(m1_meta.category_utf8.len == 6 &&
          memcmp(m1_meta.category_utf8.ptr, "secret", 6) == 0);
    CHECK(m1_meta.jurisdiction_utf8.len == 2 &&
          memcmp(m1_meta.jurisdiction_utf8.ptr, "ru", 2) == 0);

    /* ADS_MASK_REDACT_LABEL via ads_mask_detector -> "[RU_REDACT_LABEL]" */
    uint16_t m1_redact_id = 0xFFFFu;
    CHECK(ads_pack_find_detector(m1_pack, (const uint8_t*)"ru.redact.label", 15,
                                 &m1_redact_id) == ADS_OK);
    uint8_t redact_small[8] = {0};
    size_t redact_len = 0;
    const char* redact_sample = "123456";
    CHECK(ads_mask_detector(m1_pack, m1_redact_id, (const uint8_t*)redact_sample,
                            strlen(redact_sample), redact_small, sizeof(redact_small),
                            &redact_len) == ADS_ERR_BUFFER_TOO_SMALL);
    CHECK(redact_len == 17);
    uint8_t redact_full[32] = {0};
    CHECK(ads_mask_detector(m1_pack, m1_redact_id, (const uint8_t*)redact_sample,
                            strlen(redact_sample), redact_full, sizeof(redact_full),
                            &redact_len) == ADS_OK);
    CHECK(redact_len == 17 && memcmp(redact_full, "[RU_REDACT_LABEL]", 17) == 0);

    ads_pack_free(m1_pack);
    return 0;
}
