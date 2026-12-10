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

static int matches_checksum_sample(const ads_pack_t* pack, uint16_t id, const char* sample) {
    size_t len = strlen(sample);
    size_t vs = 0;
    size_t ve = 0;
    if (ads_refine_span(pack, id, (const uint8_t*)sample, len, 0, len,
                        ADS_REFINE_TRIM_WRAPPER, &vs, &ve) != ADS_OK) {
        return 0;
    }
    if (vs != 0 || ve != len) {
        return 0;
    }
    ads_verdict_result_t vr;
    return ads_verify(pack, id, (const uint8_t*)sample, len, &vr) == ADS_OK &&
           vr.verdict == ADS_VERDICT_PASS &&
           vr.strength == ADS_STRENGTH_CHECKSUM_CRYPTO;
}

int main(int argc, char** argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <pack.adspack> <pack.pub>\n", argv[0]);
        return 2;
    }
    const char* pack_path = argv[1];
    const char* pub_path = argv[2];

    CHECK(ads_abi_version() == 1u);

    ads_pubkey_t valid_pk;
    CHECK(load_pubkey_hex_file(pub_path, &valid_pk));
    ads_pubkey_t wrong_pk;
    memset(&wrong_pk, 0, sizeof(wrong_pk));
    wrong_pk.bytes[0] = 1;

    ads_pack_t* pack = NULL;
    CHECK(ads_pack_load_file(pack_path, &wrong_pk, 1, ADS_TRUST_REPLACE_BUILTIN, &pack) ==
          ADS_ERR_UNKNOWN_SIGNING_KEY);
    CHECK(ads_pack_load_file(pack_path, &valid_pk, 1, ADS_TRUST_REPLACE_BUILTIN, &pack) ==
          ADS_OK);
    CHECK(pack != NULL);

    size_t pack_id_len = 0;
    ads_status_t pack_id_rc = ads_pack_id(pack, NULL, 0, &pack_id_len);
    if (pack_id_rc == ADS_ERR_BUFFER_TOO_SMALL) {
        CHECK(pack_id_len > 0);
        uint8_t* pack_id_buf = (uint8_t*)malloc(pack_id_len + 1);
        CHECK(pack_id_buf != NULL);
        CHECK(ads_pack_id(pack, pack_id_buf, pack_id_len, &pack_id_len) == ADS_OK);
        free(pack_id_buf);
    } else {
        CHECK(pack_id_rc == ADS_OK && pack_id_len == 0);
    }

    size_t count = 0;
    CHECK(ads_pack_detector_count(pack, &count) == ADS_OK);
    CHECK(count >= 1);

    const char* card_sample = "4276 3800 1234 5679";
    const char* inn_sample = "500100732259";
    uint16_t card_id = 0xFFFFu;
    uint16_t inn_id = 0xFFFFu;
    uint16_t first_linear_id = 0xFFFFu;
    int found_card = 0;
    int found_inn = 0;
    int has_exported = 0;

    for (size_t i = 0; i < count; i++) {
        uint16_t id = (uint16_t)i;
        char key_buf[256];
        size_t key_len = 0;
        CHECK(ads_pack_detector_key(pack, id, (uint8_t*)key_buf, sizeof(key_buf) - 1,
                                    &key_len) == ADS_OK);
        key_buf[key_len] = '\0';

        uint16_t looked_up = 0xFFFFu;
        CHECK(ads_pack_find_detector(pack, (const uint8_t*)key_buf, key_len, &looked_up) ==
              ADS_OK);
        CHECK(looked_up == id);

        ads_detector_meta_t dmeta;
        memset(&dmeta, 0, sizeof(dmeta));
        dmeta.struct_size = sizeof(dmeta);
        CHECK(ads_pack_detector_meta(pack, id, &dmeta) == ADS_OK);
        CHECK(dmeta.severity >= ADS_SEVERITY_LOW && dmeta.severity <= ADS_SEVERITY_CRITICAL);
        CHECK(dmeta._reserved == 0);
        CHECK(dmeta.category_utf8.len > 0 && dmeta.category_utf8.ptr != NULL);
        CHECK(dmeta.jurisdiction_utf8.len > 0 && dmeta.jurisdiction_utf8.ptr != NULL);

        ads_exported_meta_t emeta;
        size_t pat_len = 0;
        ads_status_t exp_rc =
            ads_export_pattern(pack, id, ADS_DIALECT_RE2, NULL, 0, &pat_len, &emeta);
        uint32_t dialect = ADS_DIALECT_RE2;
        if (exp_rc == ADS_ERR_UNSUPPORTED_DIALECT) {
            dialect = ADS_DIALECT_PCRE2;
            exp_rc = ads_export_pattern(pack, id, dialect, NULL, 0, &pat_len, &emeta);
        } else if (first_linear_id == 0xFFFFu) {
            first_linear_id = id;
        }
        CHECK(exp_rc == ADS_ERR_BUFFER_TOO_SMALL && pat_len > 0);
        uint8_t* pat_buf = (uint8_t*)malloc(pat_len);
        CHECK(pat_buf != NULL);
        CHECK(ads_export_pattern(pack, id, dialect, pat_buf, pat_len, &pat_len, &emeta) ==
              ADS_OK);
        CHECK(emeta.max_match_bytes > 0);
        free(pat_buf);
        has_exported = 1;

        if (!found_card && (strstr(key_buf, "card") != NULL || strstr(key_buf, "pan") != NULL) &&
            matches_checksum_sample(pack, id, card_sample)) {
            card_id = id;
            found_card = 1;
        }
        if (!found_inn && strstr(key_buf, "inn") != NULL &&
            matches_checksum_sample(pack, id, inn_sample)) {
            inn_id = id;
            found_inn = 1;
        }
    }
    CHECK(has_exported);

    if (found_card) {
        ads_exported_meta_t meta;
        size_t pat_len = 0;
        CHECK(ads_export_pattern(pack, card_id, ADS_DIALECT_RE2, NULL, 0, &pat_len, &meta) ==
              ADS_ERR_BUFFER_TOO_SMALL);
        uint8_t* pat_buf = (uint8_t*)malloc(pat_len);
        CHECK(pat_buf != NULL);
        CHECK(ads_export_pattern(pack, card_id, ADS_DIALECT_RE2, pat_buf, pat_len, &pat_len,
                                 &meta) == ADS_OK);
        CHECK(meta.max_match_bytes >= 19);
        free(pat_buf);

        const char* wrapped = "\"4276 3800 1234 5679\"";
        size_t vs = 0;
        size_t ve = 0;
        CHECK(ads_refine_span(pack, card_id, (const uint8_t*)wrapped, strlen(wrapped), 0,
                              strlen(wrapped), ADS_REFINE_TRIM_WRAPPER, &vs, &ve) == ADS_OK);
        CHECK(vs == 1 && ve == 20);

        ads_verdict_result_t vr;
        CHECK(ads_verify(pack, card_id, (const uint8_t*)"4276 3800 1234 5670", 19, &vr) ==
              ADS_OK);
        CHECK(vr.verdict == ADS_VERDICT_FAIL);
    }

    if (found_inn) {
        ads_verdict_result_t vr;
        CHECK(ads_verify(pack, inn_id, (const uint8_t*)"500100732250", 12, &vr) == ADS_OK);
        CHECK(vr.verdict == ADS_VERDICT_FAIL);
    }

    /* Generic verify + mask_detector on a present detector */
    uint16_t check_id = found_card ? card_id : (first_linear_id != 0xFFFFu ? first_linear_id : 0);
    const char* mask_sample = found_card ? card_sample : "sample_1234567890";
    ads_verdict_result_t vr_generic;
    CHECK(ads_verify(pack, check_id, (const uint8_t*)mask_sample, strlen(mask_sample),
                     &vr_generic) == ADS_OK);

    /* Masking */
    ads_mask_config_t cfg = {ADS_MASK_PRESERVE_FORMAT, 4, 4, (uint32_t)'*'};
    uint8_t masked[64] = {0};
    size_t masked_len = 0;
    CHECK(ads_mask(&cfg, (const uint8_t*)card_sample, strlen(card_sample), masked,
                   sizeof(masked), &masked_len) == ADS_OK);
    CHECK(masked_len == 19 && memcmp(masked, "4276 **** **** 5679", 19) == 0);

    memset(masked, 0, sizeof(masked));
    CHECK(ads_mask_detector(pack, check_id, (const uint8_t*)mask_sample, strlen(mask_sample),
                            masked, sizeof(masked), &masked_len) == ADS_OK);
    CHECK(masked_len > 0 && memcmp(masked, mask_sample, strlen(mask_sample)) != 0);

    ads_pack_free(pack);
    return 0;
}
