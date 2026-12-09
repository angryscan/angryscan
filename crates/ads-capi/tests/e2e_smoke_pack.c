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

    size_t pack_count = 0;
    CHECK(ads_pack_detector_count(pack, &pack_count) == ADS_OK);
    CHECK(pack_count >= 2);

    const char* card_sample = "4276 3800 1234 5679";
    const char* inn_sample = "500100732259";
    uint16_t card_pack_id = 0xFFFFu;
    uint16_t inn_pack_id = 0xFFFFu;
    char card_key[256] = {0};
    size_t card_key_len = 0;
    char inn_key[256] = {0};
    size_t inn_key_len = 0;

    for (size_t i = 0; i < pack_count; i++) {
        uint16_t id = (uint16_t)i;
        char key_buf[256];
        size_t key_len = 0;
        CHECK(ads_pack_detector_key(pack, id, (uint8_t*)key_buf, sizeof(key_buf) - 1,
                                    &key_len) == ADS_OK);
        key_buf[key_len] = '\0';

        if (card_key_len == 0 &&
            (strstr(key_buf, "card") != NULL || strstr(key_buf, "pan") != NULL)) {
            ads_verdict_result_t vr;
            if (ads_verify(pack, id, (const uint8_t*)card_sample, strlen(card_sample), &vr) ==
                    ADS_OK &&
                vr.verdict == ADS_VERDICT_PASS) {
                card_pack_id = id;
                memcpy(card_key, key_buf, key_len + 1);
                card_key_len = key_len;
            }
        }
        if (inn_key_len == 0 && strstr(key_buf, "inn") != NULL) {
            ads_verdict_result_t vr;
            if (ads_verify(pack, id, (const uint8_t*)inn_sample, strlen(inn_sample), &vr) ==
                    ADS_OK &&
                vr.verdict == ADS_VERDICT_PASS) {
                inn_pack_id = id;
                memcpy(inn_key, key_buf, key_len + 1);
                inn_key_len = key_len;
            }
        }
    }
    CHECK(card_key_len > 0 && inn_key_len > 0);

    /* Export pattern, refine span, verify, mask on pack */
    ads_exported_meta_t meta;
    size_t pat_len = 0;
    CHECK(ads_export_pattern(pack, card_pack_id, ADS_DIALECT_RE2, NULL, 0, &pat_len, &meta) ==
          ADS_ERR_BUFFER_TOO_SMALL);
    uint8_t* pat_buf = (uint8_t*)malloc(pat_len);
    CHECK(pat_buf != NULL);
    CHECK(ads_export_pattern(pack, card_pack_id, ADS_DIALECT_RE2, pat_buf, pat_len, &pat_len,
                             &meta) == ADS_OK);
    free(pat_buf);

    const char* wrapped = "\"4276 3800 1234 5679\"";
    size_t vs = 0;
    size_t ve = 0;
    CHECK(ads_refine_span(pack, card_pack_id, (const uint8_t*)wrapped, strlen(wrapped), 0,
                          strlen(wrapped), ADS_REFINE_TRIM_WRAPPER, &vs, &ve) == ADS_OK);
    CHECK(vs == 1 && ve == 20);

    ads_verdict_result_t vr;
    CHECK(ads_verify(pack, inn_pack_id, (const uint8_t*)inn_sample, strlen(inn_sample), &vr) ==
          ADS_OK);
    CHECK(vr.verdict == ADS_VERDICT_PASS);

    uint8_t masked[64] = {0};
    size_t masked_len = 0;
    CHECK(ads_mask_detector(pack, card_pack_id, (const uint8_t*)card_sample,
                            strlen(card_sample), masked, sizeof(masked),
                            &masked_len) == ADS_OK);
    CHECK(masked_len > 0 && memcmp(masked, card_sample, strlen(card_sample)) != 0);

    /* Compile plan and free pack */
    ads_plan_t* plan = NULL;
    CHECK(ads_plan_new(pack, &plan) == ADS_OK);
    ads_pack_free(pack);
    pack = NULL;

    uint16_t card_plan_id = 0xFFFFu;
    uint16_t inn_plan_id = 0xFFFFu;
    CHECK(ads_plan_find_detector(plan, (const uint8_t*)card_key, card_key_len,
                                 &card_plan_id) == ADS_OK);
    CHECK(ads_plan_find_detector(plan, (const uint8_t*)inn_key, inn_key_len,
                                 &inn_plan_id) == ADS_OK);

    ads_scratch_t* scratch = NULL;
    CHECK(ads_scratch_new(plan, 0, &scratch) == ADS_OK);

    const char* text = "card 4276 3800 1234 5679";
    ads_findings_t* tf = NULL;
    CHECK(ads_scan_text(plan, scratch, (const uint8_t*)text, strlen(text), &tf) == ADS_OK);
    size_t tlen = ads_findings_len(tf);
    CHECK(tlen >= 1);
    int saw_card = 0;
    for (size_t i = 0; i < tlen; i++) {
        ads_finding_view_t v;
        CHECK(ads_findings_get(tf, i, &v) == ADS_OK);
        if (v.detector_id == card_plan_id) {
            saw_card = 1;
        }
    }
    CHECK(saw_card);
    ads_findings_free(tf);

    ads_field_t fields[1] = {
        {(const uint8_t*)"inn", 3, (const uint8_t*)inn_sample, strlen(inn_sample)},
    };
    ads_findings_t* rf = NULL;
    CHECK(ads_scan_record(plan, scratch, fields, 1, &rf) == ADS_OK);
    size_t rlen = ads_findings_len(rf);
    CHECK(rlen >= 1);
    int saw_inn = 0;
    for (size_t i = 0; i < rlen; i++) {
        ads_finding_view_t v;
        CHECK(ads_findings_get(rf, i, &v) == ADS_OK);
        if (v.detector_id == inn_plan_id && v.field_index == 0) {
            saw_inn = 1;
        }
    }
    CHECK(saw_inn);
    ads_findings_free(rf);

    ads_scratch_free(scratch);
    ads_plan_free(plan);
    return 0;
}
