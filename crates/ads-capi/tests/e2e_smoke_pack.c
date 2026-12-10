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
    if (argc < 3) {
        fprintf(stderr, "usage: %s <pack.pub> <pack1.adspack> [pack2.adspack ...]\n", argv[0]);
        return 2;
    }
    const char* pub_path = argv[1];
    size_t num_packs = (size_t)(argc - 2);

    CHECK(ads_abi_version() == 1u);

    ads_pubkey_t valid_pk;
    CHECK(load_pubkey_hex_file(pub_path, &valid_pk));
    ads_pubkey_t wrong_pk;
    memset(&wrong_pk, 0, sizeof(wrong_pk));
    wrong_pk.bytes[0] = 1;

    ads_pack_t* wrong_pack = NULL;
    CHECK(ads_pack_load_file(argv[2], &wrong_pk, 1, ADS_TRUST_REPLACE_BUILTIN, &wrong_pack) ==
          ADS_ERR_UNKNOWN_SIGNING_KEY);

    ads_pack_t** packs = (ads_pack_t**)calloc(num_packs, sizeof(ads_pack_t*));
    ads_pack_entry_t* entries = (ads_pack_entry_t*)calloc(num_packs, sizeof(ads_pack_entry_t));
    CHECK(packs != NULL && entries != NULL);

    const char* card_sample = "4276 3800 1234 5679";
    const char* inn_sample = "500100732259";
    char card_key[256] = {0};
    size_t card_key_len = 0;
    char inn_key[256] = {0};
    size_t inn_key_len = 0;
    int did_card_pack_ops = 0;
    int did_inn_pack_ops = 0;

    for (size_t p = 0; p < num_packs; p++) {
        CHECK(ads_pack_load_file(argv[2 + p], &valid_pk, 1, ADS_TRUST_REPLACE_BUILTIN,
                                 &packs[p]) == ADS_OK);
        CHECK(packs[p] != NULL);
        entries[p].pack = packs[p];
        entries[p].source_kind = ADS_PACK_SOURCE_EXTERNAL;
        entries[p]._reserved = 0;

        size_t pid_len = 0;
        ads_status_t pid_rc = ads_pack_id(packs[p], NULL, 0, &pid_len);
        if (pid_rc == ADS_ERR_BUFFER_TOO_SMALL) {
            CHECK(pid_len > 0);
            uint8_t* pid_buf = (uint8_t*)malloc(pid_len + 1);
            CHECK(pid_buf != NULL);
            CHECK(ads_pack_id(packs[p], pid_buf, pid_len, &pid_len) == ADS_OK);
            free(pid_buf);
        } else {
            CHECK(pid_rc == ADS_OK && pid_len == 0);
        }

        size_t pack_count = 0;
        CHECK(ads_pack_detector_count(packs[p], &pack_count) == ADS_OK);
        CHECK(pack_count >= 1);

        for (size_t i = 0; i < pack_count; i++) {
            uint16_t id = (uint16_t)i;
            char key_buf[256];
            size_t key_len = 0;
            CHECK(ads_pack_detector_key(packs[p], id, (uint8_t*)key_buf, sizeof(key_buf) - 1,
                                        &key_len) == ADS_OK);
            key_buf[key_len] = '\0';

            ads_detector_meta_t dmeta;
            memset(&dmeta, 0, sizeof(dmeta));
            dmeta.struct_size = sizeof(dmeta);
            CHECK(ads_pack_detector_meta(packs[p], id, &dmeta) == ADS_OK);
            CHECK(dmeta.category_utf8.len > 0);
            CHECK(dmeta.jurisdiction_utf8.len > 0);

            if (!did_card_pack_ops &&
                (strstr(key_buf, "card") != NULL || strstr(key_buf, "pan") != NULL) &&
                matches_checksum_sample(packs[p], id, card_sample)) {
                memcpy(card_key, key_buf, key_len + 1);
                card_key_len = key_len;

                ads_exported_meta_t meta;
                size_t pat_len = 0;
                CHECK(ads_export_pattern(packs[p], id, ADS_DIALECT_RE2, NULL, 0, &pat_len,
                                         &meta) == ADS_ERR_BUFFER_TOO_SMALL);
                uint8_t* pat_buf = (uint8_t*)malloc(pat_len);
                CHECK(pat_buf != NULL);
                CHECK(ads_export_pattern(packs[p], id, ADS_DIALECT_RE2, pat_buf, pat_len,
                                         &pat_len, &meta) == ADS_OK);
                free(pat_buf);

                const char* wrapped = "\"4276 3800 1234 5679\"";
                size_t vs = 0;
                size_t ve = 0;
                CHECK(ads_refine_span(packs[p], id, (const uint8_t*)wrapped, strlen(wrapped),
                                      0, strlen(wrapped), ADS_REFINE_TRIM_WRAPPER, &vs,
                                      &ve) == ADS_OK);
                CHECK(vs == 1 && ve == 20);

                uint8_t masked[64] = {0};
                size_t masked_len = 0;
                CHECK(ads_mask_detector(packs[p], id, (const uint8_t*)card_sample,
                                        strlen(card_sample), masked, sizeof(masked),
                                        &masked_len) == ADS_OK);
                CHECK(masked_len > 0 &&
                      memcmp(masked, card_sample, strlen(card_sample)) != 0);
                did_card_pack_ops = 1;
            }

            if (!did_inn_pack_ops && strstr(key_buf, "inn") != NULL &&
                matches_checksum_sample(packs[p], id, inn_sample)) {
                memcpy(inn_key, key_buf, key_len + 1);
                inn_key_len = key_len;
                did_inn_pack_ops = 1;
            }
        }
    }

    /* Compile multi-pack plan and free packs immediately to prove Arc ownership */
    ads_plan_t* plan = NULL;
    CHECK(ads_plan_new_multi(entries, num_packs, NULL, &plan) == ADS_OK);
    for (size_t p = 0; p < num_packs; p++) {
        ads_pack_free(packs[p]);
        packs[p] = NULL;
    }
    free(packs);
    free(entries);

    size_t plan_count = 0;
    CHECK(ads_plan_detector_count(plan, &plan_count) == ADS_OK);
    CHECK(plan_count >= 1);

    uint16_t card_plan_id = 0xFFFFu;
    uint16_t inn_plan_id = 0xFFFFu;
    if (card_key_len > 0) {
        CHECK(ads_plan_find_detector(plan, (const uint8_t*)card_key, card_key_len,
                                     &card_plan_id) == ADS_OK);
    }
    if (inn_key_len > 0) {
        CHECK(ads_plan_find_detector(plan, (const uint8_t*)inn_key, inn_key_len,
                                     &inn_plan_id) == ADS_OK);
    }

    ads_scratch_t* scratch = NULL;
    CHECK(ads_scratch_new(plan, 0, &scratch) == ADS_OK);

    ads_scan_options_t balanced_opts = {sizeof(ads_scan_options_t), ADS_PROFILE_BALANCED, 0};
    ads_scan_options_t high_recall_opts = {sizeof(ads_scan_options_t), ADS_PROFILE_HIGH_RECALL, 0};

    const char* text = "card 4276 3800 1234 5679";
    ads_findings_t* tf = NULL;
    CHECK(ads_scan_text_ex(plan, scratch, (const uint8_t*)text, strlen(text), &balanced_opts,
                           &tf) == ADS_OK);
    if (card_plan_id != 0xFFFFu) {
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
    }
    ads_findings_free(tf);

    ads_findings_t* tf_hr = NULL;
    CHECK(ads_scan_text_ex(plan, scratch, (const uint8_t*)text, strlen(text), &high_recall_opts,
                           &tf_hr) == ADS_OK);
    ads_findings_free(tf_hr);

    ads_field_t fields[1] = {
        {(const uint8_t*)"inn", 3, (const uint8_t*)inn_sample, strlen(inn_sample)},
    };
    ads_findings_t* rf = NULL;
    CHECK(ads_scan_record_ex(plan, scratch, fields, 1, NULL, &rf) == ADS_OK);
    if (inn_plan_id != 0xFFFFu) {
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
    }
    ads_findings_free(rf);

    ads_findings_t* rf_hr = NULL;
    CHECK(ads_scan_record_ex(plan, scratch, fields, 1, &high_recall_opts, &rf_hr) == ADS_OK);
    ads_findings_free(rf_hr);

    ads_scratch_free(scratch);
    ads_plan_free(plan);
    return 0;
}
