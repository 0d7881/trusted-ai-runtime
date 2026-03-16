/**
 * @file test_session_mgr.c
 * @brief Unit tests for secure confirmation session management.
 */

#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "session_mgr.h"

#define TEST_DISPLAY_HASH "11aa22bb33cc44dd55ee66ff77aa88bb99cc00dd11ee22ff33aa44bb55cc66dd"
#define TEST_RUNTIME_BINDING_HASH \
    "22bb33cc44dd55ee66ff77aa88bb99cc00dd11ee22ff33aa44bb55cc66dd77ee"
#define TEST_DECISION_BINDING_JSON \
    "{\"model\":\"qwen3.5:9b\",\"prompt_sha256\":\"494c10cef91da137075a160a7e56ec03d3ea19a625237e8b5086ceff76d7512e\",\"risk_source\":\"rules+action_intent\",\"route\":\"redact_forward\",\"target\":\"llm.generate\",\"trust_level\":\"public_cloud\"}"
#define TEST_DECISION_BINDING_DIGEST \
    "4392927e11f86b076319fedb6fd034e42a3e310629173ccdfae2d4e978787f45"
#define TEST_ACTION_INTENT_DIGEST \
    "33cc44dd55ee66ff77aa88bb99cc00dd11ee22ff33aa44bb55cc66dd77ee88ff"
#define TEST_EGRESS_INTENT_DIGEST \
    "44dd55ee66ff77aa88bb99cc00dd11ee22ff33aa44bb55cc66dd77ee88ff99aa"
#define TEST_INTENT_ADJUDICATION_DIGEST \
    "55ee66ff77aa88bb99cc00dd11ee22ff33aa44bb55cc66dd77ee88ff99aa00bb"
#define TEST_EXECUTION_BINDING_JSON \
    "{\"buffer_epoch\":6,\"encoder_load_epoch\":3,\"encoder_measurement\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"head_load_epoch\":4,\"head_measurement\":\"2222222222222222222222222222222222222222222222222222222222222222\",\"input_origin\":\"shared_buffer\",\"mode\":\"shared_buffer_inference\",\"protected_components\":[\"risk_head\"],\"runtime_binding_hash\":\"22bb33cc44dd55ee66ff77aa88bb99cc00dd11ee22ff33aa44bb55cc66dd77ee\",\"runtime_generation\":7}"
#define TEST_EXECUTION_BINDING_DIGEST \
    "ca7b8277187188e2cb6a52381d82bce722337dd246fb471720870075646274fe"
#define TEST_EXECUTION_LINEAGE_DIGEST \
    "55ee66ff77aa88bb99cc00dd11ee22ff33aa44bb55cc66dd77ee88ff99aa00bb"

static const uint8_t TEST_KEY[32] = {
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
    0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
};

static const uint8_t TEST_MEASUREMENT[32] = {
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11,
    0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
    0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
    0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01,
};

static void build_long_intent_adjudication_json(char *out, size_t out_size) {
    static const char *segment = "incident review share package ";
    char subject[768] = {0};
    size_t offset = 0;

    assert(out != NULL);
    assert(out_size > 0);
    for (size_t index = 0; index < 20; index++) {
        int written = snprintf(
            subject + offset,
            sizeof(subject) - offset,
            "%s",
            segment
        );

        assert(written > 0);
        offset += (size_t)written;
    }
    assert(offset > 0);
    subject[offset - 1] = '\0';
    assert(snprintf(
               out,
               out_size,
               "{\"action_type\":\"prepare_external_approval_summary\","
               "\"subject\":\"%s\","
               "\"egress_channel\":\"public_cloud_model\","
               "\"data_sensitivity\":\"declared\","
               "\"data_label_count\":24,"
               "\"reason_codes\":[\"non_local_egress\",\"declared_data_labels\"],"
               "\"intent_risk\":\"sensitive\"}",
               subject
           ) > 0);
}

static void wait_for_session_expiry(const SecureSession *session) {
    char token[TOKEN_HEX_LEN + 1] = {0};

    for (int attempt = 0; attempt < 5; attempt++) {
        sleep(1);
        if (session_issue_confirmation(session->session_id, session->capability,
                                       "digest-expire", "summary",
                                       TEST_DISPLAY_HASH, TEST_RUNTIME_BINDING_HASH,
                                       TEST_ACTION_INTENT_DIGEST,
                                       TEST_EGRESS_INTENT_DIGEST,
                                       TEST_MEASUREMENT,
                                       token, sizeof(token)) == -1) {
            return;
        }
    }

    assert(!"session did not expire within expected TTL window");
}

int main(void) {
    SecureSession session = {0};
    SecureSession expiring = {0};
    SecureSession replacement = {0};
    SecureSession bound = {0};
    char long_intent_adjudication_json[1400] = {0};
    char *copied_intent_adjudication_json = NULL;
    char token[TOKEN_HEX_LEN + 1] = {0};

    printf("=== Session Manager Tests ===\n");

    session_mgr_init(TEST_KEY, sizeof(TEST_KEY));
    build_long_intent_adjudication_json(
        long_intent_adjudication_json,
        sizeof(long_intent_adjudication_json)
    );
    assert(strlen(long_intent_adjudication_json) + 1 > 512);

    assert(session_open("req-001", "llm.generate", "confirm,invoke",
                        TEST_MEASUREMENT, &session) == 0);
    assert(session_bind_confirmation_material(
               session.session_id,
               session.capability,
               "digest-001",
               "summary",
               TEST_DISPLAY_HASH,
               TEST_RUNTIME_BINDING_HASH,
               TEST_DECISION_BINDING_JSON,
               TEST_DECISION_BINDING_DIGEST,
               TEST_ACTION_INTENT_DIGEST,
               TEST_EGRESS_INTENT_DIGEST,
               long_intent_adjudication_json,
               TEST_INTENT_ADJUDICATION_DIGEST,
               TEST_EXECUTION_BINDING_JSON,
               TEST_EXECUTION_BINDING_DIGEST,
               TEST_EXECUTION_LINEAGE_DIGEST
           ) == 0);
    assert(strlen(session.session_id) == SESSION_ID_HEX_LEN);
    assert(strlen(session.capability) == TOKEN_HEX_LEN);
    assert(session_get(session.session_id, session.capability, &bound) == 0);
    assert(strcmp(bound.decision_binding_json, TEST_DECISION_BINDING_JSON) == 0);
    assert(strcmp(bound.decision_binding_digest, TEST_DECISION_BINDING_DIGEST) == 0);
    assert(strcmp(bound.intent_adjudication_digest, TEST_INTENT_ADJUDICATION_DIGEST) == 0);
    assert(strcmp(bound.execution_binding_json, TEST_EXECUTION_BINDING_JSON) == 0);
    assert(strcmp(bound.execution_binding_digest, TEST_EXECUTION_BINDING_DIGEST) == 0);
    assert(strcmp(bound.execution_lineage_digest, TEST_EXECUTION_LINEAGE_DIGEST) == 0);
    assert(
        session_copy_intent_adjudication_json(
            session.session_id,
            session.capability,
            &copied_intent_adjudication_json
        ) == 0
    );
    assert(copied_intent_adjudication_json != NULL);
    assert(
        strcmp(copied_intent_adjudication_json, long_intent_adjudication_json) == 0
    );
    free(copied_intent_adjudication_json);
    printf("  PASS: session open returns session_id and capability\n");

    assert(session_issue_confirmation(session.session_id, session.capability,
                                      "digest-001", "summary",
                                      TEST_DISPLAY_HASH, TEST_RUNTIME_BINDING_HASH,
                                      TEST_ACTION_INTENT_DIGEST,
                                      TEST_EGRESS_INTENT_DIGEST,
                                      TEST_MEASUREMENT,
                                      token, sizeof(token)) == 0);
    assert(strlen(token) == TOKEN_HEX_LEN);
    printf("  PASS: confirmation token issued\n");

    assert(session_verify_confirmation(session.session_id, session.capability,
                                       "digest-001", "summary",
                                       TEST_DISPLAY_HASH, TEST_RUNTIME_BINDING_HASH,
                                       TEST_ACTION_INTENT_DIGEST,
                                       TEST_EGRESS_INTENT_DIGEST,
                                       token,
                                       TEST_MEASUREMENT) == 0);
    printf("  PASS: confirmation token verifies against session\n");

    assert(session_verify_confirmation(session.session_id, session.capability,
                                       "digest-001", "summary",
                                       TEST_DISPLAY_HASH, TEST_RUNTIME_BINDING_HASH,
                                       TEST_ACTION_INTENT_DIGEST,
                                       TEST_EGRESS_INTENT_DIGEST,
                                       token,
                                       TEST_MEASUREMENT) == -1);
    printf("  PASS: confirmation token is single-use\n");

    assert(session_issue_confirmation(session.session_id, session.capability,
                                      "digest-001", "summary",
                                      TEST_DISPLAY_HASH, TEST_RUNTIME_BINDING_HASH,
                                      TEST_ACTION_INTENT_DIGEST,
                                      TEST_EGRESS_INTENT_DIGEST,
                                      TEST_MEASUREMENT,
                                      token, sizeof(token)) == -1);
    printf("  PASS: consumed session cannot issue new confirmation\n");

    assert(session_open("req-expire", "llm.generate", "confirm,invoke",
                        TEST_MEASUREMENT, &expiring) == 0);
    assert(session_bind_confirmation_material(
               expiring.session_id,
               expiring.capability,
               "digest-expire",
               "summary",
               TEST_DISPLAY_HASH,
               TEST_RUNTIME_BINDING_HASH,
               TEST_DECISION_BINDING_JSON,
               TEST_DECISION_BINDING_DIGEST,
               TEST_ACTION_INTENT_DIGEST,
               TEST_EGRESS_INTENT_DIGEST,
               NULL,
               NULL,
               NULL,
               NULL,
               NULL
           ) == 0);
    wait_for_session_expiry(&expiring);
    assert(session_open("req-replacement", "llm.generate", "confirm,invoke",
                        TEST_MEASUREMENT, &replacement) == 0);
    assert(strlen(replacement.session_id) == SESSION_ID_HEX_LEN);
    assert(session_issue_confirmation(expiring.session_id, expiring.capability,
                                      "digest-002", "summary",
                                      TEST_DISPLAY_HASH, TEST_RUNTIME_BINDING_HASH,
                                      TEST_ACTION_INTENT_DIGEST,
                                      TEST_EGRESS_INTENT_DIGEST,
                                      TEST_MEASUREMENT,
                                      token, sizeof(token)) == -1);
    printf("  PASS: expired session is reaped before reuse\n");

    assert(session_open("req-discard", "llm.generate", "confirm,invoke",
                        TEST_MEASUREMENT, &replacement) == 0);
    assert(session_discard(replacement.session_id, replacement.capability) == 0);
    assert(session_get(replacement.session_id, replacement.capability, &bound) == -1);
    printf("  PASS: discarded session releases its slot\n");

    session_mgr_reset();
    printf("=== All session_mgr tests passed ===\n");
    return 0;
}
