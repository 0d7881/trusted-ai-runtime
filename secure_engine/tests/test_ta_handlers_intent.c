/**
 * @file test_ta_handlers_intent.c
 * @brief Handler-level tests for structured intent evaluation.
 */

#include "session_mgr.h"
#include "ta_handlers.h"
#include "ta_protocol.h"
#include "ta_protocol_io.h"
#include "cJSON.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define TEST_ACTION_SUMMARY_UTF8_BYTES (MAX_CONFIRMATION_SUMMARY - 1)
#define TEST_CANONICAL_MATCH_DIGEST "9e8538d1267b3851854aee16f66f72dae2b28cf6500a337c09ced9bb9bbc5d88"

static cJSON *read_json_response(int fd, uint8_t expected_cmd) {
    uint8_t header[TA_HEADER_LEN];
    uint8_t payload[4096];
    uint8_t cmd = 0;
    uint32_t payload_len = 0;

    assert(ta_read_exact(fd, header, sizeof(header)) == 0);
    assert(ta_parse_header(header, &cmd, &payload_len) == 0);
    assert(cmd == expected_cmd);
    assert(payload_len > 1);
    assert(payload_len <= sizeof(payload));
    assert(ta_read_exact(fd, payload, payload_len) == 0);
    assert(payload[0] == STATUS_OK);
    return cJSON_ParseWithLength((const char *)(payload + 1), payload_len - 1);
}

static void test_evaluate_intent_returns_canonical_material(void) {
    static const char *request =
        "{\"action_type\":\"prepare_external_approval_summary\","
        "\"subject\":\"incident review share package\","
        "\"data_labels\":[\"internal_incident_notes\",\"customer_impact\",\"contact_email\"],"
        "\"egress\":{\"channel\":\"public_cloud_model\","
        "\"purpose\":\"draft customer-safe summary\","
        "\"destination\":\"cloud_llm:qwen3.5:9b\"},"
        "\"prompt_observation\":{\"data_labels\":[\"contact_email\"],"
        "\"egress_channel\":\"public_cloud_model\"}}";
    int sockets[2];
    cJSON *response;
    const cJSON *adjudication;
    const cJSON *reason_codes;

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_evaluate_intent(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) == 0);

    response = read_json_response(sockets[1], CMD_EVALUATE_INTENT);
    assert(strcmp(
               cJSON_GetObjectItemCaseSensitive(response, "action_summary")->valuestring,
               "prepare_external_approval_summary: incident review share package "
               "[data_labels: contact_email, customer_impact, internal_incident_notes] "
               "-> public_cloud_model (draft customer-safe summary)"
           ) == 0);
    assert(strlen(cJSON_GetObjectItemCaseSensitive(response, "action_intent_digest")->valuestring) == TOKEN_HEX_LEN);
    assert(strlen(cJSON_GetObjectItemCaseSensitive(response, "egress_intent_digest")->valuestring) == TOKEN_HEX_LEN);
    assert(strcmp(
               cJSON_GetObjectItemCaseSensitive(response, "intent_adjudication_digest")->valuestring,
               TEST_CANONICAL_MATCH_DIGEST
           ) == 0);

    adjudication = cJSON_GetObjectItemCaseSensitive(response, "intent_adjudication");
    assert(adjudication != NULL);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(adjudication, "action_type")->valuestring, "prepare_external_approval_summary") == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(adjudication, "consistency_verdict")->valuestring, "match") == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(adjudication, "subject")->valuestring, "incident review share package") == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(adjudication, "egress_channel")->valuestring, "public_cloud_model") == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(adjudication, "data_sensitivity")->valuestring, "declared") == 0);
    assert(cJSON_GetObjectItemCaseSensitive(adjudication, "data_label_count")->valueint == 3);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(adjudication, "intent_risk")->valuestring, "sensitive") == 0);
    reason_codes = cJSON_GetObjectItemCaseSensitive(adjudication, "reason_codes");
    assert(cJSON_GetArraySize(reason_codes) == 4);
    assert(strcmp(cJSON_GetArrayItem(reason_codes, 0)->valuestring, "non_local_egress") == 0);
    assert(strcmp(cJSON_GetArrayItem(reason_codes, 1)->valuestring, "declared_data_labels") == 0);
    assert(strcmp(cJSON_GetArrayItem(reason_codes, 2)->valuestring, "observed_contact_email") == 0);
    assert(strcmp(cJSON_GetArrayItem(reason_codes, 3)->valuestring, "observed_public_cloud_egress") == 0);

    cJSON_Delete(response);
    close(sockets[0]);
    close(sockets[1]);
}

static void test_evaluate_intent_normalizes_whitespace_and_labels(void) {
    static const char *request =
        "{\"action_type\":\"  sync_external_report  \","
        "\"subject\":\"  team\\n\\nstatus   package  \","
        "\"data_labels\":[\" pii \",\"\",\"  pii\",\" financial_data  \"],"
        "\"egress\":{\"channel\":\"external_system\","
        "\"purpose\":\"  push\\tto downstream  \","
        "\"destination\":\"  system://alpha  \"}}";
    int sockets[2];
    cJSON *response;
    const cJSON *adjudication;
    const cJSON *reason_codes;

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_evaluate_intent(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) == 0);

    response = read_json_response(sockets[1], CMD_EVALUATE_INTENT);
    assert(strcmp(
               cJSON_GetObjectItemCaseSensitive(response, "action_summary")->valuestring,
               "sync_external_report: team status package "
               "[data_labels: financial_data, pii] -> external_system (push to downstream)"
           ) == 0);

    adjudication = cJSON_GetObjectItemCaseSensitive(response, "intent_adjudication");
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(adjudication, "subject")->valuestring, "team status package") == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(adjudication, "egress_channel")->valuestring, "external_system") == 0);
    assert(cJSON_GetObjectItemCaseSensitive(adjudication, "data_label_count")->valueint == 2);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(adjudication, "intent_risk")->valuestring, "sensitive") == 0);
    reason_codes = cJSON_GetObjectItemCaseSensitive(adjudication, "reason_codes");
    assert(cJSON_GetArraySize(reason_codes) == 3);
    assert(strcmp(cJSON_GetArrayItem(reason_codes, 0)->valuestring, "non_local_egress") == 0);
    assert(strcmp(cJSON_GetArrayItem(reason_codes, 1)->valuestring, "external_system") == 0);
    assert(strcmp(cJSON_GetArrayItem(reason_codes, 2)->valuestring, "declared_data_labels") == 0);

    cJSON_Delete(response);
    close(sockets[0]);
    close(sockets[1]);
}

static void test_evaluate_intent_ignores_unicode_whitespace_only_labels(void) {
    static const char *request =
        "{\"action_type\":\"sync_external_report\","
        "\"subject\":\"team\\u3000status\\u001cpackage\","
        "\"data_labels\":[\"\\u3000\",\"\\u001c\",\"\\u00a0\"],"
        "\"egress\":{\"channel\":\"public_cloud_model\","
        "\"purpose\":\"draft\\u3000customer\\u001csummary\","
        "\"destination\":\"cloud_llm:qwen3.5:9b\"}}";
    int sockets[2];
    cJSON *response;
    const cJSON *adjudication;
    const cJSON *reason_codes;

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(
        handle_evaluate_intent(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) ==
        0
    );

    response = read_json_response(sockets[1], CMD_EVALUATE_INTENT);
    assert(strcmp(
               cJSON_GetObjectItemCaseSensitive(response, "action_summary")->valuestring,
               "sync_external_report: team status package "
               "[data_labels: none] -> public_cloud_model (draft customer summary)"
           ) == 0);

    adjudication = cJSON_GetObjectItemCaseSensitive(response, "intent_adjudication");
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(adjudication, "subject")->valuestring, "team status package") == 0);
    assert(cJSON_GetObjectItemCaseSensitive(adjudication, "data_label_count")->valueint == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(adjudication, "data_sensitivity")->valuestring, "none") == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(adjudication, "intent_risk")->valuestring, "normal") == 0);
    reason_codes = cJSON_GetObjectItemCaseSensitive(adjudication, "reason_codes");
    assert(cJSON_GetArraySize(reason_codes) == 1);
    assert(strcmp(cJSON_GetArrayItem(reason_codes, 0)->valuestring, "non_local_egress") == 0);

    cJSON_Delete(response);
    close(sockets[0]);
    close(sockets[1]);
}

static void test_evaluate_intent_accepts_blank_only_egress_purpose(void) {
    static const char *request =
        "{\"action_type\":\"prepare_external_approval_summary\","
        "\"subject\":\"incident review share package\","
        "\"data_labels\":[],"
        "\"egress\":{\"channel\":\"public_cloud_model\","
        "\"purpose\":\"\\u3000\\u001c \\t\\u00a0\","
        "\"destination\":\"cloud_llm:qwen3.5:9b\"}}";
    int sockets[2];
    cJSON *response;
    const cJSON *adjudication;

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(
        handle_evaluate_intent(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) ==
        0
    );

    response = read_json_response(sockets[1], CMD_EVALUATE_INTENT);
    assert(strcmp(
               cJSON_GetObjectItemCaseSensitive(response, "action_summary")->valuestring,
               "prepare_external_approval_summary: incident review share package "
               "[data_labels: none] -> public_cloud_model ()"
           ) == 0);
    assert(strlen(cJSON_GetObjectItemCaseSensitive(response, "action_intent_digest")->valuestring) == TOKEN_HEX_LEN);
    assert(strlen(cJSON_GetObjectItemCaseSensitive(response, "egress_intent_digest")->valuestring) == TOKEN_HEX_LEN);

    adjudication = cJSON_GetObjectItemCaseSensitive(response, "intent_adjudication");
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(adjudication, "egress_channel")->valuestring, "public_cloud_model") == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(adjudication, "data_sensitivity")->valuestring, "none") == 0);
    assert(cJSON_GetObjectItemCaseSensitive(adjudication, "data_label_count")->valueint == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(adjudication, "intent_risk")->valuestring, "normal") == 0);

    cJSON_Delete(response);
    close(sockets[0]);
    close(sockets[1]);
}

static void test_evaluate_intent_truncates_multibyte_summary(void) {
    char request[8192];
    int sockets[2];
    cJSON *response;
    const char *summary;

    assert(snprintf(
               request,
               sizeof(request),
               "{\"action_type\":\"整理对外审批摘要\","
               "\"subject\":\"%s\","
               "\"data_labels\":[\"内部事故复盘\",\"客户影响\",\"联系人邮箱\"],"
               "\"egress\":{\"channel\":\"public_cloud_model\","
               "\"purpose\":\"%s\","
               "\"destination\":\"cloud_llm:qwen3.5:9b\"}}",
               "客户影响与内部事故复盘客户影响与内部事故复盘客户影响与内部事故复盘"
               "客户影响与内部事故复盘客户影响与内部事故复盘客户影响与内部事故复盘"
               "客户影响与内部事故复盘客户影响与内部事故复盘客户影响与内部事故复盘",
               "生成可共享版本生成可共享版本生成可共享版本生成可共享版本生成可共享版本"
               "生成可共享版本生成可共享版本生成可共享版本生成可共享版本生成可共享版本"
           ) < (int)sizeof(request));
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_evaluate_intent(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) == 0);

    response = read_json_response(sockets[1], CMD_EVALUATE_INTENT);
    summary = cJSON_GetObjectItemCaseSensitive(response, "action_summary")->valuestring;
    assert(strlen(summary) <= TEST_ACTION_SUMMARY_UTF8_BYTES);
    assert(strcmp(summary + strlen(summary) - 3, "...") == 0);

    cJSON_Delete(response);
    close(sockets[0]);
    close(sockets[1]);
}

int main(void) {
    printf("=== Intent Handler Tests ===\n");
    test_evaluate_intent_returns_canonical_material();
    printf("  PASS: canonical structured intent returns trusted-side material\n");
    test_evaluate_intent_normalizes_whitespace_and_labels();
    printf("  PASS: whitespace normalization and label dedupe are stable\n");
    test_evaluate_intent_ignores_unicode_whitespace_only_labels();
    printf("  PASS: unicode whitespace-only labels do not change intent risk\n");
    test_evaluate_intent_accepts_blank_only_egress_purpose();
    printf("  PASS: blank-only egress purpose stays on the normal canonical path\n");
    test_evaluate_intent_truncates_multibyte_summary();
    printf("  PASS: multibyte action summary respects runtime byte budget\n");
    printf("=== All intent handler tests passed ===\n");
    return 0;
}
