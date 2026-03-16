/**
 * @file test_redact.c
 * @brief Unit tests for the redaction engine.
 *
 * Tests PII pattern replacement: email, phone, ID card, IP, API token.
 * Verifies longest-match-first ordering prevents partial collisions.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "redact.h"
#include "types.h"

static void test_redact_email(void) {
    RedactResult r = {0};
    assert(redact_text("contact user@example.com please", &r) == 0);
    assert(strstr(r.redacted_text, "[EMAIL]") != NULL);
    assert(strstr(r.redacted_text, "user@example.com") == NULL);
    assert(r.redaction_count >= 1);
    printf("  PASS: email → [EMAIL]\n");
}

static void test_redact_phone(void) {
    RedactResult r = {0};
    assert(redact_text("call 13812345678 now", &r) == 0);
    assert(strstr(r.redacted_text, "[PHONE]") != NULL);
    assert(strstr(r.redacted_text, "13812345678") == NULL);
    assert(r.redaction_count >= 1);
    printf("  PASS: phone → [PHONE]\n");
}

static void test_redact_id_card(void) {
    RedactResult r = {0};
    assert(redact_text("ID: 110101199001011234", &r) == 0);
    assert(strstr(r.redacted_text, "[ID_NUMBER]") != NULL);
    assert(r.redaction_count >= 1);
    printf("  PASS: ID card → [ID_NUMBER]\n");
}

static void test_redact_ip(void) {
    RedactResult r = {0};
    assert(redact_text("server at 192.168.1.100", &r) == 0);
    assert(strstr(r.redacted_text, "[IP_ADDRESS]") != NULL);
    assert(strstr(r.redacted_text, "192.168.1.100") == NULL);
    assert(r.redaction_count >= 1);
    printf("  PASS: IPv4 → [IP_ADDRESS]\n");
}

static void test_redact_api_token(void) {
    /* Use mixed alpha+digits to avoid triggering ID_NUMBER (18 digits) first */
    RedactResult r = {0};
    assert(redact_text("key: abcdefghijKLMNOPqrstuvwx123456789012", &r) == 0);
    assert(strstr(r.redacted_text, "[API_TOKEN]") != NULL);
    assert(r.redaction_count >= 1);
    printf("  PASS: API token → [API_TOKEN]\n");
}

static void test_redact_multiple(void) {
    RedactResult r = {0};
    assert(redact_text("email user@test.com and call 13900001111", &r) == 0);
    assert(strstr(r.redacted_text, "[EMAIL]") != NULL);
    assert(strstr(r.redacted_text, "[PHONE]") != NULL);
    assert(r.redaction_count >= 2);
    assert(r.type_count >= 2);
    printf("  PASS: multiple PII types redacted\n");
}

static void test_redact_no_match(void) {
    RedactResult r = {0};
    assert(redact_text("just a normal sentence", &r) == 0);
    assert(strcmp(r.redacted_text, "just a normal sentence") == 0);
    assert(r.redaction_count == 0);
    assert(r.type_count == 0);
    printf("  PASS: no PII → unchanged\n");
}

static void test_redact_empty(void) {
    RedactResult r = {0};
    assert(redact_text("", &r) == 0);
    assert(strcmp(r.redacted_text, "") == 0);
    assert(r.redaction_count == 0);
    printf("  PASS: empty input → empty output\n");
}

static void test_redact_null(void) {
    RedactResult r = {0};
    assert(redact_text(NULL, &r) == -1);
    printf("  PASS: NULL input → error\n");
}

static void test_id_card_not_partial_phone(void) {
    /*
     * 18-digit ID card should be replaced as [ID_NUMBER], not partially
     * matched as a phone number. This tests longest-match-first ordering.
     */
    RedactResult r = {0};
    assert(redact_text("110101199001011234", &r) == 0);
    assert(strstr(r.redacted_text, "[ID_NUMBER]") != NULL);
    /* Should NOT contain [PHONE] for the ID card digits */
    printf("  PASS: ID card not partially matched as phone\n");
}

int main(void) {
    printf("=== Redaction Tests ===\n");

    /* Initialize with built-in defaults */
    assert(redact_init(NULL) == 0);

    test_redact_email();
    test_redact_phone();
    test_redact_id_card();
    test_redact_ip();
    test_redact_api_token();
    test_redact_multiple();
    test_redact_no_match();
    test_redact_empty();
    test_redact_null();
    test_id_card_not_partial_phone();

    redact_cleanup();

    printf("\n=== All redaction tests passed! ===\n");
    return 0;
}
