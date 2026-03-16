/**
 * @file session_mgr.c
 * @brief Secure World confirmation session manager implementation.
 */

#include "session_mgr.h"
#include "crypto_openssl.h"
#include "hmac_sha256.h"
#include "securec_shim.h"

#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static SecureSession g_sessions[MAX_SESSIONS];
static char *g_session_intent_adjudications[MAX_SESSIONS];
static uint8_t g_capability_key[SHA256_DIGEST_SIZE];
static size_t g_capability_key_len = 0;
static uint64_t g_session_counter = 0;

static uint64_t now_seconds(void) {
    time_t now = time(NULL);

    return now < 0 ? 0 : (uint64_t)now;
}

static int session_is_expired(const SecureSession *session, uint64_t now) {
    return session->active && session->expires_at > 0 && now >= session->expires_at;
}

static void secure_free_heap_string(char **value) {
    if (!value || !*value) return;
    crypto_secure_clear(*value, strlen(*value) + 1);
    free(*value);
    *value = NULL;
}

static void session_clear_at(int slot) {
    if (slot < 0 || slot >= MAX_SESSIONS) return;
    secure_free_heap_string(&g_session_intent_adjudications[slot]);
    crypto_secure_clear(&g_sessions[slot], sizeof(g_sessions[slot]));
}

static void session_prune_expired(uint64_t now) {
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (session_is_expired(&g_sessions[i], now)) session_clear_at(i);
    }
}

static void bytes_to_hex(const uint8_t *src, size_t src_len,
                         char *dst, size_t dst_len) {
    static const char HEX[] = "0123456789abcdef";
    size_t i;

    if (dst_len == 0) return;

    for (i = 0; i < src_len && (i * 2 + 1) < dst_len; i++) {
        dst[i * 2] = HEX[(src[i] >> 4) & 0x0F];
        dst[i * 2 + 1] = HEX[src[i] & 0x0F];
    }
    dst[i * 2] = '\0';
}

static int session_index(const char *session_id, const char *capability) {
    uint64_t now = now_seconds();
    size_t session_id_len;
    size_t capability_len;

    session_prune_expired(now);
    if (!session_id || !capability) return -1;
    session_id_len = strlen(session_id);
    capability_len = strlen(capability);
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!g_sessions[i].active) continue;
        if (strlen(g_sessions[i].session_id) != session_id_len) continue;
        if (!crypto_constant_time_eq(g_sessions[i].session_id, session_id, session_id_len)) continue;
        if (strlen(g_sessions[i].capability) != capability_len) continue;
        if (!crypto_constant_time_eq(g_sessions[i].capability, capability, capability_len)) continue;
        return i;
    }
    return -1;
}

static int first_free_slot(void) {
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!g_sessions[i].active) return i;
    }
    return -1;
}

void session_mgr_init(const uint8_t *capability_key, size_t key_len) {
    session_mgr_reset();

    if (!capability_key || key_len == 0) {
        g_capability_key_len = 0;
        g_session_counter = 0;
        return;
    }

    if (key_len > sizeof(g_capability_key)) {
        key_len = sizeof(g_capability_key);
    }
    if (memcpy_s(g_capability_key, sizeof(g_capability_key), capability_key, key_len) != EOK) {
        g_capability_key_len = 0;
        g_session_counter = 0;
        return;
    }
    g_capability_key_len = key_len;
    g_session_counter = 0;
}

void session_mgr_reset(void) {
    for (int index = 0; index < MAX_SESSIONS; index++) {
        session_clear_at(index);
    }
    crypto_secure_clear(g_capability_key, sizeof(g_capability_key));
    g_capability_key_len = 0;
    g_session_counter = 0;
}

void session_invalidate_all(void) {
    for (int i = 0; i < MAX_SESSIONS; i++) {
        session_clear_at(i);
    }
}

int session_discard(const char *session_id, const char *capability) {
    int slot;

    if (!session_id || !capability) return -1;
    slot = session_index(session_id, capability);
    if (slot < 0) return -1;
    session_clear_at(slot);
    return 0;
}

int session_open(const char *request_id, const char *target, const char *rights,
                 const uint8_t measurement[32], SecureSession *out) {
    uint8_t digest[SHA256_DIGEST_SIZE];
    char material[256];
    char measurement_hex[TOKEN_HEX_LEN + 1];
    uint64_t now = now_seconds();
    int slot;

    if (!request_id || !target || !rights || !measurement || !out) return -1;
    if (g_capability_key_len == 0) return -1;

    session_prune_expired(now);
    slot = first_free_slot();
    if (slot < 0) return -1;

    g_session_counter++;

    bytes_to_hex(measurement, 32, measurement_hex, sizeof(measurement_hex));

    if (snprintf_s(
            material,
            sizeof(material),
            sizeof(material) - 1,
            "sid|%llu|%s|%s",
            (unsigned long long)g_session_counter,
            request_id,
            target) < 0) {
        return -1;
    }
    hmac_sha256(g_capability_key, g_capability_key_len,
                (const uint8_t *)material, strlen(material), digest);
    bytes_to_hex(digest, 16, g_sessions[slot].session_id,
                 sizeof(g_sessions[slot].session_id));

    if (snprintf_s(
            material,
            sizeof(material),
            sizeof(material) - 1,
            "cap|%s|%s|%s|%s",
            g_sessions[slot].session_id,
            request_id,
            target,
            measurement_hex) < 0) {
        return -1;
    }
    hmac_sha256(g_capability_key, g_capability_key_len,
                (const uint8_t *)material, strlen(material), digest);
    bytes_to_hex(digest, sizeof(digest), g_sessions[slot].capability,
                 sizeof(g_sessions[slot].capability));

    if (strcpy_s(g_sessions[slot].target, sizeof(g_sessions[slot].target), target) != EOK) return -1;
    if (strcpy_s(g_sessions[slot].rights, sizeof(g_sessions[slot].rights), rights) != EOK) return -1;
    g_sessions[slot].created_at = now;
    g_sessions[slot].expires_at = now + SESSION_TTL_SECONDS;
    g_sessions[slot].active = 1;

    *out = g_sessions[slot];
    return 0;
}

static int confirmation_material(
    const SecureSession *session,
    const char *action_digest,
    const char *action_summary,
    const char *display_hash,
    const char *runtime_binding_hash,
    const char *action_intent_digest,
    const char *egress_intent_digest,
    const uint8_t measurement[32],
    char *material,
    size_t material_size
) {
    uint8_t action_summary_hash[SHA256_DIGEST_SIZE];
    char summary_hash_hex[TOKEN_HEX_LEN + 1];
    char measurement_hex[TOKEN_HEX_LEN + 1];
    const char *resolved_action_intent_digest = action_intent_digest ? action_intent_digest : "";
    const char *resolved_egress_intent_digest = egress_intent_digest ? egress_intent_digest : "";

    if (!session || !action_digest || !action_summary || !display_hash ||
        !runtime_binding_hash || !measurement || !material) {
        return -1;
    }

    sha256((const uint8_t *)action_summary, strlen(action_summary), action_summary_hash);
    bytes_to_hex(action_summary_hash, sizeof(action_summary_hash), summary_hash_hex, sizeof(summary_hash_hex));
    bytes_to_hex(measurement, 32, measurement_hex, sizeof(measurement_hex));
    return snprintf_s(
        material,
        material_size,
        material_size - 1,
        "confirm|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%llu|%s",
        session->session_id,
        session->capability,
        session->target,
        session->rights,
        action_digest,
        summary_hash_hex,
        display_hash,
        runtime_binding_hash,
        resolved_action_intent_digest,
        resolved_egress_intent_digest,
        (unsigned long long)session->expires_at,
        measurement_hex
    ) < 0 ? -1 : 0;
}

static int optional_field_matches(const char *expected, const char *actual) {
    const char *resolved_expected = expected ? expected : "";
    const char *resolved_actual = actual ? actual : "";
    size_t expected_len = strlen(resolved_expected);
    size_t actual_len = strlen(resolved_actual);

    if (expected_len != actual_len) return -1;
    if (expected_len == 0) return 0;
    return crypto_constant_time_eq(resolved_expected, resolved_actual, expected_len) ? 0 : -1;
}

static int bound_confirmation_material_matches(
    const SecureSession *session,
    const char *action_digest,
    const char *action_summary,
    const char *display_hash,
    const char *runtime_binding_hash,
    const char *action_intent_digest,
    const char *egress_intent_digest
) {
    if (!session || session->action_digest[0] == '\0') return 0;
    if (optional_field_matches(session->action_digest, action_digest) != 0) return -1;
    if (optional_field_matches(session->action_summary, action_summary) != 0) return -1;
    if (optional_field_matches(session->display_hash, display_hash) != 0) return -1;
    if (optional_field_matches(session->runtime_binding_hash, runtime_binding_hash) != 0) return -1;
    if (optional_field_matches(session->action_intent_digest, action_intent_digest) != 0) return -1;
    if (optional_field_matches(session->egress_intent_digest, egress_intent_digest) != 0) return -1;
    return 0;
}

static int copy_optional_string(char *dst, size_t dst_size, const char *src) {
    if (!dst || dst_size == 0) return -1;
    if (!src) {
        dst[0] = '\0';
        return 0;
    }
    return strcpy_s(dst, dst_size, src) == EOK ? 0 : -1;
}

static int copy_optional_heap_string(int slot, const char *src) {
    char *copy = NULL;
    size_t length;

    if (slot < 0 || slot >= MAX_SESSIONS) return -1;
    if (!src) {
        secure_free_heap_string(&g_session_intent_adjudications[slot]);
        return 0;
    }

    length = strlen(src);
    copy = malloc(length + 1);
    if (!copy) return -1;
    if (memcpy_s(copy, length + 1, src, length + 1) != EOK) {
        free(copy);
        return -1;
    }
    secure_free_heap_string(&g_session_intent_adjudications[slot]);
    g_session_intent_adjudications[slot] = copy;
    return 0;
}

int session_bind_confirmation_material(const char *session_id, const char *capability,
                                       const char *action_digest, const char *action_summary,
                                       const char *display_hash, const char *runtime_binding_hash,
                                       const char *decision_binding_json,
                                       const char *decision_binding_digest,
                                       const char *action_intent_digest,
                                       const char *egress_intent_digest,
                                       const char *intent_adjudication_json,
                                       const char *intent_adjudication_digest,
                                       const char *execution_binding_json,
                                       const char *execution_binding_digest,
                                       const char *execution_lineage_digest) {
    int slot;

    if (!session_id || !capability || !action_digest || !action_summary ||
        !display_hash || !runtime_binding_hash) {
        return -1;
    }
    slot = session_index(session_id, capability);
    if (slot < 0) return -1;
    if (copy_optional_string(g_sessions[slot].action_digest, sizeof(g_sessions[slot].action_digest), action_digest) != 0) {
        return -1;
    }
    if (copy_optional_string(g_sessions[slot].action_summary, sizeof(g_sessions[slot].action_summary), action_summary) != 0) {
        return -1;
    }
    if (copy_optional_string(g_sessions[slot].display_hash, sizeof(g_sessions[slot].display_hash), display_hash) != 0) {
        return -1;
    }
    if (copy_optional_string(g_sessions[slot].runtime_binding_hash, sizeof(g_sessions[slot].runtime_binding_hash), runtime_binding_hash) != 0) {
        return -1;
    }
    if (copy_optional_string(
            g_sessions[slot].decision_binding_json,
            sizeof(g_sessions[slot].decision_binding_json),
            decision_binding_json) != 0) {
        return -1;
    }
    if (copy_optional_string(
            g_sessions[slot].decision_binding_digest,
            sizeof(g_sessions[slot].decision_binding_digest),
            decision_binding_digest) != 0) {
        return -1;
    }
    if (copy_optional_string(g_sessions[slot].action_intent_digest, sizeof(g_sessions[slot].action_intent_digest), action_intent_digest) != 0) {
        return -1;
    }
    if (copy_optional_string(g_sessions[slot].egress_intent_digest, sizeof(g_sessions[slot].egress_intent_digest), egress_intent_digest) != 0) {
        return -1;
    }
    if (copy_optional_heap_string(slot, intent_adjudication_json) != 0) {
        return -1;
    }
    if (copy_optional_string(
            g_sessions[slot].intent_adjudication_digest,
            sizeof(g_sessions[slot].intent_adjudication_digest),
            intent_adjudication_digest) != 0) {
        return -1;
    }
    if (copy_optional_string(
            g_sessions[slot].execution_binding_json,
            sizeof(g_sessions[slot].execution_binding_json),
            execution_binding_json) != 0) {
        return -1;
    }
    if (copy_optional_string(
            g_sessions[slot].execution_binding_digest,
            sizeof(g_sessions[slot].execution_binding_digest),
            execution_binding_digest) != 0) {
        return -1;
    }
    if (copy_optional_string(
            g_sessions[slot].execution_lineage_digest,
            sizeof(g_sessions[slot].execution_lineage_digest),
            execution_lineage_digest) != 0) {
        return -1;
    }
    return 0;
}

int session_issue_confirmation(const char *session_id, const char *capability,
                               const char *action_digest, const char *action_summary,
                               const char *display_hash, const char *runtime_binding_hash,
                               const char *action_intent_digest,
                               const char *egress_intent_digest,
                               const uint8_t measurement[32],
                               char *token_buf, size_t token_buf_size) {
    uint8_t digest[SHA256_DIGEST_SIZE];
    char material[MAX_CONFIRMATION_MATERIAL];
    int slot;

    if (!session_id || !capability || !action_digest || !action_summary || !display_hash ||
        !runtime_binding_hash ||
        !measurement || !token_buf || token_buf_size < TOKEN_HEX_LEN + 1) {
        return -1;
    }
    if (g_capability_key_len == 0) return -1;

    slot = session_index(session_id, capability);
    if (slot < 0) return -1;
    if (bound_confirmation_material_matches(
            &g_sessions[slot],
            action_digest,
            action_summary,
            display_hash,
            runtime_binding_hash,
            action_intent_digest,
            egress_intent_digest) != 0) {
        return -1;
    }
    if (confirmation_material(
            &g_sessions[slot],
            action_digest,
            action_summary,
            display_hash,
            runtime_binding_hash,
            action_intent_digest,
            egress_intent_digest,
            measurement,
            material,
            sizeof(material)) != 0) {
        return -1;
    }
    hmac_sha256(g_capability_key, g_capability_key_len,
                (const uint8_t *)material, strlen(material), digest);
    bytes_to_hex(digest, sizeof(digest), token_buf, token_buf_size);
    return 0;
}

int session_verify_confirmation(const char *session_id, const char *capability,
                                const char *action_digest, const char *action_summary,
                                const char *display_hash, const char *runtime_binding_hash,
                                const char *action_intent_digest,
                                const char *egress_intent_digest,
                                const char *token,
                                const uint8_t measurement[32]) {
    uint8_t digest[SHA256_DIGEST_SIZE];
    char material[MAX_CONFIRMATION_MATERIAL];
    char expected[TOKEN_HEX_LEN + 1];
    size_t token_len;
    int slot;

    if (!session_id || !capability || !action_digest || !action_summary ||
        !display_hash || !runtime_binding_hash || !token || !measurement) {
        return -1;
    }
    if (g_capability_key_len == 0) return -1;

    slot = session_index(session_id, capability);
    if (slot < 0) return -1;
    if (bound_confirmation_material_matches(
            &g_sessions[slot],
            action_digest,
            action_summary,
            display_hash,
            runtime_binding_hash,
            action_intent_digest,
            egress_intent_digest) != 0) {
        return -1;
    }

    if (confirmation_material(
            &g_sessions[slot],
            action_digest,
            action_summary,
            display_hash,
            runtime_binding_hash,
            action_intent_digest,
            egress_intent_digest,
            measurement,
            material,
            sizeof(material)) != 0) {
        return -1;
    }
    hmac_sha256(g_capability_key, g_capability_key_len,
                (const uint8_t *)material, strlen(material), digest);
    bytes_to_hex(digest, sizeof(digest), expected, sizeof(expected));
    token_len = strlen(token);
    if (strlen(expected) != token_len) return -1;
    if (!crypto_constant_time_eq(expected, token, token_len)) return -1;
    session_clear_at(slot);
    return 0;
}

int session_get(const char *session_id, const char *capability, SecureSession *out) {
    int slot;

    if (!session_id || !capability || !out) return -1;
    slot = session_index(session_id, capability);
    if (slot < 0) return -1;
    *out = g_sessions[slot];
    return 0;
}

int session_copy_intent_adjudication_json(
    const char *session_id,
    const char *capability,
    char **out_json
) {
    int slot;
    const char *json;
    size_t length;
    char *copy;

    if (!session_id || !capability || !out_json) return -1;
    *out_json = NULL;
    slot = session_index(session_id, capability);
    if (slot < 0) return -1;
    json = g_session_intent_adjudications[slot];
    if (!json) return 0;

    length = strlen(json);
    copy = malloc(length + 1);
    if (!copy) return -1;
    if (memcpy_s(copy, length + 1, json, length + 1) != EOK) {
        free(copy);
        return -1;
    }
    *out_json = copy;
    return 0;
}
