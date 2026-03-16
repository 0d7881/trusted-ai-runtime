/**
 * @file session_mgr.h
 * @brief Secure World confirmation session manager.
 *
 * Provides capability-bound session establishment and confirmation-token
 * issuance for high-risk AI actions.
 */

#ifndef TAGW_SESSION_MGR_H
#define TAGW_SESSION_MGR_H

#include <stddef.h>
#include <stdint.h>

#define SESSION_ID_HEX_LEN 32
#define TOKEN_HEX_LEN      64
#define MAX_SESSION_TARGET 64
#define MAX_SESSION_RIGHTS 64
#define MAX_CONFIRMATION_DIGEST 128
#define MAX_CONFIRMATION_SUMMARY 256
#define MAX_DECISION_BINDING_JSON 512
#define MAX_EXECUTION_BINDING_JSON 512
#define MAX_CONFIRMATION_MATERIAL \
    ((sizeof("confirm|") - 1) + \
     SESSION_ID_HEX_LEN + 1 + \
     TOKEN_HEX_LEN + 1 + \
     (MAX_SESSION_TARGET - 1) + 1 + \
     (MAX_SESSION_RIGHTS - 1) + 1 + \
     (MAX_CONFIRMATION_DIGEST - 1) + 1 + \
     TOKEN_HEX_LEN + 1 + \
     (MAX_CONFIRMATION_DIGEST - 1) + 1 + \
     TOKEN_HEX_LEN + 1 + \
     TOKEN_HEX_LEN + 1 + \
     TOKEN_HEX_LEN + 1 + \
     20 + 1 + \
     TOKEN_HEX_LEN + 1)
#define MAX_SESSIONS       32
#ifndef SESSION_TTL_SECONDS
#define SESSION_TTL_SECONDS 300u
#endif

typedef struct {
    char session_id[SESSION_ID_HEX_LEN + 1];
    char capability[TOKEN_HEX_LEN + 1];
    char target[MAX_SESSION_TARGET];
    char rights[MAX_SESSION_RIGHTS];
    char action_digest[MAX_CONFIRMATION_DIGEST];
    char action_summary[MAX_CONFIRMATION_SUMMARY];
    char display_hash[MAX_CONFIRMATION_DIGEST];
    char runtime_binding_hash[TOKEN_HEX_LEN + 1];
    char decision_binding_json[MAX_DECISION_BINDING_JSON];
    char decision_binding_digest[TOKEN_HEX_LEN + 1];
    char action_intent_digest[TOKEN_HEX_LEN + 1];
    char egress_intent_digest[TOKEN_HEX_LEN + 1];
    char intent_adjudication_digest[TOKEN_HEX_LEN + 1];
    char execution_binding_json[MAX_EXECUTION_BINDING_JSON];
    char execution_binding_digest[TOKEN_HEX_LEN + 1];
    char execution_lineage_digest[TOKEN_HEX_LEN + 1];
    uint64_t created_at;
    uint64_t expires_at;
    uint8_t active;
} SecureSession;

void session_mgr_init(const uint8_t *capability_key, size_t key_len);
void session_mgr_reset(void);
void session_invalidate_all(void);
int session_discard(const char *session_id, const char *capability);

int session_open(const char *request_id, const char *target, const char *rights,
                 const uint8_t measurement[32], SecureSession *out);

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
                                       const char *execution_lineage_digest);

int session_issue_confirmation(const char *session_id, const char *capability,
                               const char *action_digest, const char *action_summary,
                               const char *display_hash, const char *runtime_binding_hash,
                               const char *action_intent_digest,
                               const char *egress_intent_digest,
                               const uint8_t measurement[32],
                               char *token_buf, size_t token_buf_size);

int session_verify_confirmation(const char *session_id, const char *capability,
                                const char *action_digest, const char *action_summary,
                                const char *display_hash, const char *runtime_binding_hash,
                                const char *action_intent_digest,
                                const char *egress_intent_digest,
                                const char *token,
                                const uint8_t measurement[32]);

int session_get(const char *session_id, const char *capability, SecureSession *out);
int session_copy_intent_adjudication_json(
    const char *session_id,
    const char *capability,
    char **out_json
);

#endif /* TAGW_SESSION_MGR_H */
