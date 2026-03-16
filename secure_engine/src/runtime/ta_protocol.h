/**
 * @file ta_protocol.h
 * @brief Binary IPC protocol between CA (Client Application) and TA (Trusted App).
 *
 * Message format:
 *   +--------+--------+--------+---...---+
 *   | magic  | cmd    | length | payload |
 *   | "TA"   | 1 byte | 4 BE   | N bytes |
 *   +--------+--------+--------+---...---+
 *
 * This maps to GlobalPlatform TEE Client API semantics:
 *   - TEEC_OpenSession   → TCP/Unix socket connect
 *   - TEEC_InvokeCommand → send cmd message, recv response
 *   - TEEC_CloseSession  → close socket
 */

#ifndef TAGW_TA_PROTOCOL_H
#define TAGW_TA_PROTOCOL_H

#include <stdint.h>

/* --- Protocol constants --- */
#define TA_MAGIC_0   'T'
#define TA_MAGIC_1   'A'
#define TA_HEADER_LEN 7  /* 2 magic + 1 cmd + 4 length */
#define TA_MAX_PAYLOAD (64 * 1024)

/* --- Command IDs --- */
#define CMD_CLASSIFY    0x01
#define CMD_REDACT      0x02
#define CMD_AUDIT_SIGN  0x03
#define CMD_ATTEST      0x04
#define CMD_OPEN_SESSION   0x05
#define CMD_ISSUE_CONFIRM  0x06
#define CMD_VERIFY_CONFIRM 0x07
#define CMD_INFER_STATUS   0x08
#define CMD_INFER_RISK     0x09
#define CMD_REGISTER_SHARED_MEM  0x0A  /* [buffer_id:u32 LE][size:u32 LE][flags:u8][data: size bytes] */
#define CMD_RELEASE_SHARED_MEM   0x0B  /* [buffer_id:u32 LE] */
#define CMD_MEASUREMENT_LOG      0x0C  /* empty → [status:u8][pcr:32][event_count:u32 LE][events...] */
#define CMD_LOAD_COMPONENT       0x0D  /* [name_len:u8][name][path_len:u16 LE][path] */
#define CMD_UNLOAD_COMPONENT     0x0E  /* [component_id:u32 LE] */
#define CMD_COMPONENT_STATUS     0x0F  /* empty or [component_id:u32 LE] */
#define CMD_SEAL_DATA            0x10  /* [data_len:u32 LE][data: N bytes] → [status:u8][blob: M bytes] */
#define CMD_UNSEAL_DATA          0x11  /* [blob: M bytes] → [status:u8][data: N bytes] */
#define CMD_PROVISION_ARTIFACT   0x12  /* [name_len:u8][name][artifact_data: rest] → [status:u8][component_id:u32 LE][measurement:32 bytes] */
#define CMD_REVOKE_ARTIFACT      0x13  /* [component_id:u32 LE] → [status:u8] */
#define CMD_EVALUATE_INTENT      0x14  /* [json action_intent] → [status:u8][json canonical intent material] */
#define CMD_DERIVE_CONFIRMATION_MATERIAL 0x15  /* [json derive inputs] → [status:u8][json canonical approval material] */
#define CMD_DISCARD_SESSION      0x16  /* [json session identity] → [status:u8][json {}] */

/* --- Status codes --- */
#define STATUS_OK       0x00
#define STATUS_ERROR    0x01

/* --- Secure inference request flags --- */
#define INFER_INPUT_BUFFER_REF_TAG 0x01
#define INFER_INPUT_PROMPT_TAG 0x02
#define INFER_INPUT_RAW_VECTOR_TAG 0x03
#define INFER_FLAG_INCLUDE_EXECUTION_PROOF 0x01

/* --- Classify request payload ---
 * [trust_level:u8][text:UTF-8]
 */

/* --- Classify response payload ---
 * [status:u8][risk:u8][route:u8][reason_count:u8]
 * [reasons: reason_count x (len:u16 + UTF-8 string)]
 */

/* --- Redact request payload ---
 * [text:UTF-8]
 */

/* --- Redact response payload ---
 * [status:u8][redaction_count:u16][type_count:u8]
 * [types: type_count x (len:u8 + UTF-8 string)]
 * [redacted_text: remaining bytes]
 */

/* --- Audit sign request payload ---
 * [JSONL line:UTF-8]
 */

/* --- Audit sign response payload ---
 * [status:u8][hmac:32 bytes]
 */

/* --- Attest request payload ---
 * [nonce:32 bytes]
 */

/* --- Attest response payload ---
 * [status:u8][json]
 *
 * JSON fields include:
 *   measurement
 *   secure_inference_generation
 *   runtime_binding_hash
 *   storage_state
 *   storage_reason
 *   persisted_generation
 *   witness_generation
 *   issued_at
 *   key_id
 *   evidence_type
 *   signature
 */

/* --- Open session / confirmation payloads ---
 * JSON encoded UTF-8 objects.
 *
 * CMD_EVALUATE_INTENT request:
 *   {"action_type":"...","subject":"...","data_labels":["..."],"egress":{...}}
 *
 * CMD_EVALUATE_INTENT response:
 *   [status:u8][json]
 *
 * CMD_OPEN_SESSION request:
 *   {"request_id":"...","target":"...","rights":["confirm","invoke"]}
 *
 * CMD_OPEN_SESSION response:
 *   [status:u8][json]
 *
 * CMD_DERIVE_CONFIRMATION_MATERIAL request:
 *   {"prompt_sha256":"...","model":"...","target":"...","route":"...","risk_source":"...",
 *    "trust_level":"...","runtime_binding_hash":"...","action_intent":{...}}
 *
 * CMD_DERIVE_CONFIRMATION_MATERIAL response:
 *   [status:u8][json]
 *
 * CMD_ISSUE_CONFIRM request:
 *   {"session_id":"...","capability":"...","action_digest":"...","action_summary":"..."}
 *
 * CMD_VERIFY_CONFIRM request:
 *   {"session_id":"...","capability":"...","action_digest":"...","token":"..."}
 *
 * CMD_DISCARD_SESSION request:
 *   {"session_id":"...","capability":"..."}
 */

/* --- Secure inference status payload ---
 * request:
 *   empty
 *
 * response:
 *   [status:u8][ready:u8][feature_dim:u32 LE][hidden_dim:u32 LE][output_dim:u32 LE]
 *   [encoder_measurement:32 bytes][head_measurement:32 bytes]
 *   [generation:u32 LE][storage_state:u8][persisted_generation:u32 LE]
 *   [witness_generation:u32 LE][runtime_binding_hash:32 bytes]
 *   [execution_binding_hash:32 bytes]
 *   [encoder_load_epoch:u32 LE][head_load_epoch:u32 LE]
 *   [reason_len:u8][reason_utf8: reason_len bytes]
 */

/* --- Measurement log payload ---
 * request:
 *   empty
 *
 * response:
 *   [status:u8][pcr:32 bytes][event_count:u32 LE]
 *   events:
 *     [index:u32 LE][event_type:u8][digest:32 bytes]
 *     [runtime_generation:u32 LE][component_load_epoch:u32 LE][buffer_epoch:u32 LE]
 *     [execution_input_origin:u8]
 *     [label_len:u8][label_utf8: label_len bytes]
 */

/* --- Secure inference risk payload ---
 * request:
 *   [mode:u8=0x01][flags:u8][buffer_id:u32 LE][threshold:f32 LE]
 *   [mode:u8=0x02][flags:u8][threshold:f32 LE][prompt_utf8:remaining bytes]
 *   legacy direct-feature path:
 *   [feature_dim:u32 LE][threshold:f32 LE][features: feature_dim x f32 LE]
 *
 * response:
 *   [status:u8][risk:u8][sensitive_score:f32 LE]
 *   [encoder_measurement:32 bytes][head_measurement:32 bytes][generation:u32 LE]
 *   [buffer_epoch:u32 LE]
 *   [execution_input_origin:u8]
 *   [execution_runtime_binding_hash:32 bytes]
 *   [encoder_load_epoch:u32 LE][head_load_epoch:u32 LE]
 *   [execution_binding_digest:32 bytes]
 *   [execution_input_hash:32 bytes]
 *   [execution_proof:32 bytes]
 */

#define NONCE_LEN       32
#define HMAC_LEN        32
#define MEASUREMENT_LEN 32

/**
 * Write a protocol header into buf (must be >= TA_HEADER_LEN bytes).
 */
static inline void ta_write_header(uint8_t *buf, uint8_t cmd, uint32_t payload_len) {
    buf[0] = TA_MAGIC_0;
    buf[1] = TA_MAGIC_1;
    buf[2] = cmd;
    buf[3] = (uint8_t)((payload_len >> 24) & 0xFF);
    buf[4] = (uint8_t)((payload_len >> 16) & 0xFF);
    buf[5] = (uint8_t)((payload_len >>  8) & 0xFF);
    buf[6] = (uint8_t)((payload_len >>  0) & 0xFF);
}

/**
 * Parse a protocol header from buf. Returns 0 on success, -1 on bad magic.
 */
static inline int ta_parse_header(const uint8_t *buf, uint8_t *cmd, uint32_t *payload_len) {
    if (buf[0] != TA_MAGIC_0 || buf[1] != TA_MAGIC_1) return -1;
    *cmd = buf[2];
    *payload_len = ((uint32_t)buf[3] << 24) |
                   ((uint32_t)buf[4] << 16) |
                   ((uint32_t)buf[5] <<  8) |
                   ((uint32_t)buf[6] <<  0);
    return 0;
}

#endif /* TAGW_TA_PROTOCOL_H */
