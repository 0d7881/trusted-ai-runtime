/**
 * @file ta_handlers.h
 * @brief Command handlers for mock_ta.
 */

#ifndef TAGW_TA_HANDLERS_H
#define TAGW_TA_HANDLERS_H

#include <stdint.h>

int handle_classify(int fd, const uint8_t *payload, uint32_t len);
int handle_redact(int fd, const uint8_t *payload, uint32_t len);
int handle_audit_sign(int fd, const uint8_t *payload, uint32_t len);
int handle_attest(int fd, const uint8_t *payload, uint32_t len);
int handle_evaluate_intent(int fd, const uint8_t *payload, uint32_t len);
int handle_derive_confirmation_material(int fd, const uint8_t *payload, uint32_t len);
int handle_open_session(int fd, const uint8_t *payload, uint32_t len);
int handle_discard_session(int fd, const uint8_t *payload, uint32_t len);
int handle_issue_confirm(int fd, const uint8_t *payload, uint32_t len);
int handle_verify_confirm(int fd, const uint8_t *payload, uint32_t len);
int handle_infer_status(int fd);
int handle_infer_risk(int fd, const uint8_t *payload, uint32_t len);
int handle_register_shmem(int fd, const uint8_t *payload, uint32_t len);
int handle_release_shmem(int fd, const uint8_t *payload, uint32_t len);
int handle_measurement_log(int fd);
int handle_load_component(int fd, const uint8_t *payload, uint32_t len);
int handle_unload_component(int fd, const uint8_t *payload, uint32_t len);
int handle_component_status(int fd, const uint8_t *payload, uint32_t len);
int handle_seal_data(int fd, const uint8_t *payload, uint32_t len);
int handle_unseal_data(int fd, const uint8_t *payload, uint32_t len);
int handle_provision_artifact(int fd, const uint8_t *payload, uint32_t len);
int handle_revoke_artifact(int fd, const uint8_t *payload, uint32_t len);

#endif /* TAGW_TA_HANDLERS_H */
