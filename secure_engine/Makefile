# Secure Engine Makefile
# Builds libpolicy_core.so, libca_client.so, mock_ta, and runs tests.

CC         = gcc
BUILD_DIR  = build
SRC_DIRS   = src/common src/runtime src/handlers src/policy src/evidence src/inference src/artifacts src/storage src/platform
INCLUDES   = -I. $(addprefix -I,$(SRC_DIRS)) -Ivendor
LDFLAGS    = -shared
SANITIZE_FLAGS ?=
CFLAGS     = -std=c11 -Wall -Wextra -Werror -fPIC -O2 $(SANITIZE_FLAGS)
TESTFLAGS  = -std=c11 -Wall -Wextra -Werror -O0 -g $(SANITIZE_FLAGS)
ifneq ("$(wildcard /lib/x86_64-linux-gnu/libcrypto.so.3)","")
CRYPTO_LIBS = -L/lib/x86_64-linux-gnu -l:libcrypto.so.3
else
CRYPTO_LIBS = -lcrypto
endif

POLICY_SRCS = src/policy/policy_core.c src/policy/redact.c src/policy/secure_config.c \
              src/platform/securec_shim.c vendor/cJSON.c
POLICY_OBJS = $(addprefix $(BUILD_DIR)/,$(POLICY_SRCS:.c=.o))
POLICY_LIB  = $(BUILD_DIR)/libpolicy_core.so

CA_SRCS     = src/platform/ca_client.c
CA_OBJS     = $(addprefix $(BUILD_DIR)/,$(CA_SRCS:.c=.o))
CA_LIB      = $(BUILD_DIR)/libca_client.so

TA_SRCS     = src/runtime/mock_ta.c \
              src/policy/policy_core.c src/policy/redact.c src/policy/secure_config.c \
              src/platform/hmac_sha256.c src/platform/crypto_openssl.c src/platform/securec_shim.c src/platform/sandbox.c \
              src/inference/risk_encoder.c src/inference/risk_head.c src/inference/shmem_registry.c \
              src/storage/runtime_state.c src/storage/runtime_state_restore.c src/storage/runtime_state_persist.c src/storage/sealed_storage.c \
              src/evidence/session_mgr.c src/evidence/measurement_log.c src/evidence/component_registry.c \
              src/evidence/execution_binding.c src/evidence/execution_proof_store.c \
              src/runtime/ta_runtime.c src/runtime/ta_protocol_io.c src/runtime/ta_server.c \
              src/evidence/ta_boundary_lifecycle.c \
              src/inference/ta_inference_parse.c src/inference/ta_inference_txn.c \
              src/artifacts/ta_artifact_parse.c src/artifacts/ta_artifact_txn.c \
              src/handlers/ta_confirmation_material.c src/handlers/ta_confirmation_runtime.c \
              src/handlers/ta_handlers_intent.c \
              src/handlers/ta_handlers_policy.c src/handlers/ta_handlers_confirmation.c \
              src/handlers/ta_handlers_confirmation_token.c \
              src/handlers/ta_handlers_inference.c src/handlers/ta_handlers_evidence.c \
              src/handlers/ta_handlers_storage.c src/handlers/ta_handlers_artifact.c \
              vendor/cJSON.c
TA_OBJS     = $(addprefix $(BUILD_DIR)/,$(TA_SRCS:.c=.o))
TA_BIN      = $(BUILD_DIR)/mock_ta

TEST_CLASSIFY_BIN  = $(BUILD_DIR)/test_policy_core
TEST_REDACT_BIN    = $(BUILD_DIR)/test_redact
TEST_SESSION_BIN   = $(BUILD_DIR)/test_session_mgr
TEST_RISK_HEAD_BIN = $(BUILD_DIR)/test_risk_head
TEST_RISK_ENCODER_BIN = $(BUILD_DIR)/test_risk_encoder
TEST_SHMEM_BIN     = $(BUILD_DIR)/test_shmem_registry
TEST_MLOG_BIN      = $(BUILD_DIR)/test_measurement_log
TEST_COMP_BIN      = $(BUILD_DIR)/test_component_registry
TEST_SEAL_BIN      = $(BUILD_DIR)/test_sealed_storage
TEST_RUNTIME_STATE_BIN = $(BUILD_DIR)/test_runtime_state
TEST_TA_INFER_BIN  = $(BUILD_DIR)/test_ta_handlers_inference
TEST_TA_ART_BIN    = $(BUILD_DIR)/test_ta_handlers_artifact
TEST_TA_INTENT_BIN = $(BUILD_DIR)/test_ta_handlers_intent
TEST_TA_CONFIRM_BIN = $(BUILD_DIR)/test_ta_handlers_confirmation
TEST_TA_EVIDENCE_BIN = $(BUILD_DIR)/test_ta_handlers_evidence

.PHONY: all mock-ta test sanitize valgrind valgrind-fresh clean

all: $(POLICY_LIB) $(CA_LIB)

mock-ta: $(TA_BIN)

$(POLICY_LIB): $(POLICY_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(LDFLAGS) -o $@ $^

$(CA_LIB): $(CA_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(LDFLAGS) -o $@ $^

$(TA_BIN): $(TA_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(TESTFLAGS) $(INCLUDES) -o $@ $^ -lm $(CRYPTO_LIBS)

$(BUILD_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(INCLUDES) -c -o $@ $<

$(BUILD_DIR)/vendor/cJSON.o: vendor/cJSON.c
	@mkdir -p $(dir $@)
	$(CC) -std=c11 -fPIC -O2 -w $(INCLUDES) -c -o $@ $<

$(TEST_CLASSIFY_BIN): tests/test_policy_core.c $(POLICY_SRCS)
	@mkdir -p $(dir $@)
	$(CC) $(TESTFLAGS) $(INCLUDES) -o $@ $^

$(TEST_REDACT_BIN): tests/test_redact.c $(POLICY_SRCS)
	@mkdir -p $(dir $@)
	$(CC) $(TESTFLAGS) $(INCLUDES) -o $@ $^

$(TEST_SESSION_BIN): tests/test_session_mgr.c src/evidence/session_mgr.c src/platform/hmac_sha256.c src/platform/crypto_openssl.c src/platform/securec_shim.c
	@mkdir -p $(dir $@)
	$(CC) $(TESTFLAGS) -DSESSION_TTL_SECONDS=1 $(INCLUDES) -o $@ $^ $(CRYPTO_LIBS)

$(TEST_RISK_HEAD_BIN): tests/test_risk_head.c src/inference/risk_head.c src/platform/hmac_sha256.c
	@mkdir -p $(dir $@)
	$(CC) $(TESTFLAGS) $(INCLUDES) -o $@ $^ -lm

$(TEST_RISK_ENCODER_BIN): tests/test_risk_encoder.c src/inference/risk_encoder.c src/platform/hmac_sha256.c vendor/cJSON.c
	@mkdir -p $(dir $@)
	$(CC) $(TESTFLAGS) $(INCLUDES) -o $@ $^

$(TEST_SHMEM_BIN): tests/test_shmem_registry.c src/inference/shmem_registry.c src/platform/securec_shim.c
	@mkdir -p $(dir $@)
	$(CC) $(TESTFLAGS) $(INCLUDES) -o $@ $^

$(TEST_MLOG_BIN): tests/test_measurement_log.c src/evidence/measurement_log.c src/platform/hmac_sha256.c
	@mkdir -p $(dir $@)
	$(CC) $(TESTFLAGS) $(INCLUDES) -o $@ $^

$(TEST_COMP_BIN): tests/test_component_registry.c src/evidence/component_registry.c src/platform/hmac_sha256.c
	@mkdir -p $(dir $@)
	$(CC) $(TESTFLAGS) $(INCLUDES) -o $@ $^

$(TEST_SEAL_BIN): tests/test_sealed_storage.c src/storage/sealed_storage.c src/platform/hmac_sha256.c src/platform/crypto_openssl.c src/platform/securec_shim.c src/evidence/measurement_log.c
	@mkdir -p $(dir $@)
	$(CC) $(TESTFLAGS) $(INCLUDES) -o $@ $^ $(CRYPTO_LIBS)

$(TEST_RUNTIME_STATE_BIN): tests/test_runtime_state.c src/storage/runtime_state.c src/storage/runtime_state_restore.c src/storage/runtime_state_persist.c src/storage/sealed_storage.c src/evidence/measurement_log.c src/platform/hmac_sha256.c src/platform/crypto_openssl.c src/platform/securec_shim.c
	@mkdir -p $(dir $@)
	$(CC) $(TESTFLAGS) $(INCLUDES) -o $@ $^ $(CRYPTO_LIBS)

$(TEST_TA_INFER_BIN): tests/test_ta_handlers_inference.c src/handlers/ta_handlers_inference.c src/runtime/ta_protocol_io.c src/evidence/ta_boundary_lifecycle.c src/evidence/execution_binding.c src/evidence/execution_proof_store.c src/inference/ta_inference_parse.c src/inference/ta_inference_txn.c src/inference/shmem_registry.c src/evidence/measurement_log.c src/platform/hmac_sha256.c src/platform/crypto_openssl.c src/platform/securec_shim.c vendor/cJSON.c
	@mkdir -p $(dir $@)
	$(CC) $(TESTFLAGS) $(INCLUDES) -o $@ $^ $(CRYPTO_LIBS)

$(TEST_TA_ART_BIN): tests/test_ta_handlers_artifact.c src/handlers/ta_handlers_artifact.c src/runtime/ta_protocol_io.c src/evidence/ta_boundary_lifecycle.c src/evidence/execution_proof_store.c src/artifacts/ta_artifact_parse.c src/artifacts/ta_artifact_txn.c src/evidence/measurement_log.c src/evidence/component_registry.c src/inference/risk_encoder.c src/inference/risk_head.c src/platform/hmac_sha256.c src/platform/crypto_openssl.c src/platform/securec_shim.c vendor/cJSON.c
	@mkdir -p $(dir $@)
	$(CC) $(TESTFLAGS) $(INCLUDES) -o $@ $^ -lm $(CRYPTO_LIBS)

$(TEST_TA_INTENT_BIN): tests/test_ta_handlers_intent.c src/handlers/ta_handlers_intent.c src/runtime/ta_protocol_io.c src/platform/hmac_sha256.c src/platform/crypto_openssl.c src/platform/securec_shim.c vendor/cJSON.c
	@mkdir -p $(dir $@)
	$(CC) $(TESTFLAGS) $(INCLUDES) -o $@ $^ $(CRYPTO_LIBS)

$(TEST_TA_CONFIRM_BIN): tests/test_ta_handlers_confirmation.c src/handlers/ta_confirmation_material.c src/handlers/ta_confirmation_runtime.c src/handlers/ta_handlers_confirmation.c src/handlers/ta_handlers_confirmation_token.c src/handlers/ta_handlers_intent.c src/runtime/ta_protocol_io.c src/evidence/measurement_log.c src/evidence/session_mgr.c src/evidence/execution_binding.c src/evidence/execution_proof_store.c src/platform/hmac_sha256.c src/platform/crypto_openssl.c src/platform/securec_shim.c vendor/cJSON.c
	@mkdir -p $(dir $@)
	$(CC) $(TESTFLAGS) $(INCLUDES) -o $@ $^ $(CRYPTO_LIBS)

$(TEST_TA_EVIDENCE_BIN): tests/test_ta_handlers_evidence.c src/handlers/ta_handlers_evidence.c src/evidence/ta_boundary_lifecycle.c src/evidence/execution_proof_store.c src/evidence/measurement_log.c src/evidence/component_registry.c src/inference/risk_head.c src/platform/hmac_sha256.c src/platform/crypto_openssl.c src/platform/securec_shim.c src/runtime/ta_protocol_io.c vendor/cJSON.c
	@mkdir -p $(dir $@)
	$(CC) $(TESTFLAGS) $(INCLUDES) -o $@ $^ -lm $(CRYPTO_LIBS)

test: $(TEST_CLASSIFY_BIN) $(TEST_REDACT_BIN) $(TEST_SESSION_BIN) $(TEST_RISK_HEAD_BIN) $(TEST_RISK_ENCODER_BIN) $(TEST_SHMEM_BIN) $(TEST_MLOG_BIN) $(TEST_COMP_BIN) $(TEST_SEAL_BIN) $(TEST_RUNTIME_STATE_BIN) $(TEST_TA_INFER_BIN) $(TEST_TA_ART_BIN) $(TEST_TA_INTENT_BIN) $(TEST_TA_CONFIRM_BIN) $(TEST_TA_EVIDENCE_BIN)
	@echo ""
	@echo "--- Running classification tests ---"
	./$(TEST_CLASSIFY_BIN)
	@echo ""
	@echo "--- Running redaction tests ---"
	./$(TEST_REDACT_BIN)
	@echo ""
	@echo "--- Running session tests ---"
	./$(TEST_SESSION_BIN)
	@echo ""
	@echo "--- Running secure inference head tests ---"
	./$(TEST_RISK_HEAD_BIN)
	@echo ""
	@echo "--- Running secure inference encoder tests ---"
	./$(TEST_RISK_ENCODER_BIN)
	@echo ""
	@echo "--- Running shared memory registry tests ---"
	./$(TEST_SHMEM_BIN)
	@echo ""
	@echo "--- Running measurement log tests ---"
	./$(TEST_MLOG_BIN)
	@echo ""
	@echo "--- Running component registry tests ---"
	./$(TEST_COMP_BIN)
	@echo ""
	@echo "--- Running sealed storage tests ---"
	./$(TEST_SEAL_BIN)
	@echo ""
	@echo "--- Running runtime state tests ---"
	./$(TEST_RUNTIME_STATE_BIN)
	@echo ""
	@echo "--- Running inference handler tests ---"
	./$(TEST_TA_INFER_BIN)
	@echo ""
	@echo "--- Running artifact handler tests ---"
	./$(TEST_TA_ART_BIN)
	@echo ""
	@echo "--- Running intent handler tests ---"
	./$(TEST_TA_INTENT_BIN)
	@echo ""
	@echo "--- Running confirmation handler tests ---"
	./$(TEST_TA_CONFIRM_BIN)
	@echo ""
	@echo "--- Running evidence handler tests ---"
	./$(TEST_TA_EVIDENCE_BIN)
	@echo ""
	@echo "=== All C tests passed ==="

valgrind: $(TEST_CLASSIFY_BIN) $(TEST_REDACT_BIN) $(TEST_SESSION_BIN) $(TEST_RISK_HEAD_BIN) $(TEST_RISK_ENCODER_BIN) $(TEST_SHMEM_BIN) $(TEST_MLOG_BIN) $(TEST_COMP_BIN) $(TEST_SEAL_BIN) $(TEST_RUNTIME_STATE_BIN) $(TEST_TA_INFER_BIN) $(TEST_TA_ART_BIN) $(TEST_TA_INTENT_BIN) $(TEST_TA_CONFIRM_BIN) $(TEST_TA_EVIDENCE_BIN)
	valgrind --leak-check=full --error-exitcode=1 ./$(TEST_CLASSIFY_BIN)
	valgrind --leak-check=full --error-exitcode=1 ./$(TEST_REDACT_BIN)
	valgrind --leak-check=full --error-exitcode=1 ./$(TEST_SESSION_BIN)
	valgrind --leak-check=full --error-exitcode=1 ./$(TEST_RISK_HEAD_BIN)
	valgrind --leak-check=full --error-exitcode=1 ./$(TEST_RISK_ENCODER_BIN)
	valgrind --leak-check=full --error-exitcode=1 ./$(TEST_SHMEM_BIN)
	valgrind --leak-check=full --error-exitcode=1 ./$(TEST_MLOG_BIN)
	valgrind --leak-check=full --error-exitcode=1 ./$(TEST_COMP_BIN)
	valgrind --leak-check=full --error-exitcode=1 ./$(TEST_SEAL_BIN)
	valgrind --leak-check=full --error-exitcode=1 ./$(TEST_RUNTIME_STATE_BIN)
	valgrind --leak-check=full --error-exitcode=1 ./$(TEST_TA_INFER_BIN)
	valgrind --leak-check=full --error-exitcode=1 ./$(TEST_TA_ART_BIN)
	valgrind --leak-check=full --error-exitcode=1 ./$(TEST_TA_INTENT_BIN)
	valgrind --leak-check=full --error-exitcode=1 ./$(TEST_TA_CONFIRM_BIN)
	valgrind --leak-check=full --error-exitcode=1 ./$(TEST_TA_EVIDENCE_BIN)

valgrind-fresh:
	$(MAKE) clean valgrind SANITIZE_FLAGS=

sanitize:
	ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
	$(MAKE) clean test SANITIZE_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer"

clean:
	rm -rf $(BUILD_DIR)
