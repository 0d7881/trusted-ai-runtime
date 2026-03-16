/**
 * @file execution_binding.h
 * @brief Live Secure World execution binding derivation.
 */

#ifndef TAGW_EXECUTION_BINDING_H
#define TAGW_EXECUTION_BINDING_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    EXECUTION_BINDING_MODE_APPROVAL_ONLY = 0,
    EXECUTION_BINDING_MODE_PROMPT_INFERENCE = 1,
    EXECUTION_BINDING_MODE_SHARED_BUFFER_INFERENCE = 2,
    EXECUTION_BINDING_MODE_RAW_VECTOR_INFERENCE = 3,
} ExecutionBindingMode;

typedef enum {
    EXECUTION_INPUT_ORIGIN_NONE = 0,
    EXECUTION_INPUT_ORIGIN_PROMPT = 1,
    EXECUTION_INPUT_ORIGIN_SHARED_BUFFER = 2,
    EXECUTION_INPUT_ORIGIN_RAW_VECTOR = 3,
} ExecutionInputOrigin;

typedef enum {
    EXECUTION_BINDING_COMPONENT_NONE = 0,
    EXECUTION_BINDING_COMPONENT_RISK_ENCODER = 1 << 0,
    EXECUTION_BINDING_COMPONENT_RISK_HEAD = 1 << 1,
} ExecutionBindingComponentMask;

int ta_build_live_execution_binding(
    ExecutionBindingMode mode,
    ExecutionInputOrigin input_origin,
    uint32_t protected_components,
    uint32_t buffer_epoch,
    char *json_out,
    size_t json_out_size,
    char *digest_out,
    size_t digest_out_size,
    char *runtime_binding_hash_out,
    size_t runtime_binding_hash_out_size
);

#endif /* TAGW_EXECUTION_BINDING_H */
