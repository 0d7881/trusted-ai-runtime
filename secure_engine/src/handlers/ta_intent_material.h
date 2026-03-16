/**
 * @file ta_intent_material.h
 * @brief Shared trusted-intent material builders used by TA handlers.
 */

#ifndef TAGW_TA_INTENT_MATERIAL_H
#define TAGW_TA_INTENT_MATERIAL_H

#include "vendor/cJSON.h"

int ta_build_trusted_intent_material_response(const cJSON *root, cJSON **response_out);

#endif /* TAGW_TA_INTENT_MATERIAL_H */
