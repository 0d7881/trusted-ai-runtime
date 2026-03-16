/**
 * @file ta_artifact_txn.c
 * @brief Internal Secure World artifact lifecycle orchestration.
 */

#include "ta_artifact_txn.h"

#include "ta_boundary_lifecycle.h"
#include "ta_runtime.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    char live_path[512];
    char staged_path[512];
    char backup_path[512];
    char encoder_path[512];
    char head_path[512];
} ArtifactPaths;

typedef struct {
    ArtifactPaths paths;
    RuntimeSnapshot snapshot;
    RiskEncoder candidate_encoder;
    RiskHead candidate_head;
    int snapshot_captured;
    int runtime_assigned;
    int live_promoted;
    int had_previous_live;
    int backup_created;
} ArtifactTxnContext;

static void artifact_txn_init(ArtifactTxnContext *ctx) {
    memset(ctx, 0, sizeof(*ctx));
}

static int artifact_live_path(const char *name, char out_path[512]) {
    const char *suffix = NULL;
    size_t dir_len = strlen(g_storage_dir);

    if (strcmp(name, "risk_head") == 0) suffix = "/models/risk_head.bin";
    if (strcmp(name, "risk_encoder") == 0) suffix = "/models/risk_encoder.json";
    if (!suffix || dir_len + strlen(suffix) + 1 > 512) return -1;
    memcpy(out_path, g_storage_dir, dir_len);
    memcpy(out_path + dir_len, suffix, strlen(suffix) + 1);
    return 0;
}

static int build_variant_path(const char *path, const char *suffix, char out_path[512]) {
    return snprintf(out_path, 512, "%s%s", path, suffix) >= 512 ? -1 : 0;
}

static int resolve_artifact_paths(const char *name, ArtifactPaths *paths) {
    if (artifact_live_path(name, paths->live_path) != 0) return -1;
    if (build_variant_path(paths->live_path, ".tmp", paths->staged_path) != 0) return -1;
    if (build_variant_path(paths->live_path, ".bak", paths->backup_path) != 0) return -1;
    if (artifact_live_path("risk_encoder", paths->encoder_path) != 0) return -1;
    return artifact_live_path("risk_head", paths->head_path);
}

static int write_artifact(const char *path, const uint8_t *data, uint32_t len) {
    FILE *file = fopen(path, "wb");

    if (!file) return -1;
    if (len > 0 && fwrite(data, 1, len, file) != len) {
        fclose(file);
        return -1;
    }
    fclose(file);
    return 0;
}

static void free_pipeline_variant(RiskEncoder *encoder, RiskHead *head) {
    risk_encoder_free(encoder);
    risk_head_free(head);
}

static int load_pipeline_variant(
    const char *encoder_path,
    const char *head_path,
    RiskEncoder *encoder,
    RiskHead *head
) {
    memset(encoder, 0, sizeof(*encoder));
    memset(head, 0, sizeof(*head));
    if (encoder_path && access(encoder_path, F_OK) == 0 && risk_encoder_load(encoder_path, encoder) != 0) {
        goto error;
    }
    if (head_path && access(head_path, F_OK) == 0 && risk_head_load(head_path, head) != 0) goto error;
    if (encoder->loaded && head->loaded && head->input_dim != encoder->feature_dim) goto error;
    return 0;

error:
    free_pipeline_variant(encoder, head);
    return -1;
}

static int promote_artifact_file(
    const ArtifactPaths *paths,
    int *had_previous_live
) {
    *had_previous_live = 0;
    remove(paths->backup_path);
    if (access(paths->live_path, F_OK) == 0) {
        if (rename(paths->live_path, paths->backup_path) != 0) return -1;
        *had_previous_live = 1;
    }
    if (rename(paths->staged_path, paths->live_path) != 0) {
        if (*had_previous_live) {
            rename(paths->backup_path, paths->live_path);
            *had_previous_live = 0;
        }
        return -1;
    }
    return 0;
}

static int backup_artifact_for_revoke(const ArtifactPaths *paths) {
    remove(paths->backup_path);
    if (access(paths->live_path, F_OK) != 0) return -1;
    return rename(paths->live_path, paths->backup_path);
}

static void rollback_provision_files(const ArtifactTxnContext *ctx) {
    remove(ctx->paths.staged_path);
    remove(ctx->paths.live_path);
    if (ctx->had_previous_live) rename(ctx->paths.backup_path, ctx->paths.live_path);
}

static void rollback_revoke_files(const ArtifactTxnContext *ctx) {
    if (ctx->backup_created) rename(ctx->paths.backup_path, ctx->paths.live_path);
}

static void finalize_provision_files(const ArtifactTxnContext *ctx) {
    remove(ctx->paths.staged_path);
    if (ctx->had_previous_live) remove(ctx->paths.backup_path);
}

static int load_provision_candidate(
    const ArtifactProvisionRequest *request,
    ArtifactTxnContext *ctx
) {
    const char *encoder_path = strcmp(request->name, "risk_encoder") == 0
        ? ctx->paths.staged_path : ctx->paths.encoder_path;
    const char *head_path = strcmp(request->name, "risk_head") == 0
        ? ctx->paths.staged_path : ctx->paths.head_path;

    if (load_pipeline_variant(encoder_path, head_path, &ctx->candidate_encoder, &ctx->candidate_head) != 0) {
        return -1;
    }
    if (strcmp(request->name, "risk_encoder") == 0) return ctx->candidate_encoder.loaded ? 0 : -1;
    return ctx->candidate_head.loaded ? 0 : -1;
}

static int load_revoke_candidate(const char *name, ArtifactTxnContext *ctx) {
    const char *encoder_path = strcmp(name, "risk_encoder") == 0 ? NULL : ctx->paths.encoder_path;
    const char *head_path = strcmp(name, "risk_head") == 0 ? NULL : ctx->paths.head_path;

    return load_pipeline_variant(encoder_path, head_path, &ctx->candidate_encoder, &ctx->candidate_head);
}

static void assign_candidate_runtime(ArtifactTxnContext *ctx) {
    g_risk_encoder = ctx->candidate_encoder;
    g_risk_head = ctx->candidate_head;
    memset(&ctx->candidate_encoder, 0, sizeof(ctx->candidate_encoder));
    memset(&ctx->candidate_head, 0, sizeof(ctx->candidate_head));
    ctx->runtime_assigned = 1;
}

static void rollback_runtime_assignment(ArtifactTxnContext *ctx) {
    if (!ctx->runtime_assigned) return;
    free_pipeline_variant(&g_risk_encoder, &g_risk_head);
    ta_restore_runtime_snapshot(&ctx->snapshot);
    ctx->runtime_assigned = 0;
}

static void cleanup_candidate_runtime(ArtifactTxnContext *ctx) {
    free_pipeline_variant(&ctx->candidate_encoder, &ctx->candidate_head);
}

static void cleanup_success_snapshot(ArtifactTxnContext *ctx) {
    if (!ctx->snapshot_captured) return;
    ta_release_runtime_snapshot(&ctx->snapshot);
    ctx->snapshot_captured = 0;
}

static void current_component_measurement(const char *name, uint8_t measurement[SHA256_DIGEST_SIZE]) {
    if (strcmp(name, "risk_encoder") == 0) {
        memcpy(measurement, g_risk_encoder.measurement, SHA256_DIGEST_SIZE);
        return;
    }
    memcpy(measurement, g_risk_head.measurement, SHA256_DIGEST_SIZE);
}

static int apply_provision_runtime_update(
    const char *name,
    const uint8_t artifact_digest[SHA256_DIGEST_SIZE],
    ArtifactProvisionResult *result
) {
    uint8_t component_measurement[SHA256_DIGEST_SIZE];

    if (ta_unload_component_if_present(name) != 0) return -1;
    if (ta_extend_runtime_event(MEVT_ARTIFACT_PROVISION, artifact_digest, name) != 0) return -1;
    current_component_measurement(name, component_measurement);
    if (ta_register_component_if_loaded(name, component_measurement, &result->component_id) != 0) return -1;
    memcpy(result->measurement, component_measurement, SHA256_DIGEST_SIZE);
    return 0;
}

static int apply_revoke_runtime_update(const char *name) {
    uint8_t revoke_digest[SHA256_DIGEST_SIZE];

    if (ta_unload_component_if_present(name) != 0) return -1;
    sha256((const uint8_t *)name, strlen(name), revoke_digest);
    return ta_extend_runtime_event(MEVT_ARTIFACT_REVOKE, revoke_digest, name);
}

static void rollback_provision_txn(ArtifactTxnContext *ctx) {
    rollback_runtime_assignment(ctx);
    if (ctx->live_promoted) rollback_provision_files(ctx);
    if (!ctx->live_promoted) remove(ctx->paths.staged_path);
    cleanup_candidate_runtime(ctx);
}

static void rollback_revoke_txn(ArtifactTxnContext *ctx) {
    rollback_runtime_assignment(ctx);
    rollback_revoke_files(ctx);
    cleanup_candidate_runtime(ctx);
}

int ta_run_provision_artifact_txn(
    const ArtifactProvisionRequest *request,
    ArtifactProvisionResult *result
) {
    ArtifactTxnContext ctx;
    uint8_t artifact_digest[SHA256_DIGEST_SIZE];

    if (!request || !result) return -1;
    artifact_txn_init(&ctx);
    memset(result, 0, sizeof(*result));
    if (resolve_artifact_paths(request->name, &ctx.paths) != 0) return -1;
    sha256(request->artifact_data, request->artifact_len, artifact_digest);
    if (write_artifact(ctx.paths.staged_path, request->artifact_data, request->artifact_len) != 0) return -1;
    if (load_provision_candidate(request, &ctx) != 0) goto rollback;
    ta_capture_runtime_snapshot(&ctx.snapshot);
    ctx.snapshot_captured = 1;
    if (promote_artifact_file(&ctx.paths, &ctx.had_previous_live) != 0) goto rollback;
    ctx.live_promoted = 1;
    assign_candidate_runtime(&ctx);
    if (apply_provision_runtime_update(request->name, artifact_digest, result) != 0) goto rollback;
    if (ta_commit_secure_world_update() != 0) goto rollback;
    finalize_provision_files(&ctx);
    cleanup_success_snapshot(&ctx);
    return 0;

rollback:
    rollback_provision_txn(&ctx);
    return -1;
}

int ta_run_revoke_artifact_txn(const ArtifactRevokeRequest *request) {
    ArtifactTxnContext ctx;
    ComponentEntry *entry;
    char name[MAX_COMPONENT_NAME];

    if (!request) return -1;
    artifact_txn_init(&ctx);
    entry = component_lookup(&g_component_registry, request->component_id);
    if (!entry) return -1;
    strncpy(name, entry->name, sizeof(name) - 1);
    name[sizeof(name) - 1] = '\0';
    if (resolve_artifact_paths(name, &ctx.paths) != 0) return -1;
    if (load_revoke_candidate(name, &ctx) != 0) goto rollback;
    ta_capture_runtime_snapshot(&ctx.snapshot);
    ctx.snapshot_captured = 1;
    if (backup_artifact_for_revoke(&ctx.paths) != 0) goto rollback;
    ctx.backup_created = 1;
    assign_candidate_runtime(&ctx);
    if (apply_revoke_runtime_update(name) != 0) goto rollback;
    if (ta_commit_secure_world_update() != 0) goto rollback;
    remove(ctx.paths.backup_path);
    cleanup_success_snapshot(&ctx);
    return 0;

rollback:
    rollback_revoke_txn(&ctx);
    return -1;
}
