/**
 * @file mock_ta.c
 * @brief Secure World runtime simulator entrypoint.
 */

#define _POSIX_C_SOURCE 200809L

#include "sandbox.h"
#include "securec_shim.h"
#include "ta_runtime.h"
#include "ta_server.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

typedef struct {
    const char *sock_path;
    const char *config_path;
    const char *storage_dir;
    const char *verifier_dir;
    int use_sandbox;
    char default_config_path[512];
    char default_verifier_dir[512];
} TaLaunchOptions;

static void sigterm_handler(int sig) {
    (void)sig;
    g_running = 0;
}

static void usage(const char *prog) {
    fprintf(
        stderr,
        "Usage: %s <socket_path> [options]\n"
        "Options:\n"
        "  --sandbox           Apply seccomp + namespace sandbox\n"
        "  --config <path>     Path to rules.json\n"
        "  --storage <dir>     Path to secure_storage directory\n"
        "  --verifier <dir>    Path to verifier directory\n",
        prog
    );
}

static int parse_args(int argc, char *argv[], TaLaunchOptions *options) {
    if (argc < 2) return -1;

    options->sock_path = argv[1];
    options->config_path = NULL;
    options->storage_dir = "secure_engine/secure_storage";
    options->verifier_dir = NULL;
    options->use_sandbox = 0;

    for (int index = 2; index < argc; index++) {
        if (strcmp(argv[index], "--sandbox") == 0) {
            options->use_sandbox = 1;
        } else if (strcmp(argv[index], "--config") == 0 && index + 1 < argc) {
            options->config_path = argv[++index];
        } else if (strcmp(argv[index], "--storage") == 0 && index + 1 < argc) {
            options->storage_dir = argv[++index];
        } else if (strcmp(argv[index], "--verifier") == 0 && index + 1 < argc) {
            options->verifier_dir = argv[++index];
        } else {
            return -1;
        }
    }

    if (options->config_path == NULL &&
        snprintf(
            options->default_config_path,
            sizeof(options->default_config_path),
            "%s/rules.json",
            options->storage_dir) >= (int)sizeof(options->default_config_path)) {
        return -1;
    }
    if (options->config_path == NULL) options->config_path = options->default_config_path;
    if (options->verifier_dir == NULL &&
        snprintf(
            options->default_verifier_dir,
            sizeof(options->default_verifier_dir),
            "secure_engine/verifier") >= (int)sizeof(options->default_verifier_dir)) {
        return -1;
    }
    if (options->verifier_dir == NULL) options->verifier_dir = options->default_verifier_dir;
    return 0;
}

static int create_listener(const char *sock_path) {
    int listen_fd;
    struct sockaddr_un addr;
    mode_t previous_umask;

    listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("ta: socket");
        return -1;
    }

    previous_umask = umask(0077);
    unlink(sock_path);
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strcpy_s(addr.sun_path, sizeof(addr.sun_path), sock_path) != EOK) {
        umask(previous_umask);
        close(listen_fd);
        return -1;
    }

    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        umask(previous_umask);
        perror("ta: bind");
        close(listen_fd);
        return -1;
    }
    umask(previous_umask);
    if (listen(listen_fd, 5) < 0) {
        perror("ta: listen");
        close(listen_fd);
        return -1;
    }
    return listen_fd;
}

int main(int argc, char *argv[]) {
    TaLaunchOptions options;
    TaRuntimeConfig runtime_config;
    int listen_fd = -1;
    int exit_code = 1;
    uint8_t capability_key[SHA256_DIGEST_SIZE];
    struct sigaction sa;

    if (parse_args(argc, argv, &options) != 0) {
        usage(argv[0]);
        return 1;
    }

    if (options.use_sandbox && sandbox_apply_phase1() < 0) {
        fprintf(stderr, "ta: sandbox phase1 failed\n");
        goto cleanup;
    }

    runtime_config = (TaRuntimeConfig){
        .exe_path = argv[0],
        .config_path = options.config_path,
        .storage_dir = options.storage_dir,
        .verifier_dir = options.verifier_dir,
    };
    if (ta_runtime_bootstrap(&runtime_config, capability_key) != 0) {
        goto cleanup;
    }

    if (options.use_sandbox && sandbox_apply_phase2() < 0) {
        fprintf(stderr, "ta: sandbox phase2 failed\n");
        goto cleanup;
    }
    g_sandbox_locked = options.use_sandbox;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sigterm_handler;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGTERM, &sa, NULL) != 0 || sigaction(SIGINT, &sa, NULL) != 0) {
        perror("ta: sigaction");
        goto cleanup;
    }

    listen_fd = create_listener(options.sock_path);
    if (listen_fd < 0) goto cleanup;

    printf(
        "ta: listening on %s (sandbox=%s)\n",
        options.sock_path,
        options.use_sandbox ? "ON" : "OFF"
    );

    while (g_running) {
        int client_fd = accept(listen_fd, NULL, NULL);

        if (client_fd < 0) {
            if (errno == EINTR) continue;
            perror("ta: accept");
            break;
        }
        ta_handle_client(client_fd);
    }

    exit_code = 0;

cleanup:
    if (listen_fd >= 0) close(listen_fd);
    unlink(options.sock_path);
    ta_runtime_shutdown();
    return exit_code;
}
