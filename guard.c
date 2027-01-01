#include <node_api.h>
#include <sys/prctl.h>
#include <sys/resource.h>

static napi_value initialize(napi_env env, napi_value exports) {
    struct rlimit limit = {0, 0};
    if (setrlimit(RLIMIT_CORE, &limit) != 0 ||
        prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L) != 0 ||
        prctl(PR_GET_DUMPABLE, 0L, 0L, 0L, 0L) != 0) {
        napi_throw_error(env, NULL, "Process dump protection unavailable");
        return NULL;
    }
    return exports;
}
NAPI_MODULE(NODE_GYP_MODULE_NAME, initialize)
