#include "geocoin/crypto/oqs_init.hpp"

#include <mutex>

extern "C" {
#include <oqs/common.h>
#include "common/sha3/sha3.h"
#include "common/sha3/sha3x4.h"
}

namespace geocoin::crypto::detail {

void ensure_oqs_runtime_initialized() {
    static std::once_flag init_flag;
    std::call_once(init_flag, []() {
        OQS_init();

        OQS_SHA3_shake256_inc_ctx s1;
        OQS_SHA3_shake256_inc_init(&s1);
        OQS_SHA3_shake256_inc_ctx_release(&s1);

        OQS_SHA3_shake128_x4_inc_ctx s4;
        OQS_SHA3_shake128_x4_inc_init(&s4);
        OQS_SHA3_shake128_x4_inc_ctx_release(&s4);
    });
}

} // namespace geocoin::crypto::detail
