#pragma once

#include "libgeo/libgeo.h"

#include <cstddef>
#include <cstdio>

namespace libgeo_internal {

inline constexpr size_t kLastErrorBufSize = 512;

inline void clear_error_buf(char (&buf)[kLastErrorBufSize]) noexcept {
    buf[0] = '\0';
}

inline geo_status_t set_error_buf(
    char (&buf)[kLastErrorBufSize],
    geo_status_t code,
    const char* msg
) noexcept {
    const int written = std::snprintf(
        buf,
        sizeof(buf),
        "%s",
        (msg != nullptr) ? msg : ""
    );
    if (written < 0) {
        buf[0] = '\0';
    }
    return code;
}

}  // namespace libgeo_internal
