#pragma once

namespace geocoin::crypto::detail {

// Initializes liboqs CPU feature detection and XKCP SHA-3 / SHA-3x4 dispatch
// tables exactly once in a thread-safe manner before any PQ primitive runs.
void ensure_oqs_runtime_initialized();

} // namespace geocoin::crypto::detail
