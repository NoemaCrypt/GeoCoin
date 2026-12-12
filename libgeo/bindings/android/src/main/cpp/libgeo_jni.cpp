#include <jni.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
#include <vector>

#include "libgeo/libgeo.h"

namespace {

constexpr size_t kJniErrorBufSize = 512;
constexpr size_t kDigestLen = 32;
constexpr size_t kPrivateKeyLen = 32;
constexpr size_t kMaxSignatureLen = 4096;
constexpr size_t kMaxRawTxLen = 100000;

thread_local char g_jni_error[kJniErrorBufSize] = {0};

void clear_jni_error() noexcept {
    g_jni_error[0] = '\0';
}

void set_jni_error(const char* msg) noexcept {
    const int written = std::snprintf(
        g_jni_error,
        sizeof(g_jni_error),
        "%s",
        (msg != nullptr) ? msg : ""
    );
    if (written < 0) {
        g_jni_error[0] = '\0';
    }
}

static_assert(noexcept(clear_jni_error()));
static_assert(noexcept(set_jni_error("")));

struct ScopedBytesWiper {
    std::vector<uint8_t>& buf;
    ~ScopedBytesWiper() noexcept {
        volatile uint8_t* p = buf.data();
        for (size_t i = 0; i < buf.size(); ++i) {
            p[i] = 0;
        }
    }
};

template <typename T>
class ScopedLocalRef {
public:
    ScopedLocalRef(JNIEnv* env, T ref) noexcept : env_(env), ref_(ref) {}
    ~ScopedLocalRef() noexcept {
        if (env_ != nullptr && ref_ != nullptr) {
            env_->DeleteLocalRef(ref_);
        }
    }
    ScopedLocalRef(const ScopedLocalRef&) = delete;
    ScopedLocalRef& operator=(const ScopedLocalRef&) = delete;

    T get() const noexcept { return ref_; }
    T release() noexcept {
        T out = ref_;
        ref_ = nullptr;
        return out;
    }
    explicit operator bool() const noexcept { return ref_ != nullptr; }

private:
    JNIEnv* env_;
    T ref_;
};

class ScopedUtfChars {
public:
    ScopedUtfChars(JNIEnv* env, jstring str) noexcept : env_(env), str_(str) {
        if (env_ != nullptr && str_ != nullptr) {
            chars_ = env_->GetStringUTFChars(str_, nullptr);
        }
    }
    ~ScopedUtfChars() noexcept {
        if (env_ != nullptr && str_ != nullptr && chars_ != nullptr) {
            env_->ReleaseStringUTFChars(str_, chars_);
        }
    }
    ScopedUtfChars(const ScopedUtfChars&) = delete;
    ScopedUtfChars& operator=(const ScopedUtfChars&) = delete;

    const char* c_str() const noexcept { return chars_; }
    explicit operator bool() const noexcept { return chars_ != nullptr; }

private:
    JNIEnv* env_;
    jstring str_;
    const char* chars_ = nullptr;
};

bool check_jstring_utf_length(JNIEnv* env, jstring s, size_t max_len) noexcept {
    if (env == nullptr || s == nullptr) {
        set_jni_error("string argument is null");
        return false;
    }
    const jsize utf_len = env->GetStringUTFLength(s);
    if (env->ExceptionCheck()) {
        set_jni_error("JNI exception in GetStringUTFLength");
        return false;
    }
    if (utf_len < 0 || static_cast<size_t>(utf_len) > max_len) {
        set_jni_error("string exceeds maximum allowed length");
        return false;
    }
    return true;
}

bool jbytearray_to_vec_bounded(
    JNIEnv* env,
    jbyteArray arr,
    size_t min_len,
    size_t max_len,
    std::vector<uint8_t>& out,
    const char* field_name = nullptr
) {
    out.clear();
    if (env == nullptr || arr == nullptr) {
        set_jni_error("null byte array argument");
        return false;
    }
    const jsize len = env->GetArrayLength(arr);
    if (env->ExceptionCheck()) {
        set_jni_error("JNI exception in GetArrayLength");
        return false;
    }
    if (len < 0) {
        set_jni_error("negative byte array length");
        return false;
    }
    const size_t ulen = static_cast<size_t>(len);
    if (ulen < min_len || ulen > max_len) {
        char buf[128];
        std::snprintf(
            buf,
            sizeof(buf),
            "%s length out of bounds",
            (field_name != nullptr) ? field_name : "byte array"
        );
        set_jni_error(buf);
        return false;
    }
    if (ulen == 0) {
        return true;
    }
    out.resize(ulen);
    env->GetByteArrayRegion(arr, 0, len, reinterpret_cast<jbyte*>(out.data()));
    if (env->ExceptionCheck()) {
        volatile uint8_t* p = out.data();
        for (size_t i = 0; i < out.size(); ++i) {
            p[i] = 0;
        }
        out.clear();
        set_jni_error("JNI exception in GetByteArrayRegion");
        return false;
    }
    return true;
}

jbyteArray vec_to_jbytearray(JNIEnv* env, const uint8_t* data, size_t len) {
    if (env == nullptr || (len > 0 && data == nullptr)) {
        set_jni_error("invalid output byte array arguments");
        return nullptr;
    }
    if (len > static_cast<size_t>((std::numeric_limits<jsize>::max)())) {
        set_jni_error("output byte array exceeds jsize limit");
        return nullptr;
    }
    const jsize jlen = static_cast<jsize>(len);
    ScopedLocalRef<jbyteArray> arr(env, env->NewByteArray(jlen));
    if (env->ExceptionCheck() || !arr) {
        set_jni_error("failed to allocate jbyteArray");
        return nullptr;
    }
    if (jlen > 0) {
        env->SetByteArrayRegion(arr.get(), 0, jlen, reinterpret_cast<const jbyte*>(data));
        if (env->ExceptionCheck()) {
            set_jni_error("JNI exception in SetByteArrayRegion");
            return nullptr;
        }
    }
    return arr.release();
}

jstring new_string_or_null(JNIEnv* env, const char* s) {
    if (env == nullptr || s == nullptr) {
        return nullptr;
    }
    jstring out = env->NewStringUTF(s);
    if (env->ExceptionCheck() || out == nullptr) {
        set_jni_error("JNI exception in NewStringUTF");
        return nullptr;
    }
    return out;
}

}  // namespace

extern "C" JNIEXPORT jint JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeApiVersion(JNIEnv*, jclass) {
    try {
        return static_cast<jint>(geo_api_version());
    } catch (...) {
        set_jni_error("internal native exception");
        return 0;
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeLastError(JNIEnv* env, jclass) {
    try {
        if (env == nullptr) {
            return nullptr;
        }
        const char* msg = (g_jni_error[0] != '\0') ? g_jni_error : geo_last_error();
        return new_string_or_null(env, msg);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeVerifyAddress(JNIEnv* env, jclass, jstring address) {
    try {
        clear_jni_error();
        if (env == nullptr || address == nullptr) {
            set_jni_error("address is null");
            return JNI_FALSE;
        }
        if (!check_jstring_utf_length(env, address, LIBGEO_ADDRESS_MAX_LEN)) {
            return JNI_FALSE;
        }

        ScopedUtfChars addr_chars(env, address);
        if (env->ExceptionCheck() || !addr_chars) {
            set_jni_error("failed to read address string");
            return JNI_FALSE;
        }

        clear_jni_error();
        int is_valid = 0;
        const geo_status_t st = geo_verify_address(addr_chars.c_str(), &is_valid);
        return (st == GEO_OK && is_valid != 0) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeDeriveAddressFromPrivateKey(JNIEnv* env, jclass, jbyteArray private_key) {
    try {
        clear_jni_error();
        if (env == nullptr || private_key == nullptr) {
            set_jni_error("private_key is null");
            return nullptr;
        }

        std::vector<uint8_t> pk;
        ScopedBytesWiper pk_wiper{pk};
        if (!jbytearray_to_vec_bounded(env, private_key, kPrivateKeyLen, kPrivateKeyLen, pk, "private_key")) {
            return nullptr;
        }

        clear_jni_error();
        char out[LIBGEO_ADDRESS_MAX_LEN] = {0};
        const geo_status_t st = geo_derive_address_from_private_key(pk.data(), pk.size(), out, sizeof(out));
        if (st != GEO_OK) {
            return nullptr;
        }

        return new_string_or_null(env, out);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeSignDigest32Recoverable(
    JNIEnv* env,
    jclass,
    jbyteArray digest32,
    jbyteArray private_key
) {
    try {
        clear_jni_error();
        if (env == nullptr || digest32 == nullptr || private_key == nullptr) {
            set_jni_error("digest32/private_key is null");
            return nullptr;
        }

        std::vector<uint8_t> msg;
        if (!jbytearray_to_vec_bounded(env, digest32, kDigestLen, kDigestLen, msg, "digest32")) {
            return nullptr;
        }

        std::vector<uint8_t> pk;
        ScopedBytesWiper pk_wiper{pk};
        if (!jbytearray_to_vec_bounded(env, private_key, kPrivateKeyLen, kPrivateKeyLen, pk, "private_key")) {
            return nullptr;
        }

        clear_jni_error();
        std::array<uint8_t, kMaxSignatureLen> sig_buf{};
        size_t sig_written = 0;

        const geo_status_t st = geo_sign_digest32_recoverable(
            msg.data(),
            pk.data(),
            pk.size(),
            sig_buf.data(),
            sig_buf.size(),
            &sig_written
        );
        if (st != GEO_OK) {
            return nullptr;
        }

        return vec_to_jbytearray(env, sig_buf.data(), sig_written);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeVerifySignedMessage(
    JNIEnv* env,
    jclass,
    jbyteArray digest32,
    jbyteArray signature
) {
    try {
        clear_jni_error();
        if (env == nullptr || digest32 == nullptr || signature == nullptr) {
            set_jni_error("digest32/signature is null");
            return JNI_FALSE;
        }

        std::vector<uint8_t> msg;
        if (!jbytearray_to_vec_bounded(env, digest32, kDigestLen, kDigestLen, msg, "digest32")) {
            return JNI_FALSE;
        }

        std::vector<uint8_t> sig;
        if (!jbytearray_to_vec_bounded(env, signature, 1, kMaxSignatureLen, sig, "signature")) {
            return JNI_FALSE;
        }

        clear_jni_error();
        int is_valid = 0;
        const geo_status_t st = geo_verify_signed_message(msg.data(), sig.data(), sig.size(), &is_valid);
        return (st == GEO_OK && is_valid != 0) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeRecoverSignerAddress(
    JNIEnv* env,
    jclass,
    jbyteArray digest32,
    jbyteArray signature
) {
    try {
        clear_jni_error();
        if (env == nullptr || digest32 == nullptr || signature == nullptr) {
            set_jni_error("digest32/signature is null");
            return nullptr;
        }

        std::vector<uint8_t> msg;
        if (!jbytearray_to_vec_bounded(env, digest32, kDigestLen, kDigestLen, msg, "digest32")) {
            return nullptr;
        }

        std::vector<uint8_t> sig;
        if (!jbytearray_to_vec_bounded(env, signature, 1, kMaxSignatureLen, sig, "signature")) {
            return nullptr;
        }

        clear_jni_error();
        char out[LIBGEO_ADDRESS_MAX_LEN] = {0};
        const geo_status_t st = geo_recover_signer_address(msg.data(), sig.data(), sig.size(), out, sizeof(out));
        if (st != GEO_OK) {
            return nullptr;
        }

        return new_string_or_null(env, out);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeMultisigCreate(
    JNIEnv* env,
    jclass,
    jint m,
    jint n,
    jobjectArray participants
) {
    try {
        clear_jni_error();
        if (env == nullptr || participants == nullptr || m < 1 || n < m || n > 15) {
            set_jni_error("invalid multisig arguments");
            return nullptr;
        }

        const jsize size = env->GetArrayLength(participants);
        if (env->ExceptionCheck()) {
            set_jni_error("JNI exception in GetArrayLength");
            return nullptr;
        }
        if (size != n) {
            set_jni_error("participants array length does not match n");
            return nullptr;
        }

        std::vector<std::string> storage;
        std::vector<const char*> ptrs;
        storage.reserve(static_cast<size_t>(size));
        ptrs.reserve(static_cast<size_t>(size));

        for (jsize i = 0; i < size; ++i) {
            ScopedLocalRef<jstring> s(
                env,
                static_cast<jstring>(env->GetObjectArrayElement(participants, i))
            );
            if (env->ExceptionCheck()) {
                set_jni_error("JNI exception in GetObjectArrayElement");
                return nullptr;
            }
            if (!s) {
                set_jni_error("participant address is null");
                return nullptr;
            }
            if (!check_jstring_utf_length(env, s.get(), LIBGEO_ADDRESS_MAX_LEN)) {
                return nullptr;
            }
            ScopedUtfChars chars(env, s.get());
            if (env->ExceptionCheck() || !chars) {
                set_jni_error("failed to read participant address string");
                return nullptr;
            }
            storage.emplace_back(chars.c_str());
        }

        for (const auto& it : storage) {
            ptrs.push_back(it.c_str());
        }

        clear_jni_error();
        char out[LIBGEO_ADDRESS_MAX_LEN] = {0};
        const geo_status_t st = geo_multisig_create(
            static_cast<uint8_t>(m),
            static_cast<uint8_t>(n),
            ptrs.data(),
            out,
            sizeof(out)
        );
        if (st != GEO_OK) {
            return nullptr;
        }

        return new_string_or_null(env, out);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeMultisigVerify(JNIEnv* env, jclass, jstring multisig_address) {
    try {
        clear_jni_error();
        if (env == nullptr || multisig_address == nullptr) {
            set_jni_error("multisig_address is null");
            return JNI_FALSE;
        }
        if (!check_jstring_utf_length(env, multisig_address, LIBGEO_ADDRESS_MAX_LEN)) {
            return JNI_FALSE;
        }

        ScopedUtfChars chars(env, multisig_address);
        if (env->ExceptionCheck() || !chars) {
            set_jni_error("failed to read multisig address string");
            return JNI_FALSE;
        }

        clear_jni_error();
        int is_valid = 0;
        const geo_status_t st = geo_multisig_verify(chars.c_str(), &is_valid);
        return (st == GEO_OK && is_valid != 0) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeTxHashFromRaw(JNIEnv* env, jclass, jbyteArray raw_tx) {
    try {
        clear_jni_error();
        if (env == nullptr || raw_tx == nullptr) {
            set_jni_error("raw_tx is null");
            return nullptr;
        }

        std::vector<uint8_t> raw;
        if (!jbytearray_to_vec_bounded(env, raw_tx, 1, kMaxRawTxLen, raw, "raw_tx")) {
            return nullptr;
        }

        clear_jni_error();
        std::array<uint8_t, 32> out{};
        const geo_status_t st = geo_tx_hash_from_raw(raw.data(), raw.size(), out.data());
        if (st != GEO_OK) {
            return nullptr;
        }
        return vec_to_jbytearray(env, out.data(), out.size());
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeTxSignInput(
    JNIEnv* env,
    jclass,
    jbyteArray tx_hash32,
    jlong input_index,
    jbyteArray private_key
) {
    try {
        clear_jni_error();
        if (env == nullptr || tx_hash32 == nullptr || private_key == nullptr || input_index < 0) {
            set_jni_error("invalid txSignInput arguments");
            return nullptr;
        }

        std::vector<uint8_t> hash;
        if (!jbytearray_to_vec_bounded(env, tx_hash32, kDigestLen, kDigestLen, hash, "tx_hash32")) {
            return nullptr;
        }

        std::vector<uint8_t> pk;
        ScopedBytesWiper pk_wiper{pk};
        if (!jbytearray_to_vec_bounded(env, private_key, kPrivateKeyLen, kPrivateKeyLen, pk, "private_key")) {
            return nullptr;
        }

        clear_jni_error();
        std::array<uint8_t, kMaxSignatureLen> sig_buf{};
        size_t sig_written = 0;
        const geo_status_t st = geo_tx_sign_input(
            hash.data(),
            static_cast<uint64_t>(input_index),
            pk.data(),
            pk.size(),
            sig_buf.data(),
            sig_buf.size(),
            &sig_written
        );
        if (st != GEO_OK) {
            return nullptr;
        }
        return vec_to_jbytearray(env, sig_buf.data(), sig_written);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeTxVerifyInputSignature(
    JNIEnv* env,
    jclass,
    jbyteArray tx_hash32,
    jlong input_index,
    jbyteArray signature
) {
    try {
        clear_jni_error();
        if (env == nullptr || tx_hash32 == nullptr || signature == nullptr || input_index < 0) {
            set_jni_error("invalid txVerifyInputSignature arguments");
            return JNI_FALSE;
        }

        std::vector<uint8_t> hash;
        if (!jbytearray_to_vec_bounded(env, tx_hash32, kDigestLen, kDigestLen, hash, "tx_hash32")) {
            return JNI_FALSE;
        }

        std::vector<uint8_t> sig;
        if (!jbytearray_to_vec_bounded(env, signature, 1, kMaxSignatureLen, sig, "signature")) {
            return JNI_FALSE;
        }

        clear_jni_error();
        int valid = 0;
        const geo_status_t st = geo_tx_verify_input_signature(
            hash.data(),
            static_cast<uint64_t>(input_index),
            sig.data(),
            sig.size(),
            &valid
        );
        return (st == GEO_OK && valid != 0) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        set_jni_error("internal native exception");
        return JNI_FALSE;
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_geocoin_libgeo_LibGeo_nativeTxRecoverInputSignerAddress(
    JNIEnv* env,
    jclass,
    jbyteArray tx_hash32,
    jlong input_index,
    jbyteArray signature
) {
    try {
        clear_jni_error();
        if (env == nullptr || tx_hash32 == nullptr || signature == nullptr || input_index < 0) {
            set_jni_error("invalid txRecoverInputSignerAddress arguments");
            return nullptr;
        }

        std::vector<uint8_t> hash;
        if (!jbytearray_to_vec_bounded(env, tx_hash32, kDigestLen, kDigestLen, hash, "tx_hash32")) {
            return nullptr;
        }

        std::vector<uint8_t> sig;
        if (!jbytearray_to_vec_bounded(env, signature, 1, kMaxSignatureLen, sig, "signature")) {
            return nullptr;
        }

        clear_jni_error();
        char out[LIBGEO_ADDRESS_MAX_LEN] = {0};
        const geo_status_t st = geo_tx_recover_input_signer_address(
            hash.data(),
            static_cast<uint64_t>(input_index),
            sig.data(),
            sig.size(),
            out,
            sizeof(out)
        );
        if (st != GEO_OK) {
            return nullptr;
        }
        return new_string_or_null(env, out);
    } catch (...) {
        set_jni_error("internal native exception");
        return nullptr;
    }
}
