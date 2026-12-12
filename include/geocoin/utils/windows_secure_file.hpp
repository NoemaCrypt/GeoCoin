#pragma once

#if defined(_WIN32)

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>

#include <cstdint>
#include <vector>

#pragma comment(lib, "advapi32.lib")

namespace geocoin::utils {

class ScopedWindowsHandle {
public:
    explicit ScopedWindowsHandle(HANDLE handle = nullptr) noexcept
        : handle_(handle) {}

    ~ScopedWindowsHandle() {
        reset();
    }

    ScopedWindowsHandle(const ScopedWindowsHandle&) = delete;
    ScopedWindowsHandle& operator=(const ScopedWindowsHandle&) = delete;

    HANDLE get() const noexcept { return handle_; }

    void reset(HANDLE handle = nullptr) noexcept {
        if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) {
            (void)::CloseHandle(handle_);
        }
        handle_ = handle;
    }

private:
    HANDLE handle_ = nullptr;
};

class CurrentUserOnlySecurity {
public:
    CurrentUserOnlySecurity() noexcept {
        try {
            initialize();
        } catch (...) {
            reset();
        }
    }

    ~CurrentUserOnlySecurity() {
        reset();
    }

    CurrentUserOnlySecurity(const CurrentUserOnlySecurity&) = delete;
    CurrentUserOnlySecurity& operator=(const CurrentUserOnlySecurity&) = delete;

    bool valid() const noexcept { return valid_; }
    SECURITY_ATTRIBUTES* attributes() noexcept { return valid_ ? &attributes_ : nullptr; }

private:
    void initialize() {
        HANDLE raw_token = nullptr;
        if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw_token)) {
            return;
        }
        ScopedWindowsHandle token(raw_token);

        DWORD required = 0;
        (void)::GetTokenInformation(token.get(), TokenUser, nullptr, 0, &required);
        token_user_.resize(required);
        if (required == 0 ||
            !::GetTokenInformation(token.get(), TokenUser, token_user_.data(), required, &required)) {
            token_user_.clear();
            return;
        }

        auto* token_user = reinterpret_cast<TOKEN_USER*>(token_user_.data());
        EXPLICIT_ACCESSW access{};
        access.grfAccessPermissions = FILE_ALL_ACCESS;
        access.grfAccessMode = SET_ACCESS;
        access.grfInheritance = NO_INHERITANCE;
        access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        access.Trustee.TrusteeType = TRUSTEE_IS_USER;
        access.Trustee.ptstrName = static_cast<LPWSTR>(token_user->User.Sid);
        if (::SetEntriesInAclW(1, &access, nullptr, &acl_) != ERROR_SUCCESS) {
            acl_ = nullptr;
            return;
        }

        if (!::InitializeSecurityDescriptor(&descriptor_, SECURITY_DESCRIPTOR_REVISION) ||
            !::SetSecurityDescriptorDacl(&descriptor_, TRUE, acl_, FALSE) ||
            !::SetSecurityDescriptorControl(
                &descriptor_,
                SE_DACL_PROTECTED,
                SE_DACL_PROTECTED
            )) {
            reset();
            return;
        }

        attributes_.nLength = sizeof(attributes_);
        attributes_.lpSecurityDescriptor = &descriptor_;
        attributes_.bInheritHandle = FALSE;
        valid_ = true;
    }

    void reset() noexcept {
        if (acl_ != nullptr) {
            (void)::LocalFree(acl_);
            acl_ = nullptr;
        }
        valid_ = false;
    }

    std::vector<unsigned char> token_user_;
    PACL acl_ = nullptr;
    SECURITY_DESCRIPTOR descriptor_{};
    SECURITY_ATTRIBUTES attributes_{};
    bool valid_ = false;
};

inline bool is_regular_nonreparse_file(HANDLE handle, uint64_t* size = nullptr) noexcept {
    if (::GetFileType(handle) != FILE_TYPE_DISK) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!::GetFileInformationByHandle(handle, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        return false;
    }
    if (size != nullptr) {
        *size = (static_cast<uint64_t>(info.nFileSizeHigh) << 32) |
            static_cast<uint64_t>(info.nFileSizeLow);
    }
    return true;
}

inline bool is_file_private_to_current_user(HANDLE handle) noexcept {
    try {
        HANDLE raw_token = nullptr;
        if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw_token)) {
            return false;
        }
        ScopedWindowsHandle token(raw_token);

        DWORD required = 0;
        (void)::GetTokenInformation(token.get(), TokenUser, nullptr, 0, &required);
        if (required == 0) {
            return false;
        }
        std::vector<unsigned char> token_user(required);
        if (!::GetTokenInformation(token.get(), TokenUser, token_user.data(), required, &required)) {
            return false;
        }
        const PSID current_user_sid = reinterpret_cast<TOKEN_USER*>(token_user.data())->User.Sid;
        if (current_user_sid == nullptr || !::IsValidSid(current_user_sid)) {
            return false;
        }

        std::vector<unsigned char> token_owner;
        PSID current_owner_sid = nullptr;
        DWORD owner_required = 0;
        (void)::GetTokenInformation(token.get(), TokenOwner, nullptr, 0, &owner_required);
        if (owner_required >= static_cast<DWORD>(sizeof(TOKEN_OWNER))) {
            token_owner.resize(owner_required);
            if (::GetTokenInformation(
                    token.get(),
                    TokenOwner,
                    token_owner.data(),
                    owner_required,
                    &owner_required) &&
                owner_required >= static_cast<DWORD>(sizeof(TOKEN_OWNER))) {
                current_owner_sid = reinterpret_cast<TOKEN_OWNER*>(token_owner.data())->Owner;
            }
        }

        PSID owner_sid = nullptr;
        PACL dacl = nullptr;
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (::GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &owner_sid,
                nullptr,
                &dacl,
                nullptr,
                &sd) != ERROR_SUCCESS) {
            return false;
        }
        struct ScopedLocalFree {
            PSECURITY_DESCRIPTOR ptr = nullptr;
            ~ScopedLocalFree() {
                if (ptr != nullptr) {
                    (void)::LocalFree(ptr);
                }
            }
        } sd_guard{sd};

        const bool owner_allowed =
            owner_sid != nullptr && ::IsValidSid(owner_sid) &&
            (::EqualSid(owner_sid, current_user_sid) ||
             (current_owner_sid != nullptr && ::IsValidSid(current_owner_sid) &&
              ::EqualSid(owner_sid, current_owner_sid)));
        if (!owner_allowed || dacl == nullptr) {
            return false;
        }

        ACL_SIZE_INFORMATION acl_info{};
        if (!::GetAclInformation(dacl, &acl_info, sizeof(acl_info), AclSizeInformation)) {
            return false;
        }

        for (DWORD i = 0; i < acl_info.AceCount; ++i) {
            LPVOID raw_ace = nullptr;
            if (!::GetAce(dacl, i, &raw_ace) || raw_ace == nullptr) {
                return false;
            }
            const auto* header = static_cast<const ACE_HEADER*>(raw_ace);
            if ((header->AceFlags & INHERIT_ONLY_ACE) != 0) {
                continue;
            }
            if (header->AceType == ACCESS_DENIED_ACE_TYPE
#ifdef ACCESS_DENIED_OBJECT_ACE_TYPE
                || header->AceType == ACCESS_DENIED_OBJECT_ACE_TYPE
#endif
#ifdef ACCESS_DENIED_CALLBACK_ACE_TYPE
                || header->AceType == ACCESS_DENIED_CALLBACK_ACE_TYPE
#endif
#ifdef ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE
                || header->AceType == ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE
#endif
            ) {
                continue;
            }
            if (header->AceType == ACCESS_ALLOWED_ACE_TYPE) {
                const auto* allow_ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw_ace);
                const PSID ace_sid = reinterpret_cast<PSID>(const_cast<DWORD*>(&allow_ace->SidStart));
                if (!::IsValidSid(ace_sid) || !::EqualSid(ace_sid, current_user_sid)) {
                    return false;
                }
                continue;
            }
            return false;
        }
        return true;
    } catch (...) {
        return false;
    }
}

inline bool restrict_file_to_current_user(HANDLE handle) noexcept {
    try {
        CurrentUserOnlySecurity security;
        if (!security.valid()) {
            return false;
        }
        auto* descriptor = static_cast<SECURITY_DESCRIPTOR*>(
            security.attributes()->lpSecurityDescriptor
        );
        BOOL present = FALSE;
        BOOL defaulted = FALSE;
        PACL acl = nullptr;
        if (!::GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted) ||
            !present || acl == nullptr) {
            return false;
        }
        return ::SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr,
            nullptr,
            acl,
            nullptr
        ) == ERROR_SUCCESS;
    } catch (...) {
        return false;
    }
}

} // namespace geocoin::utils

#endif
