#!/usr/bin/env bash
set -euo pipefail

PROFILE="dev"
DRY_RUN=0
WITH_GUI=0
REQUIRE_BACKENDS=""
ROCM_VERSION="${ROCM_VERSION:-7.2.4}"
CUDA_TOOLKIT_PACKAGE="${CUDA_TOOLKIT_PACKAGE:-cuda-toolkit-13-1}"
CUDA_KEYRING_SHA256="${CUDA_KEYRING_SHA256:-}"
ROCM_GPG_FINGERPRINT="${ROCM_GPG_FINGERPRINT:-}"
OS_ID=""
OS_VERSION=""
OS_CODENAME=""
SUDO=()

CLEANUP_DIRS=()
LAST_TEMP_DIR=""
SCRIPT_SOURCE="${BASH_SOURCE[0]:-}"

cleanup_gnupg_homedir() {
  local gnupg_dir="$1"
  if [[ -n "$gnupg_dir" && -d "$gnupg_dir" ]]; then
    if command -v gpgconf >/dev/null 2>&1; then
      gpgconf --homedir "$gnupg_dir" --kill all >/dev/null 2>&1 || true
    fi
    rm -rf "$gnupg_dir"
  fi
}

cleanup() {
  local dir base
  for dir in "${CLEANUP_DIRS[@]+"${CLEANUP_DIRS[@]}"}"; do
    if [[ -n "$dir" && -d "$dir" ]]; then
      base="${dir%/}"
      base="${base##*/}"
      if [[ "$base" == geocoin-rocm-gnupg.* ]]; then
        cleanup_gnupg_homedir "$dir"
      else
        rm -rf "$dir"
      fi
    fi
  done
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Usage: scripts/bootstrap-linux.sh [options]

Options:
  --profile dev|release              Dependency profile. release requires cuda,hip,opencl by default.
  --with-gui                         Install Qt and libqrencode. Implied by --profile release.
  --require-backends cuda,hip,opencl  Require and install/verify selected GPU SDK backends.
  --dry-run                          Print commands without executing package changes.
  -h, --help                         Show this help.

Optional environment variables:
  ROCM_VERSION                       ROCm release version (default: 7.2.4).
  CUDA_TOOLKIT_PACKAGE               NVIDIA CUDA toolkit package name (default: cuda-toolkit-13-1).
  CUDA_KEYRING_SHA256                Optional 64-hex SHA-256 digest to verify cuda-keyring before dpkg -i.
  ROCM_GPG_FINGERPRINT               Optional 40- or 64-hex GPG fingerprint to verify the ROCm signing key.
EOF
}

log() {
  printf '[bootstrap-linux] %s\n' "$*"
}

die() {
  echo "[bootstrap-linux] $*" >&2
  exit 1
}

run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '+'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

run_root() {
  run "${SUDO[@]}" "$@"
}

make_temp_dir() {
  local template="$1"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    LAST_TEMP_DIR="${TMPDIR:-/tmp}/${template}"
    printf '+ mktemp -d %q\n' "$LAST_TEMP_DIR"
  else
    LAST_TEMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/${template}")" || return 1
    CLEANUP_DIRS+=("$LAST_TEMP_DIR")
  fi
}

backend_required() {
  local needle="$1"
  [[ ",${REQUIRE_BACKENDS// /}," == *",${needle},"* ]]
}

common_packages=(
  build-essential
  ca-certificates
  clang
  cmake
  curl
  file
  g++
  git
  gnupg
  librocksdb-dev
  libboost-dev
  libsnappy-dev
  libssl-dev
  ninja-build
  patchelf
  pkg-config
  python3
  python3-pip
  python3-venv
  wget
)

gui_packages=(
  libqrencode-dev
  ocl-icd-opencl-dev
  qtbase5-dev
  qtbase5-dev-tools
  qttools5-dev
  qttools5-dev-tools
  xvfb
)

opencl_packages=(
  clinfo
  ocl-icd-opencl-dev
  opencl-headers
)

version_ge() {
  local have="$1"
  local want="$2"
  [[ -n "$have" && -n "$want" ]] || return 1
  [[ "$(printf '%s\n%s\n' "$want" "$have" | sort -V | head -n1)" == "$want" ]]
}

require_supported_distro() {
  case "${OS_ID}:${OS_VERSION}" in
    ubuntu:20.10|ubuntu:21.04)
      echo "Unsupported Linux distribution: ${PRETTY_NAME:-${OS_ID} ${OS_VERSION}}" >&2
      echo "This release has no GCC 11 package, and the toolchain PPA does not publish it." >&2
      echo "Supported: Ubuntu 20.04, Ubuntu 21.10 and newer, Debian 12 and newer." >&2
      exit 1
      ;;
  esac
  case "$OS_ID" in
    ubuntu) version_ge "$OS_VERSION" "20.04" && return 0 ;;
    debian) version_ge "$OS_VERSION" "12" && return 0 ;;
  esac
  echo "Unsupported Linux distribution: ${PRETTY_NAME:-${OS_ID} ${OS_VERSION}}" >&2
  echo "Supported: Ubuntu 20.04, Ubuntu 21.10 and newer, Debian 12 and newer." >&2
  echo "CUDA auto-install remains Ubuntu 22.04, Ubuntu 24.04, and Debian 12." >&2
  echo "HIP auto-install remains Ubuntu 22.04 and Ubuntu 24.04." >&2
  exit 1
}

ensure_cxx20_compiler() {
  local major candidate
  major="$(g++ -dumpversion 2>/dev/null | cut -d. -f1 || true)"
  if [[ -n "$major" ]] && version_ge "$major" "11"; then
    log "C++ compiler $(g++ --version | head -n1)"
    return 0
  fi

  if [[ "$OS_ID" == "debian" && -n "${VERSION_CODENAME:-}" ]]; then
    local backports="/etc/apt/sources.list.d/${VERSION_CODENAME}-backports.list"
    if [[ ! -e "$backports" ]]; then
      log "enabling ${VERSION_CODENAME}-backports to find GCC 11 or newer"
      printf 'deb http://deb.debian.org/debian %s-backports main\n' "$VERSION_CODENAME" \
        | run_root tee "$backports" >/dev/null
      run_root apt-get update
    fi
  fi

  if [[ "$OS_ID" == "ubuntu" ]]; then
    log "no distro package provides GCC 11; enabling ppa:ubuntu-toolchain-r/test"
    run_root apt-get install -y software-properties-common
    run_root add-apt-repository -y ppa:ubuntu-toolchain-r/test
  fi

  for candidate in 11 12 13 14 15; do
    if apt-cache show "g++-${candidate}" 2>/dev/null | grep -q "^Package: g++-${candidate}$"; then
      log "installing g++-${candidate}; the default compiler is older than GCC 11"
      if [[ "$OS_ID" == "debian" && -n "${VERSION_CODENAME:-}" && -e "/etc/apt/sources.list.d/${VERSION_CODENAME}-backports.list" ]]; then
        run_root apt-get install -y -t "${VERSION_CODENAME}-backports" "g++-${candidate}"
      else
        run_root apt-get install -y "g++-${candidate}"
      fi
      if [[ "$DRY_RUN" -eq 0 ]]; then
        run_root ln -sfn "/usr/bin/gcc-${candidate}" /usr/bin/gcc
        run_root ln -sfn "/usr/bin/g++-${candidate}" /usr/bin/g++
        run_root ln -sfn "/usr/bin/gcc-${candidate}" /usr/bin/cc
        run_root ln -sfn "/usr/bin/g++-${candidate}" /usr/bin/c++
      fi
      return 0
    fi
  done
  die "C++20 requires GCC 11 or newer, and this distribution has no such package"
}

nvcc_version() {
  if ! command -v nvcc >/dev/null 2>&1; then
    return 1
  fi
  nvcc --version | sed -nE 's/.*release ([0-9]+(\.[0-9]+)?).*/\1/p' | head -n1
}

have_cuda_131() {
  local ver
  ver="$(nvcc_version || true)"
  [[ -n "$ver" ]] && version_ge "$ver" "13.1"
}

cuda_repo_id() {
  case "${OS_ID}:${OS_VERSION}" in
    ubuntu:22.04) echo "ubuntu2204" ;;
    ubuntu:24.04) echo "ubuntu2404" ;;
    debian:12) echo "debian12" ;;
    *) return 1 ;;
  esac
}

verify_sha256_file() {
  local file="$1"
  local expected_sha256="$2"
  local actual_sha256

  if [[ ! "$expected_sha256" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "[bootstrap-linux] Expected SHA-256 must be a 64-character hex digest" >&2
    return 1
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "+ verify SHA-256 of ${file} matches ${expected_sha256,,}"
    return 0
  fi
  if [[ ! -f "$file" ]]; then
    echo "[bootstrap-linux] File not found for SHA-256 verification: ${file}" >&2
    return 1
  fi
  if ! actual_sha256="$(sha256sum "$file" | awk '{print tolower($1)}')"; then
    echo "[bootstrap-linux] Failed to compute SHA-256 for ${file}" >&2
    return 1
  fi
  if [[ -z "$actual_sha256" || "$actual_sha256" != "${expected_sha256,,}" ]]; then
    echo "[bootstrap-linux] SHA-256 mismatch for ${file}: expected ${expected_sha256,,}, got ${actual_sha256}" >&2
    return 1
  fi
}

install_cuda_toolkit() {
  local repo_id tmp_dir tmp_deb
  repo_id="$(cuda_repo_id)" || die "CUDA auto-install is unsupported on ${PRETTY_NAME:-$OS_ID $OS_VERSION}"
  make_temp_dir "geocoin-cuda.XXXXXX"
  tmp_dir="$LAST_TEMP_DIR"
  tmp_deb="${tmp_dir}/cuda-keyring_1.1-1_all.deb"
  log "installing CUDA toolkit package ${CUDA_TOOLKIT_PACKAGE} from NVIDIA ${repo_id} repo"
  run curl -fsSL -o "$tmp_deb" "https://developer.download.nvidia.com/compute/cuda/repos/${repo_id}/x86_64/cuda-keyring_1.1-1_all.deb"
  if [[ -n "$CUDA_KEYRING_SHA256" ]]; then
    verify_sha256_file "$tmp_deb" "$CUDA_KEYRING_SHA256"
  fi
  run_root dpkg -i "$tmp_deb"
  run_root apt-get update
  run_root apt-get install -y "$CUDA_TOOLKIT_PACKAGE"
}

have_opencl_dev() {
  [[ -e /usr/include/CL/cl.h || -e /usr/include/CL/opencl.h ]] || return 1
  ldconfig -p 2>/dev/null | grep -q 'libOpenCL\.so'
}

prepare_rocm_gpg_keyring() {
  local input_key="$1"
  local output_gpg="$2"
  local expected_fpr="${3:-}"

  if [[ "$DRY_RUN" -eq 0 && -n "$output_gpg" ]]; then
    rm -f "$output_gpg"
  fi

  if [[ -n "$expected_fpr" ]]; then
    if [[ ! "$expected_fpr" =~ ^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$ ]]; then
      echo "[bootstrap-linux] ROCM_GPG_FINGERPRINT must be a 40- or 64-character hex GPG fingerprint" >&2
      return 1
    fi
    local expected_fpr_upper="${expected_fpr^^}"
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "+ verify ROCm GPG primary key fingerprint matches ${expected_fpr_upper} and export to ${output_gpg}"
      return 0
    fi
    if [[ ! -f "$input_key" ]]; then
      echo "[bootstrap-linux] ROCm GPG key file not found: ${input_key}" >&2
      return 1
    fi

    local tmp_gnupg gpg_listing primary_fprs_raw fpr
    local primary_fprs=()
    if ! make_temp_dir "geocoin-rocm-gnupg.XXXXXX"; then
      echo "[bootstrap-linux] Failed to create temporary GNUPG homedir" >&2
      return 1
    fi
    tmp_gnupg="$LAST_TEMP_DIR"
    if ! chmod 0700 "$tmp_gnupg"; then
      echo "[bootstrap-linux] Failed to set 0700 permissions on temporary GNUPG homedir" >&2
      cleanup_gnupg_homedir "$tmp_gnupg"
      return 1
    fi

    if ! gpg --homedir "$tmp_gnupg" --batch --quiet --import "$input_key"; then
      echo "[bootstrap-linux] Failed to import ROCm GPG key: ${input_key}" >&2
      cleanup_gnupg_homedir "$tmp_gnupg"
      return 1
    fi

    if ! gpg_listing="$(gpg --homedir "$tmp_gnupg" --batch --quiet --list-keys --with-colons --with-fingerprint)"; then
      echo "[bootstrap-linux] Failed to list imported ROCm GPG keys" >&2
      cleanup_gnupg_homedir "$tmp_gnupg"
      return 1
    fi

    if ! primary_fprs_raw="$(
      printf '%s\n' "$gpg_listing" | awk -F: '
        BEGIN { expect_pub_fpr = 0 }
        $1 == "pub" {
          if (expect_pub_fpr) exit 1
          expect_pub_fpr = 1
          next
        }
        $1 == "sub" || $1 == "sec" || $1 == "ssb" {
          if (expect_pub_fpr) exit 1
          expect_pub_fpr = 0
          next
        }
        $1 == "fpr" && expect_pub_fpr == 1 {
          if ($10 == "") exit 1
          print toupper($10)
          expect_pub_fpr = 0
        }
        END {
          if (expect_pub_fpr) exit 1
        }
      '
    )"; then
      echo "[bootstrap-linux] Failed to parse ROCm GPG primary key fingerprints" >&2
      cleanup_gnupg_homedir "$tmp_gnupg"
      return 1
    fi

    while IFS= read -r fpr; do
      if [[ -n "$fpr" ]]; then
        primary_fprs+=("$fpr")
      fi
    done <<< "$primary_fprs_raw"

    if [[ "${#primary_fprs[@]}" -eq 0 ]]; then
      echo "[bootstrap-linux] ROCm GPG key file contains no primary public keys: ${input_key}" >&2
      cleanup_gnupg_homedir "$tmp_gnupg"
      return 1
    fi
    if [[ "${#primary_fprs[@]}" -ne 1 ]]; then
      echo "[bootstrap-linux] ROCm GPG key bundle contains ${#primary_fprs[@]} primary public keys; expected 1 matching ${expected_fpr_upper}" >&2
      cleanup_gnupg_homedir "$tmp_gnupg"
      return 1
    fi
    if [[ "${primary_fprs[0]}" != "$expected_fpr_upper" ]]; then
      echo "[bootstrap-linux] ROCm GPG key fingerprint mismatch: expected ${expected_fpr_upper}, got ${primary_fprs[0]}" >&2
      cleanup_gnupg_homedir "$tmp_gnupg"
      return 1
    fi

    if ! gpg --homedir "$tmp_gnupg" --batch --yes --export --output "$output_gpg" "$expected_fpr_upper"; then
      echo "[bootstrap-linux] Failed to export verified ROCm GPG key ${expected_fpr_upper}" >&2
      if [[ -n "$output_gpg" ]]; then
        rm -f "$output_gpg"
      fi
      cleanup_gnupg_homedir "$tmp_gnupg"
      return 1
    fi

    cleanup_gnupg_homedir "$tmp_gnupg"

    if [[ ! -s "$output_gpg" ]]; then
      echo "[bootstrap-linux] Exported ROCm GPG keyring is empty: ${output_gpg}" >&2
      if [[ -n "$output_gpg" ]]; then
        rm -f "$output_gpg"
      fi
      return 1
    fi
    return 0
  fi

  if [[ "$DRY_RUN" -eq 0 && ! -f "$input_key" ]]; then
    echo "[bootstrap-linux] ROCm GPG key file not found: ${input_key}" >&2
    return 1
  fi
  if ! run gpg --batch --yes --dearmor --output "$output_gpg" "$input_key"; then
    if [[ "$DRY_RUN" -eq 0 && -n "$output_gpg" ]]; then
      rm -f "$output_gpg"
    fi
    echo "[bootstrap-linux] Failed to dearmor ROCm GPG key: ${input_key}" >&2
    return 1
  fi
  if [[ "$DRY_RUN" -eq 0 && ! -s "$output_gpg" ]]; then
    echo "[bootstrap-linux] ROCm GPG keyring dearmor produced an empty file: ${output_gpg}" >&2
    if [[ -n "$output_gpg" ]]; then
      rm -f "$output_gpg"
    fi
    return 1
  fi
}

install_rocm_hip_sdk() {
  if [[ "$OS_ID" != "ubuntu" ]]; then
    die "HIP is required but hipcc was not found. Debian auto-install is intentionally not attempted; install ROCm/HIP SDK first."
  fi
  if [[ "$OS_CODENAME" != "jammy" && "$OS_CODENAME" != "noble" ]]; then
    die "HIP is required but Ubuntu codename '$OS_CODENAME' is not supported by this bootstrap script."
  fi

  local tmp_dir tmp_key tmp_gpg tmp_list tmp_pin
  make_temp_dir "geocoin-rocm.XXXXXX"
  tmp_dir="$LAST_TEMP_DIR"
  tmp_key="${tmp_dir}/rocm.gpg.key"
  tmp_gpg="${tmp_dir}/rocm.gpg"
  tmp_list="${tmp_dir}/rocm.list"
  tmp_pin="${tmp_dir}/rocm-pin-600"

  log "installing ROCm HIP SDK ${ROCM_VERSION} for Ubuntu ${OS_CODENAME}"
  run_root mkdir --parents --mode=0755 /etc/apt/keyrings
  run curl -fsSL -o "$tmp_key" "https://repo.radeon.com/rocm/rocm.gpg.key"
  prepare_rocm_gpg_keyring "$tmp_key" "$tmp_gpg" "$ROCM_GPG_FINGERPRINT"
  run_root install -m 0644 "$tmp_gpg" /etc/apt/keyrings/rocm.gpg

  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "+ install -m 0644 ${tmp_list} /etc/apt/sources.list.d/rocm.list"
  else
    cat > "$tmp_list" <<EOF
deb [arch=amd64 signed-by=/etc/apt/keyrings/rocm.gpg] https://repo.radeon.com/rocm/apt/${ROCM_VERSION} ${OS_CODENAME} main
deb [arch=amd64 signed-by=/etc/apt/keyrings/rocm.gpg] https://repo.radeon.com/graphics/${ROCM_VERSION}/ubuntu ${OS_CODENAME} main
EOF
    run_root install -m 0644 "$tmp_list" /etc/apt/sources.list.d/rocm.list
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "+ install -m 0644 ${tmp_pin} /etc/apt/preferences.d/rocm-pin-600"
  else
    cat > "$tmp_pin" <<'EOF'
# Restrict elevated APT priority to ROCm/HIP/AMD GPU stack packages so
# repo.radeon.com cannot override unrelated Ubuntu system packages.
Package: rocm* hip* hsa* comgr* amd* roc* miopen* rccl* half* libamd* libhsa*
Pin: release o=repo.radeon.com
Pin-Priority: 600
EOF
    run_root install -m 0644 "$tmp_pin" /etc/apt/preferences.d/rocm-pin-600
  fi
  run_root apt-get update
  run_root apt-get install -y rocm-hip-sdk rocm-opencl-sdk
}

main() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --profile)
        PROFILE="${2:-}"
        shift 2
        ;;
      --require-backends)
        REQUIRE_BACKENDS="${2:-}"
        shift 2
        ;;
      --with-gui)
        WITH_GUI=1
        shift
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        echo "Unknown option: $1" >&2
        usage >&2
        exit 2
        ;;
    esac
  done

  if [[ "$PROFILE" != "dev" && "$PROFILE" != "release" ]]; then
    echo "--profile must be dev or release" >&2
    exit 2
  fi

  if [[ ! "$ROCM_VERSION" =~ ^[0-9]+(\.[0-9]+){1,2}$ ]]; then
    echo "ROCM_VERSION must match ^[0-9]+(\.[0-9]+){1,2}$: $ROCM_VERSION" >&2
    exit 2
  fi

  if [[ ! "$CUDA_TOOLKIT_PACKAGE" =~ ^[a-z0-9][a-z0-9+.-]+$ ]]; then
    echo "CUDA_TOOLKIT_PACKAGE must match ^[a-z0-9][a-z0-9+.-]+$: $CUDA_TOOLKIT_PACKAGE" >&2
    exit 2
  fi

  if [[ -n "$CUDA_KEYRING_SHA256" && ! "$CUDA_KEYRING_SHA256" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "CUDA_KEYRING_SHA256 must be a 64-character hex SHA-256 digest" >&2
    exit 2
  fi

  if [[ -n "$ROCM_GPG_FINGERPRINT" && ! "$ROCM_GPG_FINGERPRINT" =~ ^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$ ]]; then
    echo "ROCM_GPG_FINGERPRINT must be a 40- or 64-character hex GPG fingerprint" >&2
    exit 2
  fi

  if [[ -z "$REQUIRE_BACKENDS" && "$PROFILE" == "release" ]]; then
    REQUIRE_BACKENDS="cuda,hip,opencl"
  fi

  if [[ "$PROFILE" == "release" ]]; then
    WITH_GUI=1
  fi

  if [[ ! -r /etc/os-release ]]; then
    echo "/etc/os-release is required for distro detection" >&2
    exit 1
  fi

  # shellcheck disable=SC1091
  . /etc/os-release
  OS_ID="${ID:-}"
  OS_VERSION="${VERSION_ID:-}"
  OS_CODENAME="${VERSION_CODENAME:-${UBUNTU_CODENAME:-}}"

  if [[ "${EUID}" -eq 0 ]]; then
    SUDO=()
  else
    SUDO=(sudo)
  fi

  require_supported_distro
  log "detected ${PRETTY_NAME:-${OS_ID} ${OS_VERSION}}"
  run_root apt-get update
  run_root apt-get install -y "${common_packages[@]}"
  if [[ "$WITH_GUI" -eq 1 ]]; then
    log "installing Qt wallet and QR dependencies"
    run_root apt-get install -y "${gui_packages[@]}"
  fi
  if backend_required opencl; then
    log "installing OpenCL development headers and loader"
    run_root apt-get install -y "${opencl_packages[@]}"
  fi
  ensure_cxx20_compiler
  local script_source="${SCRIPT_SOURCE:-}"
  local rocksdb_script=""
  if [[ -n "$script_source" && -f "$script_source" ]]; then
    rocksdb_script="$(dirname "$script_source")/bootstrap-rocksdb.sh"
  elif [[ -f "./scripts/bootstrap-rocksdb.sh" ]]; then
    rocksdb_script="./scripts/bootstrap-rocksdb.sh"
  else
    die "bootstrap-rocksdb.sh requires running bootstrap-linux.sh from a file path"
  fi
  run bash "$rocksdb_script"

  if backend_required cuda; then
    if have_cuda_131; then
      log "CUDA toolkit $(nvcc_version) already satisfies >= 13.1"
    else
      install_cuda_toolkit
      if [[ "$DRY_RUN" -eq 0 ]] && ! have_cuda_131; then
        die "CUDA toolkit >= 13.1 is still not available after installation"
      fi
    fi
  fi

  if backend_required hip; then
    if command -v hipcc >/dev/null 2>&1; then
      log "HIP compiler already available: $(command -v hipcc)"
    else
      install_rocm_hip_sdk
      if [[ "$DRY_RUN" -eq 0 ]] && ! command -v hipcc >/dev/null 2>&1; then
        die "hipcc is still not available after ROCm HIP SDK installation"
      fi
    fi
  fi

  if backend_required opencl; then
    if [[ "$DRY_RUN" -eq 0 ]] && ! have_opencl_dev; then
      die "OpenCL headers/loader were installed but libOpenCL.so was not found by ldconfig"
    fi
    log "OpenCL development headers/loader are present or scheduled for installation"
  fi

  log "done"
}

if [[ -z "${BASH_SOURCE[0]:-}" || "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
