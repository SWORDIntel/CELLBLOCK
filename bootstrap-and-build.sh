#!/usr/bin/env bash
# Zero-trust one-command bootstrap & build for CorrLinks Guard.
# Automatically locates or downloads the official Android SDK CLI tools into ./.android-sdk,
# compiles the 5 Java source files with javac + d8, signs with your own local key, and verifies.
#
# Usage:
#   ./bootstrap-and-build.sh            # bootstrap SDK (if needed) + build signed APK
#   ./bootstrap-and-build.sh --install  # also run: adb install -r corrlinks-guard.apk
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DO_INSTALL=0
for arg in "$@"; do
  case "$arg" in
    --install) DO_INSTALL=1 ;;
    -h|--help)
      echo "Usage: $0 [--install]"
      echo "  Bootstraps Android SDK build-tools/platform if missing, then builds & signs corrlinks-guard.apk."
      echo "  --install   Install the freshly built APK via adb after building."
      exit 0
      ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

need_cmd() {
  command -v "$1" >/dev/null 2>&1
}

# 1. Verify JDK 11+ and basic archive tools
MISSING=()
for tool in javac keytool zip unzip curl; do
  need_cmd "$tool" || MISSING+=("$tool")
done

if (( ${#MISSING[@]} > 0 )); then
  echo "[!] Missing required host tools: ${MISSING[*]}" >&2
  echo "    Install them first:" >&2
  echo "      Debian/Ubuntu: sudo apt update && sudo apt install -y openjdk-17-jdk-headless curl unzip zip" >&2
  echo "      Fedora/RHEL:   sudo dnf install -y java-17-openjdk-devel curl unzip zip" >&2
  echo "      Arch:          sudo pacman -S jdk17-openjdk curl unzip zip" >&2
  echo "      macOS:         brew install openjdk@17" >&2
  exit 1
fi

# 2. Locate an existing Android SDK with both build-tools and platforms
find_existing_sdk() {
  local cands=(
    "${ANDROID_HOME:-}"
    "${ANDROID_SDK_ROOT:-}"
    "${ROOT}/.android-sdk"
    "${HOME}/Android/Sdk"
    "${HOME}/Library/Android/sdk"
    "/opt/android-sdk"
  )
  for d in "${cands[@]}"; do
    [[ -n "$d" && -d "$d/build-tools" && -d "$d/platforms" ]] || continue
    if ls -d "$d"/build-tools/* >/dev/null 2>&1 && ls -d "$d"/platforms/android-* >/dev/null 2>&1; then
      echo "$d"
      return 0
    fi
  done
  return 1
}

SDK_DIR=""
if SDK_DIR="$(find_existing_sdk)"; then
  echo "[*] Found existing Android SDK: ${SDK_DIR}"
else
  SDK_DIR="${ROOT}/.android-sdk"
  echo "[*] No complete Android SDK found. Bootstrapping official Google cmdline-tools into ${SDK_DIR}..."
  mkdir -p "${SDK_DIR}/cmdline-tools"

  OS="$(uname -s)"
  case "${OS}" in
    Linux)  ZIP_URL="https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip" ;;
    Darwin) ZIP_URL="https://dl.google.com/android/repository/commandlinetools-mac-11076708_latest.zip" ;;
    *) echo "[!] Unsupported OS: ${OS}" >&2; exit 1 ;;
  esac

  TMP_ZIP="${SDK_DIR}/cmdline-tools.zip"
  curl -fL --progress-bar "${ZIP_URL}" -o "${TMP_ZIP}"
  rm -rf "${SDK_DIR}/cmdline-tools/latest" "${SDK_DIR}/cmdline-tools/cmdline-tools"
  unzip -q "${TMP_ZIP}" -d "${SDK_DIR}/cmdline-tools"
  mv "${SDK_DIR}/cmdline-tools/cmdline-tools" "${SDK_DIR}/cmdline-tools/latest"
  rm -f "${TMP_ZIP}"

  SDKMGR="${SDK_DIR}/cmdline-tools/latest/bin/sdkmanager"
  yes | "${SDKMGR}" --sdk_root="${SDK_DIR}" --licenses >/dev/null 2>&1 || true
  "${SDKMGR}" --sdk_root="${SDK_DIR}" "build-tools;35.0.0" "platforms;android-35"
  echo "[✓] Bootstrapped Android SDK in ${SDK_DIR}"
fi

# 3. Run the deterministic build & sign script
export ANDROID_HOME="${SDK_DIR}"
"${ROOT}/build.sh"

# 4. Optional ADB install
if [[ "${DO_INSTALL}" -eq 1 ]]; then
  if ! need_cmd adb; then
    echo "[!] adb not found in PATH; install android-tools-adb or platform-tools." >&2
    exit 1
  fi
  echo "[*] Installing ${ROOT}/corrlinks-guard.apk via adb..."
  adb install -r "${ROOT}/corrlinks-guard.apk"
fi
