#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-${HOME}/Android/Sdk}}"
BUILD_TOOLS="$(ls -d "${SDK}"/build-tools/* | sort -V | tail -n1)"
PLATFORM="$(ls -d "${SDK}"/platforms/android-* | sort -V | tail -n1)"
ANDROID_JAR="${PLATFORM}/android.jar"

BUILD_DIR="${ROOT}/build"
OUT_APK="${OUT_APK:-${ROOT}/corrlinks-guard.apk}"

TMP_KS=""
cleanup() {
  [[ -n "${TMP_KS}" && -f "${TMP_KS}" ]] && rm -f "${TMP_KS}" || true
}
trap cleanup EXIT

rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}/classes" "${BUILD_DIR}/dex"

echo "[*] Using build-tools: ${BUILD_TOOLS}"
echo "[*] Using platform:    ${PLATFORM}"

mapfile -t JAVA_FILES < <(find "${ROOT}/src" -type f -name '*.java' | sort)
javac --release 11 \
  -Xlint:all \
  -classpath "${ANDROID_JAR}" \
  -d "${BUILD_DIR}/classes" \
  "${JAVA_FILES[@]}"

mapfile -t CLASS_FILES < <(find "${BUILD_DIR}/classes" -type f -name '*.class' | sort)
"${BUILD_TOOLS}/d8" \
  --min-api 28 \
  --lib "${ANDROID_JAR}" \
  --output "${BUILD_DIR}/dex" \
  "${CLASS_FILES[@]}"

"${BUILD_TOOLS}/aapt2" link \
  -I "${ANDROID_JAR}" \
  --manifest "${ROOT}/AndroidManifest.xml" \
  -o "${BUILD_DIR}/unaligned.apk"

(cd "${BUILD_DIR}/dex" && zip -q -u "${BUILD_DIR}/unaligned.apk" classes.dex)

"${BUILD_TOOLS}/zipalign" -f -p 4 "${BUILD_DIR}/unaligned.apk" "${OUT_APK}"

# Signing key resolution order:
#   1. CI / explicit KEYSTORE_BASE64 env var
#   2. Explicit KEYSTORE_PATH env var
#   3. Local DIY fallback (guard-release.jks, auto-generated if missing)
KS_PATH="${KEYSTORE_PATH:-}"
KS_PASS="${KEYSTORE_PASSWORD:-}"
KS_ALIAS="${KEYSTORE_ALIAS:-}"
K_PASS="${KEY_PASSWORD:-}"

if [[ -n "${KEYSTORE_BASE64:-}" ]]; then
  TMP_KS="$(mktemp)"
  chmod 600 "${TMP_KS}"
  printf '%s' "${KEYSTORE_BASE64}" | base64 -d > "${TMP_KS}"
  KS_PATH="${TMP_KS}"
  KS_ALIAS="${KS_ALIAS:-swordintel}"
  K_PASS="${K_PASS:-${KS_PASS}}"
  echo "[*] Signing with injected CI keystore (alias=${KS_ALIAS})"
elif [[ -n "${KS_PATH}" && -f "${KS_PATH}" ]]; then
  KS_ALIAS="${KS_ALIAS:-swordintel}"
  K_PASS="${K_PASS:-${KS_PASS}}"
  echo "[*] Signing with keystore: ${KS_PATH} (alias=${KS_ALIAS})"
else
  KS_PATH="${ROOT}/guard-release.jks"
  KS_PASS="corrlinksguard"
  KS_ALIAS="guard"
  K_PASS="corrlinksguard"
  if [[ ! -f "${KS_PATH}" ]]; then
    echo "[*] Generating local DIY RSA-2048 signing key: ${KS_PATH}"
    keytool -genkeypair -v \
      -keystore "${KS_PATH}" \
      -storepass "${KS_PASS}" \
      -keypass "${K_PASS}" \
      -alias "${KS_ALIAS}" \
      -keyalg RSA \
      -keysize 2048 \
      -validity 10000 \
      -dname "CN=CorrLinksGuard-DIY,OU=LocalBuild,O=DIY,C=US" >/dev/null 2>&1
  fi
fi

"${BUILD_TOOLS}/apksigner" sign \
  --v2-signing-enabled true \
  --v3-signing-enabled true \
  --ks "${KS_PATH}" \
  --ks-key-alias "${KS_ALIAS}" \
  --ks-pass "pass:${KS_PASS}" \
  --key-pass "pass:${K_PASS}" \
  "${OUT_APK}"

"${BUILD_TOOLS}/apksigner" verify --verbose --print-certs "${OUT_APK}"
echo "[✓] Built & verified signed APK: ${OUT_APK}"
