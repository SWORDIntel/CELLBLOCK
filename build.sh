#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SDK="${ANDROID_HOME:-${HOME}/Android/Sdk}"
BUILD_TOOLS="$(ls -d "${SDK}"/build-tools/* | sort -V | tail -n1)"
PLATFORM="$(ls -d "${SDK}"/platforms/android-* | sort -V | tail -n1)"
ANDROID_JAR="${PLATFORM}/android.jar"

BUILD_DIR="${ROOT}/build"
OUT_APK="${ROOT}/corrlinks-guard.apk"
KEYSTORE="${ROOT}/guard-release.jks"

rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}/classes" "${BUILD_DIR}/dex"

echo "[*] Using build-tools: ${BUILD_TOOLS}"
echo "[*] Using platform:    ${PLATFORM}"

mapfile -t JAVA_FILES < <(find "${ROOT}/src" -type f -name '*.java' | sort)
javac --release 11 \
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

if [[ ! -f "${KEYSTORE}" ]]; then
  keytool -genkeypair -v \
    -keystore "${KEYSTORE}" \
    -storepass corrlinksguard \
    -keypass corrlinksguard \
    -alias guard \
    -keyalg RSA \
    -keysize 2048 \
    -validity 10000 \
    -dname "CN=CorrLinksGuard,OU=Local,O=Local,L=Local,S=Local,C=US" >/dev/null 2>&1
fi

"${BUILD_TOOLS}/apksigner" sign \
  --ks "${KEYSTORE}" \
  --ks-key-alias guard \
  --ks-pass pass:corrlinksguard \
  --key-pass pass:corrlinksguard \
  "${OUT_APK}"

"${BUILD_TOOLS}/apksigner" verify --verbose "${OUT_APK}"
echo "[✓] Built signed APK: ${OUT_APK}"
