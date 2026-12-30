#!/usr/bin/env bash
# Build GnoixPair Android APK without Gradle: javac + d8 + aapt2 + apksigner.
set -euo pipefail
cd "$(dirname "$0")"

TOOLS="${TOOLS:-$HOME/workspace/tools}"
if [ -z "${JAVA_HOME:-}" ]; then
  if [ -d "$TOOLS/jdk17" ]; then
    export JAVA_HOME="$TOOLS/jdk17"
  elif command -v javac >/dev/null 2>&1; then
    export JAVA_HOME="$(cd "$(dirname "$(command -v javac)")/.." && pwd)"
  fi
fi
export PATH="${JAVA_HOME:+$JAVA_HOME/bin:}$PATH"

if [ -n "${ANDROID_SDK_ROOT:-}" ]; then
  SDK="$ANDROID_SDK_ROOT"
elif [ -d "$HOME/Library/Android/sdk" ]; then
  SDK="$HOME/Library/Android/sdk"
else
  SDK="$TOOLS/android-sdk"
fi

if [ -d "$SDK/build-tools/34.0.0" ]; then
  BUILD_TOOLS="$SDK/build-tools/34.0.0"
else
  BUILD_TOOLS="$(find "$SDK/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
fi

if [ -f "$SDK/platforms/android-34/android.jar" ]; then
  ANDROID_JAR="$SDK/platforms/android-34/android.jar"
else
  ANDROID_JAR="$(find "$SDK/platforms" -mindepth 2 -maxdepth 2 -name android.jar | sort -V | tail -n 1)"
fi

VERSION_NAME="${VERSION_NAME:-1.0.10}"
VERSION_CODE="${VERSION_CODE:-10}"

echo "Using JAVA_HOME=${JAVA_HOME:-<unset>}"
echo "Using BUILD_TOOLS=$BUILD_TOOLS"
echo "Using ANDROID_JAR=$ANDROID_JAR"

rm -rf build/classes build/dex
mkdir -p build/classes build/dex libs

# ZXing core (Apache-2.0) for QR codes
if [ ! -f libs/zxing-core.jar ]; then
  echo "Downloading ZXing core..."
  curl -fsSL -o libs/zxing-core.jar \
    https://repo1.maven.org/maven2/com/google/zxing/core/3.5.3/core-3.5.3.jar
fi

echo "Compiling Java sources..."
find app/src/main/java -name '*.java' > build/sources.txt
"$JAVA_HOME/bin/javac" -encoding UTF-8 --release 8 \
  -cp "$ANDROID_JAR:libs/zxing-core.jar" \
  -d build/classes @build/sources.txt

echo "Dexing..."
"$BUILD_TOOLS/d8" --lib "$ANDROID_JAR" --min-api 26 \
  --output build/dex $(find build/classes -name '*.class') libs/zxing-core.jar

echo "Compiling resources..."
"$BUILD_TOOLS/aapt2" compile --dir app/src/main/res -o build/res.zip
"$BUILD_TOOLS/aapt2" link -o build/unsigned.apk \
  -I "$ANDROID_JAR" \
  --manifest app/src/main/AndroidManifest.xml \
  --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" \
  --min-sdk-version 26 --target-sdk-version 34 \
  build/res.zip

echo "Adding classes*.dex..."
(cd build/dex && zip -q ../unsigned.apk classes*.dex)

echo "Aligning and signing..."
"$BUILD_TOOLS/zipalign" -f 4 build/unsigned.apk build/aligned.apk
if [ ! -f build/debug.keystore ]; then
  "$JAVA_HOME/bin/keytool" -genkeypair -keystore build/debug.keystore \
    -storepass android -keypass android -alias gnoixpair \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=GnoixPair, O=Oily, C=CN" >/dev/null
fi
mkdir -p dist
OUT="dist/GnoixPair-android-$VERSION_NAME.apk"
"$BUILD_TOOLS/apksigner" sign --ks build/debug.keystore \
  --ks-pass pass:android --key-pass pass:android \
  --out "$OUT" build/aligned.apk
"$BUILD_TOOLS/apksigner" verify --verbose "$OUT" | head -5
ls -la "$OUT"
echo "APK: $OUT"
