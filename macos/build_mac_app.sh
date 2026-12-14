#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SOURCES_DIR="${SCRIPT_DIR}/Sources"
BUILD_DIR="${SCRIPT_DIR}/build"
APP_NAME="Claude Env Guard.app"
BUNDLE_DIR="${BUILD_DIR}/${APP_NAME}"
INSTALL_DIR="${HOME}/Applications/${APP_NAME}"
SDK_PATH="/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk"

VERSION="1.0.0"
BUILD_NUM="1"
UNIVERSAL=0
DO_INSTALL=1
DO_ZIP=0

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      VERSION="${2#v}"
      shift 2
      ;;
    --build)
      BUILD_NUM="$2"
      shift 2
      ;;
    --universal)
      UNIVERSAL=1
      shift
      ;;
    --no-install)
      DO_INSTALL=0
      shift
      ;;
    --zip)
      DO_ZIP=1
      shift
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [ ! -x /usr/bin/swiftc ]; then
  echo "ERROR: /usr/bin/swiftc not found." >&2
  exit 1
fi
if [ ! -d "${SDK_PATH}" ]; then
  echo "ERROR: macOS SDK not found at ${SDK_PATH}." >&2
  exit 1
fi

rm -rf "${BUNDLE_DIR}"
mkdir -p "${BUNDLE_DIR}/Contents/MacOS" "${BUNDLE_DIR}/Contents/Resources"

# 1. Generate 1024x1024 shield icon via native Swift CoreGraphics/AppKit -> .icns
ICON_TMP="$(mktemp -d "${BUILD_DIR}/icon-gen.XXXXXX")"
trap 'rm -rf "${ICON_TMP}"' EXIT
BASE_PNG="${ICON_TMP}/icon_1024.png"
ICONSET_DIR="${ICON_TMP}/AppIcon.iconset"
mkdir -p "${ICONSET_DIR}"

/usr/bin/swift - "${BASE_PNG}" <<'SWIFT'
import AppKit
import CoreGraphics
import Foundation

let outPath = CommandLine.arguments[1]
let size = 1024
let colorSpace = CGColorSpaceCreateDeviceRGB()
guard let ctx = CGContext(
    data: nil,
    width: size,
    height: size,
    bitsPerComponent: 8,
    bytesPerRow: size * 4,
    space: colorSpace,
    bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
) else {
    fatalError("Failed to create CGContext")
}

let rect = CGRect(x: 0, y: 0, width: size, height: size)
let bgPath = CGPath(roundedRect: rect.insetBy(dx: 48, dy: 48), cornerWidth: 210, cornerHeight: 210, transform: nil)
ctx.saveGState()
ctx.addPath(bgPath)
ctx.clip()

let bgColors = [
    CGColor(red: 0x0D / 255.0, green: 0x1B / 255.0, blue: 0x2A / 255.0, alpha: 1.0),
    CGColor(red: 0x16 / 255.0, green: 0x2B / 255.0, blue: 0x45 / 255.0, alpha: 1.0),
] as CFArray
if let bgGrad = CGGradient(colorsSpace: colorSpace, colors: bgColors, locations: [0.0, 1.0]) {
    ctx.drawLinearGradient(bgGrad, start: CGPoint(x: 0, y: 0), end: CGPoint(x: size, y: size), options: [])
}
ctx.restoreGState()

ctx.saveGState()
ctx.addPath(bgPath)
ctx.setStrokeColor(CGColor(red: 0x3B / 255.0, green: 0x82 / 255.0, blue: 0xF6 / 255.0, alpha: 0.45))
ctx.setLineWidth(12)
ctx.strokePath()
ctx.restoreGState()

let shield = CGMutablePath()
shield.move(to: CGPoint(x: 512, y: 828))
shield.addLine(to: CGPoint(x: 756, y: 736))
shield.addLine(to: CGPoint(x: 744, y: 470))
shield.addCurve(to: CGPoint(x: 512, y: 196), control1: CGPoint(x: 730, y: 318), control2: CGPoint(x: 620, y: 235))
shield.addCurve(to: CGPoint(x: 280, y: 470), control1: CGPoint(x: 404, y: 235), control2: CGPoint(x: 294, y: 318))
shield.addLine(to: CGPoint(x: 268, y: 736))
shield.closeSubpath()

ctx.saveGState()
ctx.addPath(shield)
ctx.clip()
let shieldColors = [
    CGColor(red: 0x25 / 255.0, green: 0x63 / 255.0, blue: 0xEB / 255.0, alpha: 1.0),
    CGColor(red: 0x10 / 255.0, green: 0xB9 / 255.0, blue: 0x81 / 255.0, alpha: 1.0),
] as CFArray
if let shieldGrad = CGGradient(colorsSpace: colorSpace, colors: shieldColors, locations: [0.0, 1.0]) {
    ctx.drawLinearGradient(shieldGrad, start: CGPoint(x: 268, y: 828), end: CGPoint(x: 756, y: 196), options: [])
}
ctx.restoreGState()

ctx.saveGState()
ctx.addPath(shield)
ctx.setStrokeColor(CGColor(red: 0xE2 / 255.0, green: 0xF1 / 255.0, blue: 0xFF / 255.0, alpha: 0.75))
ctx.setLineWidth(16)
ctx.setLineJoin(.round)
ctx.strokePath()
ctx.restoreGState()

let check = CGMutablePath()
check.move(to: CGPoint(x: 392, y: 506))
check.addLine(to: CGPoint(x: 480, y: 416))
check.addLine(to: CGPoint(x: 644, y: 604))

ctx.saveGState()
ctx.addPath(check)
ctx.setStrokeColor(CGColor(red: 1.0, green: 1.0, blue: 1.0, alpha: 0.96))
ctx.setLineWidth(54)
ctx.setLineCap(.round)
ctx.setLineJoin(.round)
ctx.strokePath()
ctx.restoreGState()

guard let cgImg = ctx.makeImage() else { fatalError("Failed to make CGImage") }
let rep = NSBitmapImageRep(cgImage: cgImg)
guard let pngData = rep.representation(using: .png, properties: [:]) else { fatalError("Failed to encode PNG") }
try pngData.write(to: URL(fileURLWithPath: outPath))
SWIFT

for sz in 16 32 128 256 512; do
  sips -z "${sz}" "${sz}" "${BASE_PNG}" --out "${ICONSET_DIR}/icon_${sz}x${sz}.png" >/dev/null
  sz2=$((sz * 2))
  sips -z "${sz2}" "${sz2}" "${BASE_PNG}" --out "${ICONSET_DIR}/icon_${sz}x${sz}@2x.png" >/dev/null
done
iconutil -c icns "${ICONSET_DIR}" -o "${BUNDLE_DIR}/Contents/Resources/AppIcon.icns"

# 2. Write Info.plist
cat > "${BUNDLE_DIR}/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>zh_CN</string>
    <key>CFBundleDisplayName</key>
    <string>Claude Env Guard</string>
    <key>CFBundleExecutable</key>
    <string>ClaudeEnvGuard</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>io.github.qisterxie.claudeenvguard.mac</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Claude Env Guard</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${BUILD_NUM}</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST

# 3. Compile Swift sources
compile_arch() {
  local target_arch="$1"
  local out_bin="$2"
  /usr/bin/swiftc \
    -O \
    -parse-as-library \
    -sdk "${SDK_PATH}" \
    -target "${target_arch}-apple-macosx14.0" \
    -framework SwiftUI \
    -framework AppKit \
    -framework Foundation \
    -framework CryptoKit \
    "${SOURCES_DIR}/Models.swift" \
    "${SOURCES_DIR}/StunClient.swift" \
    "${SOURCES_DIR}/EnvChecker.swift" \
    "${SOURCES_DIR}/AppUpdater.swift" \
    "${SOURCES_DIR}/AppMain.swift" \
    -o "${out_bin}"
}

BIN_PATH="${BUNDLE_DIR}/Contents/MacOS/ClaudeEnvGuard"
HOST_ARCH="$(uname -m)"

if [ "${UNIVERSAL}" -eq 1 ]; then
  ARM_BIN="${ICON_TMP}/ClaudeEnvGuard-arm64"
  X86_BIN="${ICON_TMP}/ClaudeEnvGuard-x86_64"
  if compile_arch "arm64" "${ARM_BIN}" && compile_arch "x86_64" "${X86_BIN}"; then
    /usr/bin/lipo -create "${ARM_BIN}" "${X86_BIN}" -output "${BIN_PATH}"
    echo "Built universal binary (arm64 + x86_64)."
  else
    echo "WARN: Universal compile failed for one arch; falling back to ${HOST_ARCH}." >&2
    compile_arch "${HOST_ARCH}" "${BIN_PATH}"
  fi
else
  compile_arch "${HOST_ARCH}" "${BIN_PATH}"
fi

# 4. Ad-hoc codesign & verify
/usr/bin/codesign --force --deep --sign - "${BUNDLE_DIR}"
/usr/bin/codesign --verify --deep --strict "${BUNDLE_DIR}"

if [ "${DO_INSTALL}" -eq 1 ]; then
  mkdir -p "${HOME}/Applications"
  /usr/bin/ditto "${BUNDLE_DIR}" "${INSTALL_DIR}"
  /usr/bin/codesign --force --deep --sign - "${INSTALL_DIR}"
  /usr/bin/codesign --verify --deep --strict "${INSTALL_DIR}"
  echo "Installed: ${INSTALL_DIR}"
fi

if [ "${DO_ZIP}" -eq 1 ]; then
  ZIP_NAME="ClaudeEnvGuard-macos-v${VERSION}.zip"
  ZIP_PATH="${BUILD_DIR}/${ZIP_NAME}"
  rm -f "${ZIP_PATH}" "${ZIP_PATH}.sha256"
  /usr/bin/ditto -c -k --sequesterRsrc --keepParent "${BUNDLE_DIR}" "${ZIP_PATH}"
  (cd "${BUILD_DIR}" && /usr/bin/shasum -a 256 "${ZIP_NAME}" > "${ZIP_NAME}.sha256")
  echo "Packaged: ${ZIP_PATH}"
fi
