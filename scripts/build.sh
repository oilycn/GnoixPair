#!/bin/bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

echo "🧪 检查格式并运行单元测试..."
unformatted="$(gofmt -l .)"
if [ -n "$unformatted" ]; then
  echo "以下文件未通过 gofmt："
  echo "$unformatted"
  exit 1
fi
go vet ./...
go test -v ./...

DIST_DIR="$ROOT_DIR/dist"
rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"

echo "🔨 编译 macOS arm64..."
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags "-s -w" -o "$DIST_DIR/GnoixPair-darwin-arm64" .

echo "🔨 编译 macOS amd64..."
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -ldflags "-s -w" -o "$DIST_DIR/GnoixPair-darwin-amd64" .

if command -v lipo >/dev/null 2>&1; then
  echo "🔗 合并 macOS Universal 二进制..."
  lipo -create -output "$DIST_DIR/GnoixPair-darwin-universal" \
    "$DIST_DIR/GnoixPair-darwin-arm64" \
    "$DIST_DIR/GnoixPair-darwin-amd64"
fi

echo "🔨 编译 Windows amd64..."
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags "-s -w" -o "$DIST_DIR/GnoixPair-windows-amd64.exe" .

echo "🔑 生成 SHA256SUMS.txt..."
(cd "$DIST_DIR" && shasum -a 256 GnoixPair-* > SHA256SUMS.txt)

echo "✅ 构建完成："
ls -lh "$DIST_DIR"
echo "🔑 SHA-256："
cat "$DIST_DIR/SHA256SUMS.txt"
