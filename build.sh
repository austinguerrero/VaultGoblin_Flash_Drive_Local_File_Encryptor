#!/bin/sh
# Build VaultGoblin for macOS (universal), Windows and Linux into dist/.
set -e
cd "$(dirname "$0")"
mkdir -p dist
export CGO_ENABLED=0
FLAGS="-trimpath -ldflags=-s -w"

echo "Windows..."
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "dist/VaultGoblin (Windows).exe" .

echo "Linux..."
GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "dist/VaultGoblin (Linux)" .

echo "macOS..."
GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/_arm64 .
GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/_amd64 .
if command -v lipo >/dev/null 2>&1; then
  lipo -create dist/_arm64 dist/_amd64 -output "dist/VaultGoblin (Mac)"
  rm -f dist/_arm64 dist/_amd64
else
  echo "  (lipo not found; leaving separate dist/_arm64 and dist/_amd64 — run this on a Mac for a universal binary)"
fi
echo "Done. See dist/"
