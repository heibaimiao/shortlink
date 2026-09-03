#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_NAME="${APP_NAME:-shortlink-gateway}"
GOOS_TARGET="${GOOS_TARGET:-linux}"
GOARCH_TARGET="${GOARCH_TARGET:-amd64}"
VERSION="${VERSION:-$(git -C "${ROOT_DIR}" rev-parse --short HEAD 2>/dev/null || date +%Y%m%d%H%M%S)}"
BUILT_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
LDFLAGS="-s -w -X shortlink/internal/version.Commit=${VERSION} -X shortlink/internal/version.BuiltAt=${BUILT_AT}"

BUILD_DIR="${ROOT_DIR}/dist"
PACKAGE_NAME="${APP_NAME}-${GOOS_TARGET}-${GOARCH_TARGET}-${VERSION}"
PACKAGE_DIR="${BUILD_DIR}/${PACKAGE_NAME}"
ARCHIVE_PATH="${BUILD_DIR}/${PACKAGE_NAME}.tar.gz"

echo "Packaging ${APP_NAME} for ${GOOS_TARGET}/${GOARCH_TARGET}"
echo "Output: ${ARCHIVE_PATH}"
echo "Build: commit=${VERSION} built_at=${BUILT_AT}"

rm -rf "${PACKAGE_DIR}" "${ARCHIVE_PATH}"
mkdir -p "${PACKAGE_DIR}/bin"
mkdir -p "${PACKAGE_DIR}/configs"
mkdir -p "${PACKAGE_DIR}/logs"

if ! CGO_ENABLED=0 GOOS="${GOOS_TARGET}" GOARCH="${GOARCH_TARGET}" \
	go build -trimpath -ldflags="${LDFLAGS}" -o "${PACKAGE_DIR}/bin/${APP_NAME}" ./cmd/shortlink; then
	cat >&2 <<EOF

Go build failed.
Please make sure the local Go installation supports cross-compiling to ${GOOS_TARGET}/${GOARCH_TARGET}.
You can also set another target, for example:
  GOARCH_TARGET=arm64 ./scripts/package-linux.sh

EOF
	exit 1
fi

cp "${ROOT_DIR}/configs/config.yaml" "${PACKAGE_DIR}/configs/config.yaml"
cp "${ROOT_DIR}/configs/COUNTER_Robots_list.txt" "${PACKAGE_DIR}/configs/COUNTER_Robots_list.txt"

# Strip macOS metadata so the archive stays clean on Linux extractors.
if command -v xattr >/dev/null 2>&1; then
	xattr -cr "${PACKAGE_DIR}" || true
fi
find "${PACKAGE_DIR}" \( -name '.DS_Store' -o -name '._*' \) -delete

cat > "${PACKAGE_DIR}/start.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export SHORTLINK_CONFIG="${SHORTLINK_CONFIG:-${APP_DIR}/configs/config.yaml}"
export SHORTLINK_ROBOTS_BLACKLIST="${SHORTLINK_ROBOTS_BLACKLIST:-${APP_DIR}/configs/COUNTER_Robots_list.txt}"
export SHORTLINK_LOG_DIR="${SHORTLINK_LOG_DIR:-${APP_DIR}/logs}"

if [ -d "${APP_DIR}/web/admin" ] && [ -z "${SHORTLINK_ADMIN_DIR:-}" ]; then
	export SHORTLINK_ADMIN_DIR="${APP_DIR}/web/admin"
fi

exec "${APP_DIR}/bin/shortlink-gateway"
EOF

cat > "${PACKAGE_DIR}/README.deploy.txt" <<EOF
ShortLink Gateway Linux deployment package

Run:
  tar -xzf ${PACKAGE_NAME}.tar.gz
  cd ${PACKAGE_NAME}
  ./start.sh

Before starting, edit configs/config.yaml or override with environment variables:
  SHORTLINK_SERVER_ADDR=":8080"
  REDIS_ADDR="127.0.0.1:6379"
  REDIS_PASSWORD=""
  REDIS_DB="0"
  SHORTLINK_API_KEY="<your-api-key>"
  SHORTLINK_API_SECRET="<your-api-secret>"

Redis must be reachable before the service starts.
Use your own API key and API secret in production.

This package does not include web/admin static files. To enable the admin page,
deploy those files separately and set SHORTLINK_ADMIN_DIR to that directory.
EOF

chmod +x "${PACKAGE_DIR}/start.sh" "${PACKAGE_DIR}/bin/${APP_NAME}"

(
	cd "${BUILD_DIR}"
	COPYFILE_DISABLE=1 tar --no-xattrs --disable-copyfile -czf "${ARCHIVE_PATH}" "${PACKAGE_NAME}"
)

echo "Done: ${ARCHIVE_PATH}"
