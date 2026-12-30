#!/bin/sh
set -eu

export GOTOOLCHAIN=local
export GOFLAGS="-buildvcs=false"
BUILD_ROOT="$(mktemp -d /tmp/oposite-go-builds.XXXXXX)"
trap 'rm -rf "$BUILD_ROOT"' EXIT

upgrade_go_dependencies() {
  go mod edit \
    -require=github.com/antchfx/xmlquery@v1.4.4 \
    -require=github.com/antchfx/xpath@v1.3.6 \
    -require=github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream@v1.7.8 \
    -require=github.com/aws/aws-sdk-go-v2/service/s3@v1.97.3 \
    -require=github.com/getkin/kin-openapi@v0.149.0 \
    -require=github.com/mholt/archives@v0.1.5 \
    -require=github.com/go-chi/chi/v5@v5.4.0 \
    -require=github.com/go-git/go-git/v5@v5.19.4 \
    -require=github.com/go-jose/go-jose/v4@v4.1.6 \
    -require=github.com/golang/glog@v1.2.5 \
    -require=github.com/jackc/pgx/v5@v5.11.0 \
    -require=github.com/klauspost/compress@v1.20.3 \
    -require=github.com/nwaples/rardecode/v2@v2.2.0 \
    -require=github.com/sirupsen/logrus@v1.9.3 \
    -require=github.com/ulikunitz/xz@v0.5.15 \
    -require=github.com/andybalholm/brotli@v1.2.7 \
    -require=github.com/valyala/fasthttp@v1.34.0 \
    -require=gopkg.in/yaml.v3@v3.0.1 \
    -require=go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc@v1.48.0 \
    -require=go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp@v1.48.0 \
    -require=go.opentelemetry.io/otel/exporters/otlp/otlptrace@v1.48.0 \
    -require=go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc@v1.48.0 \
    -require=go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp@v1.48.0 \
    -require=go.opentelemetry.io/otel/trace@v1.48.0 \
    -require=golang.org/x/crypto@v0.62.0 \
    -require=golang.org/x/mod@v0.42.0 \
    -require=golang.org/x/net@v0.65.0 \
    -require=golang.org/x/sys@v0.51.0 \
    -require=golang.org/x/text@v0.45.0 \
    -require=google.golang.org/grpc@v1.85.0 \
    -require=google.golang.org/protobuf@v1.36.12 \
    -require=software.sslmate.com/src/go-pkcs12@v0.7.2
  go mod tidy
}

build_go_tool() {
  repository="$1"
  version="$2"
  package="$3"
  binary="$4"
  source_dir="$BUILD_ROOT/$binary"

  echo "Building $binary from $repository@$version"
  git clone --quiet --depth 1 --branch "$version" "https://github.com/$repository.git" "$source_dir"
  cd "$source_dir"
  test -f go.mod
  upgrade_go_dependencies
  go build -trimpath -ldflags="-s -w" -o "/usr/local/bin/$binary" "$package"
  test -x "/usr/local/bin/$binary"
  cd /
  rm -rf "$source_dir"
}

build_go_tool owasp-amass/amass v4.2.0 ./cmd/amass amass
build_go_tool 0xsha/CloudBrute v1.0.7 . cloudbrute
build_go_tool projectdiscovery/dnsx v1.3.1 ./cmd/dnsx dnsx
build_go_tool ffuf/ffuf v2.3.0 . ffuf
build_go_tool lc/gau v2.2.4 ./cmd/gau gau
build_go_tool gitleaks/gitleaks v8.30.1 . gitleaks
build_go_tool OJ/gobuster v3.8.2 . gobuster
build_go_tool securego/gosec v2.31.0 ./cmd/gosec gosec
build_go_tool jaeles-project/gospider v1.1.6 . gospider
build_go_tool sensepost/gowitness 3.2.2 . gowitness
build_go_tool projectdiscovery/httpx v1.13.1 ./cmd/httpx httpx
build_go_tool projectdiscovery/interactsh v1.4.1 ./cmd/interactsh-client interactsh-client
build_go_tool projectdiscovery/katana v1.9.0 ./cmd/katana katana
build_go_tool assetnote/kiterunner v1.0.2 ./cmd/kiterunner kr
build_go_tool aquasecurity/kube-bench v0.17.0 . kube-bench
build_go_tool projectdiscovery/naabu v2.8.0 ./cmd/naabu naabu
build_go_tool projectdiscovery/nuclei v3.11.1 ./cmd/nuclei nuclei
build_go_tool google/osv-scanner v2.8.0 ./cmd/osv-scanner osv-scanner
build_go_tool sa7mon/S3Scanner v3.1.1 . s3scanner
build_go_tool projectdiscovery/subfinder v2.17.0 ./cmd/subfinder subfinder
build_go_tool aquasecurity/trivy v0.77.0 ./cmd/trivy trivy
build_go_tool tomnomnom/waybackurls v0.1.0 . waybackurls

# SSL Labs CLI uses only the Go standard library; compile its latest upstream
# source tag with the pinned security-patched Go standard library.
git clone --quiet --depth 1 --branch v1.5.0 https://github.com/ssllabs/ssllabs-scan.git "$BUILD_ROOT/ssllabs-scan"
cd "$BUILD_ROOT/ssllabs-scan"
go mod init github.com/ssllabs/ssllabs-scan
go build -trimpath -ldflags="-s -w" -o /usr/local/bin/ssllabs-scan ./ssllabs-scan-v3.go
test -x /usr/local/bin/ssllabs-scan
cd /
rm -rf "$BUILD_ROOT/ssllabs-scan"

go install github.com/PentestPad/subzy@latest
go install github.com/Emoe/kxss@latest
