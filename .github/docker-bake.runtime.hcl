# Build both isolated runtime images in one Buildx Bake invocation.
# BuildKit schedules independent targets concurrently and keeps separate layer caches.
target "tools" {
  context    = "."
  dockerfile = "tools_service/Dockerfile"
  tags       = ["oposite-tools-service:lab"]
  cache-from = ["type=gha,scope=oposite-tools"]
  cache-to   = ["type=gha,mode=max,scope=oposite-tools"]
}

target "zap" {
  context    = "."
  dockerfile = "tools_service/Dockerfile.zap"
  tags       = ["oposite-zap-tools:lab"]
  cache-from = ["type=gha,scope=oposite-zap-tools"]
  cache-to   = ["type=gha,mode=max,scope=oposite-zap-tools"]
}
