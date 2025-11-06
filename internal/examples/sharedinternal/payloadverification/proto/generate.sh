#!/bin/bash

# Generate Protocol Buffer Go files for payload verification
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OTEL_DOCKER_PROTOBUF="${OTEL_DOCKER_PROTOBUF:-otel/build-protobuf:0.14.0}"

echo "Generating Protocol Buffer Go files for payload verification..."

docker run --rm \
    -v"${SCRIPT_DIR}:${SCRIPT_DIR}" \
    -w"${SCRIPT_DIR}" \
    "${OTEL_DOCKER_PROTOBUF}" \
    --proto_path="${SCRIPT_DIR}" \
    --go_out="${SCRIPT_DIR}" \
    --go_opt=paths=source_relative \
    "${SCRIPT_DIR}/payload_verification.proto"

echo "✓ Generated payload_verification.pb.go"

