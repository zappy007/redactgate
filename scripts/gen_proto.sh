#!/usr/bin/env bash
# Regenerate the gRPC Python code from grpc_api/redactgate.proto. Needs: pip install grpcio-tools
set -euo pipefail
cd "$(dirname "$0")/.."
python -m grpc_tools.protoc -I. --python_out=. --grpc_python_out=. grpc_api/redactgate.proto
echo "generated grpc_api/redactgate_pb2.py and grpc_api/redactgate_pb2_grpc.py"
