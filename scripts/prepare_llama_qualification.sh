#!/usr/bin/env bash
# SPDX-License-Identifier: CPAL-1.0
# Optional, explicit CPU qualification dependency build. Never used by make.
set -euo pipefail

if [[ $# != 1 ]]; then
  echo 'Usage: bash scripts/prepare_llama_qualification.sh DEPENDENCY_DIRECTORY' >&2
  exit 2
fi
SRP4_PROJECT_ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
mkdir -p -- "$1"
SRP4_DEPENDENCY_ROOT=$(cd -- "$1" && pwd)
SRP4_LLAMA_REVISION=758aae5ae0839f5fffb3aafc3bfa3c1da98269b0
SRP4_MODEL_DIGEST=270cba1bd5109f42d03350f60406024560464db173c0e387d91f0426d3bd256d
SRP4_LLAMA_SOURCE="$SRP4_DEPENDENCY_ROOT/llama.cpp"
SRP4_LLAMA_BUILD="$SRP4_DEPENDENCY_ROOT/llama-build"
SRP4_MODEL_FILE="$SRP4_DEPENDENCY_ROOT/stories260K.gguf"
SRP4_CMAKE=${SRP4_CMAKE:-cmake}
SRP4_NINJA=${SRP4_NINJA:-ninja}
SRP4_CXX=${CXX:-g++}

if [[ ! -d "$SRP4_LLAMA_SOURCE/.git" ]]; then
  if [[ -e "$SRP4_LLAMA_SOURCE" ]]; then
    echo 'Refusing to replace an existing source directory' >&2
    exit 1
  fi
  git init --quiet "$SRP4_LLAMA_SOURCE"
  git -C "$SRP4_LLAMA_SOURCE" remote add origin https://github.com/ggml-org/llama.cpp.git
  git -C "$SRP4_LLAMA_SOURCE" fetch --quiet --depth 1 origin "$SRP4_LLAMA_REVISION"
  git -C "$SRP4_LLAMA_SOURCE" checkout --quiet --detach FETCH_HEAD
fi
if [[ $(git -C "$SRP4_LLAMA_SOURCE" rev-parse HEAD) != "$SRP4_LLAMA_REVISION" ]] || \
   [[ -n $(git -C "$SRP4_LLAMA_SOURCE" status --porcelain) ]]; then
  echo 'The qualification requires an unchanged checkout at the pinned llama.cpp revision' >&2
  exit 1
fi

if [[ ! -f "$SRP4_MODEL_FILE" ]]; then
  SRP4_MODEL_TEMP=$(mktemp "$SRP4_DEPENDENCY_ROOT/model-download.XXXXXX")
  trap 'rm -f -- "$SRP4_MODEL_TEMP"' EXIT
  curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
    --max-time 180 --max-filesize 2097152 --output "$SRP4_MODEL_TEMP" \
    https://huggingface.co/ggml-org/models-moved/resolve/96f460f9c1e2ca43d0adc1c682b832525a2c0ea3/tinyllamas/stories260K.gguf
  python3 - "$SRP4_MODEL_TEMP" "$SRP4_MODEL_DIGEST" <<'PY'
import hashlib, pathlib, sys
if hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest() != sys.argv[2]:
    raise SystemExit('Downloaded test model does not match the pinned SHA-256')
PY
  # Hard-link publication refuses to replace any existing model path.
  ln -- "$SRP4_MODEL_TEMP" "$SRP4_MODEL_FILE"
  rm -f -- "$SRP4_MODEL_TEMP"
  trap - EXIT
fi
python3 - "$SRP4_MODEL_FILE" "$SRP4_MODEL_DIGEST" <<'PY'
import hashlib, pathlib, sys
if hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest() != sys.argv[2]:
    raise SystemExit('Existing test model does not match the pinned SHA-256')
PY

"$SRP4_CMAKE" -S "$SRP4_LLAMA_SOURCE" -B "$SRP4_LLAMA_BUILD" -G Ninja \
  -DCMAKE_MAKE_PROGRAM="$(command -v "$SRP4_NINJA")" \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
  -DLLAMA_BUILD_COMMON=OFF -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_TOOLS=OFF \
  -DLLAMA_BUILD_EXAMPLES=OFF -DLLAMA_BUILD_SERVER=OFF -DLLAMA_BUILD_APP=OFF \
  -DLLAMA_BUILD_UI=OFF -DLLAMA_OPENSSL=OFF -DLLAMA_BUILD_MTMD=OFF \
  -DGGML_BACKEND_DL=OFF -DGGML_NATIVE=OFF -DGGML_OPENMP=OFF -DGGML_CCACHE=OFF \
  -DGGML_CUDA=OFF -DGGML_HIP=OFF -DGGML_VULKAN=OFF -DGGML_METAL=OFF \
  -DGGML_SYCL=OFF -DGGML_OPENCL=OFF -DGGML_BLAS=OFF
"$SRP4_CMAKE" --build "$SRP4_LLAMA_BUILD" --parallel 2 --target llama

"$SRP4_CXX" -std=c++17 -O2 -Wall -Wextra \
  -I "$SRP4_LLAMA_SOURCE/include" -I "$SRP4_LLAMA_SOURCE/ggml/include" \
  -I "$SRP4_PROJECT_ROOT/sdk/cpp" \
  "$SRP4_PROJECT_ROOT/examples/llama_srp4.cpp" \
  -L "$SRP4_LLAMA_BUILD/bin" -Wl,-rpath,"$SRP4_LLAMA_BUILD/bin" \
  -lllama -lggml -lggml-base -pthread -o "$SRP4_DEPENDENCY_ROOT/llama-srp4"

python3 - "$SRP4_DEPENDENCY_ROOT" "$SRP4_LLAMA_REVISION" "$SRP4_MODEL_DIGEST" <<'PY'
import json, pathlib, platform, sys
root = pathlib.Path(sys.argv[1])
receipt = {'llama_commit': sys.argv[2], 'model_sha256': sys.argv[3],
           'model_bytes': (root / 'stories260K.gguf').stat().st_size,
           'architecture': platform.machine(), 'backend': 'CPU',
           'model_revision': '96f460f9c1e2ca43d0adc1c682b832525a2c0ea3'}
(root / 'dependency-receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
print(json.dumps(receipt, indent=2))
PY
