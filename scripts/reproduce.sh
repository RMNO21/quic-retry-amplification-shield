#!/usr/bin/env bash
set -euo pipefail

# Reproducible runner for tests and executed benchmark telemetry.
# Usage:
#   ./scripts/reproduce.sh           # tests + Stage 2 & Stage 3 benchmarks
#   ./scripts/reproduce.sh --tests   # tests only

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "=== Environment ==="
uname -srm
python3 --version
python3 -c "import cryptography; print('cryptography', cryptography.__version__)"

echo "=== Running pytest suite ==="
PYTHONPATH=src pytest -v

if [[ "${1:-}" == "--tests" ]]; then
  exit 0
fi

echo "=== Running Stage 2 benchmarks ==="
PYTHONPATH=src python3 benchmarks/benchmark_stage2_quic.py

echo "=== Running Stage 3 benchmarks ==="
PYTHONPATH=src python3 benchmarks/benchmark_stage3_quic.py

echo "=== Running Stage 4a benchmarks ==="
PYTHONPATH=src python3 benchmarks/benchmark_stage4a_quic.py

echo "=== Running Native C/OpenSSL vs CPython benchmark ==="
PYTHONPATH=src python3 benchmarks/benchmark_native_c_vs_python.py

echo "=== Running Head-to-Head Baseline benchmark ==="
PYTHONPATH=src python3 benchmarks/benchmark_head_to_head.py

echo "=== Running Stage 4b audit & high-power benchmark ==="
PYTHONPATH=src python3 benchmarks/benchmark_stage4b_quic.py

echo "=== Done ==="
ls -lh data/*.json
