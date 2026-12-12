#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run both conformance runners and the cross-implementation check. No installs required.
set -e
cd "$(dirname "$0")"
python3 python/run_vectors.py
node js/run_vectors.mjs
python3 cross_check.py "$@"
echo "ALL CHECKS PASSED"
