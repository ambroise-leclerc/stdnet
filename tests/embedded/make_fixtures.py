#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Writes fixtures.hpp (the test identity of tests/fixtures/tls as C++ string literals) into the
given directory, for the ESP-IDF and pico-sdk applications (#54); run.py writes its own.

  make_fixtures.py DIRECTORY
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import run  # noqa: E402

run.fixtures_header(Path(sys.argv[1]))
