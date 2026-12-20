#!/usr/bin/env bash
# Copyright (c) 2024-2026 IT Help San Diego Inc.
# Licensed under BUSL-1.1 — See LICENSE for terms.
# dns-tool:scrutiny design
#
# Lockstep guard: Go toolchain pins across shipped build paths.
#
# Why this exists:
# scripts/check-workflow-pin-sync.sh scans .github/workflows/*.yml, but shipped
# artifacts also depend on build.sh, Dockerfile, go.mod, and the AWS bootstrap
# script. Two live incidents proved both blind spots matter:
#   - GO-2026-5856: workflows were bumped, but build.sh still compiled shipped
#     binaries with the old stdlib.
#   - 2026-12 Go 1.26.12: build.sh/workflows were green, but Dockerfile,
#     go.mod, and deploy/aws/bootstrap.sh still carried stale Go literals.
#
# What this script does:
#   1. Extracts build.sh's export GOTOOLCHAIN=goX.Y.Z literal.
#   2. Extracts every active workflow go-version pin.
#   3. Extracts Dockerfile, go.mod, and deploy/aws/bootstrap.sh Go pins.
#   4. Fails with file:line-cited output unless all pins match build.sh.
#
# Usage:
#   bash scripts/check-buildsh-toolchain-sync.sh
set -euo pipefail

python3 - <<'PY'
from __future__ import annotations

from pathlib import Path
import re
import sys

ROOT = Path('.')
BUILD_SH = ROOT / 'build.sh'
DOCKERFILE = ROOT / 'Dockerfile'
GO_MOD = ROOT / 'go.mod'
BOOTSTRAP = ROOT / 'deploy/aws/bootstrap.sh'
WORKFLOW_DIR = ROOT / '.github/workflows'


def require_file(path: Path) -> None:
    if not path.is_file():
        print(f'ERROR: {path} not found (run from repo root).', file=sys.stderr)
        raise SystemExit(1)


def one_match(path: Path, pattern: str, description: str) -> tuple[str, str]:
    require_file(path)
    regex = re.compile(pattern)
    matches: list[tuple[int, str, str]] = []
    for lineno, line in enumerate(path.read_text().splitlines(), 1):
        m = regex.search(line)
        if m:
            matches.append((lineno, line, m.group(1)))
    if len(matches) != 1:
        print(f'ERROR: expected exactly one {description} in {path}, found {len(matches)}.', file=sys.stderr)
        for lineno, line, _value in matches:
            print(f'  {path}:{lineno}:{line}', file=sys.stderr)
        raise SystemExit(1)
    lineno, line, value = matches[0]
    return f'{path}:{lineno}:{line}', value


canonical_line, canonical = one_match(
    BUILD_SH,
    r'^export\s+GOTOOLCHAIN=go([0-9]+\.[0-9]+\.[0-9]+)\b',
    'export GOTOOLCHAIN=go<ver> line',
)

pins: list[tuple[str, str, str]] = []

for path, pattern, description in [
    (DOCKERFILE, r'^FROM\s+golang:([0-9]+\.[0-9]+\.[0-9]+)-', 'FROM golang:<ver>- line'),
    (GO_MOD, r'^go\s+([0-9]+\.[0-9]+\.[0-9]+)$', 'go <ver> line'),
    (BOOTSTRAP, r'^GO_VERSION="([0-9]+\.[0-9]+\.[0-9]+)"$', 'GO_VERSION="<ver>" line'),
]:
    line, value = one_match(path, pattern, description)
    pins.append((str(path), line, value))

if not WORKFLOW_DIR.is_dir():
    print(f'ERROR: workflow directory not found: {WORKFLOW_DIR}', file=sys.stderr)
    raise SystemExit(1)
workflow_matches: list[tuple[str, str, str]] = []
for wf in sorted(list(WORKFLOW_DIR.glob('*.yml')) + list(WORKFLOW_DIR.glob('*.yaml'))):
    for lineno, line in enumerate(wf.read_text().splitlines(), 1):
        m = re.match(r'^\s*go-version:\s*[\'\"]?([^\'\"\s#]+)', line)
        if m:
            workflow_matches.append((str(wf), f'{wf}:{lineno}:{line}', m.group(1)))

if not workflow_matches:
    print(f"ERROR: no 'go-version:' pins found in {WORKFLOW_DIR}/*.", file=sys.stderr)
    raise SystemExit(1)

pins.extend(workflow_matches)

drift = [(source, line, value) for source, line, value in pins if value != canonical]
if drift:
    print('ERROR: Go toolchain drift detected across shipped build paths.', file=sys.stderr)
    print('', file=sys.stderr)
    print('Canonical pin:', file=sys.stderr)
    print(f'  {canonical_line}  (parsed {canonical})', file=sys.stderr)
    print('', file=sys.stderr)
    print('Pins that disagree:', file=sys.stderr)
    for source, line, value in drift:
        print(f'  {source}: {line}  (parsed {value})', file=sys.stderr)
    print('', file=sys.stderr)
    print('A green gate over one path is not enough: build.sh, workflows, Dockerfile,', file=sys.stderr)
    print('go.mod, and deploy/aws/bootstrap.sh must move together on every Go bump.', file=sys.stderr)
    print('After updating, reverify:', file=sys.stderr)
    print(f'  GOSUMDB=sum.golang.org GOTOOLCHAIN=go{canonical} govulncheck ./go-server/...', file=sys.stderr)
    raise SystemExit(1)

print(
    f'go-toolchain sync: OK (go{canonical} matches build.sh, Dockerfile, '
    f'go.mod, bootstrap, and {len(workflow_matches)} workflow pin(s))'
)
PY
