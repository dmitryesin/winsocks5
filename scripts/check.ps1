# Copyright (C) 2026 Dmitry Esin
# SPDX-License-Identifier: GPL-3.0-only
# This software is provided without warranty. See LICENSE for details.

$ErrorActionPreference = 'Stop'

function Invoke-CargoCheckStep {
    & cargo @args
    if ($LASTEXITCODE -ne 0) {
        throw "cargo $args failed with exit code $LASTEXITCODE"
    }
}

Push-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
try {
    foreach ($manifest in 'Cargo.toml', 'dll/Cargo.toml') {
        Write-Host "Checking $manifest"
        Invoke-CargoCheckStep fmt --manifest-path $manifest --all '--' --check
        Invoke-CargoCheckStep clippy --manifest-path $manifest --locked --all-targets '--' -D warnings
        Invoke-CargoCheckStep test --manifest-path $manifest --locked
    }
} finally {
    Pop-Location
}
