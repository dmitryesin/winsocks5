// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    println!("cargo::rerun-if-changed=version.rc");
    println!("cargo::rerun-if-changed=Cargo.toml");
    println!("cargo::rerun-if-changed=../LICENSE");
    println!("cargo::rerun-if-changed=../THIRD-PARTY-NOTICES.txt");

    let target = env::var("TARGET").unwrap();
    if !target.ends_with("-windows-msvc") {
        return;
    }

    let host = env::var("HOST").unwrap();
    let mut rc = find_msvc_tools::find(&host, "rc.exe").unwrap_or_else(|| {
        find_msvc_tools::find_windows_sdk(host.split('-').next().unwrap())
            .and_then(|sdk| {
                sdk.path()
                    .map(|dir| dir.join("rc.exe"))
                    .find(|path| path.is_file())
            })
            .map_or_else(|| Command::new("rc.exe"), Command::new)
    });

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let source = out_dir.join("version.rc");
    let resource = out_dir.join("version.res");
    let [major, minor, patch] = [
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR"),
        env!("CARGO_PKG_VERSION_PATCH"),
    ]
    .map(|part| {
        part.parse::<u16>()
            .expect("VERSIONINFO requires 16-bit version components")
    });
    let script = include_str!("version.rc")
        .replace("@NUMERIC_VERSION@", &format!("{major},{minor},{patch},0"))
        .replace("@FILE_VERSION@", &format!("{major}.{minor}.{patch}.0"))
        .replace("@PRODUCT_VERSION@", env!("CARGO_PKG_VERSION"));
    fs::write(&source, script).expect("could not write the DLL resource script");

    let status = rc
        .current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".."))
        .args(["/nologo", "/c", "65001", "/fo"])
        .arg(&resource)
        .arg(&source)
        .status()
        .expect("could not run rc.exe from the Windows SDK");
    assert!(
        status.success(),
        "DLL resource compilation failed: {status}"
    );

    println!("cargo::rustc-link-arg-cdylib={}", resource.display());
}
