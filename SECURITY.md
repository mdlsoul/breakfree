# Security Policy

## Supported Versions

Security fixes are released on the latest `1.x` tag of breakfree (`breakfree` + `luci-app-breakfree`).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities (such as IP/DNS leaks, firewall bypasses, LuCI/rpcd privilege escalation, or credential disclosure).

Instead, report privately via **GitHub Security Advisories** (**Security -> Report a vulnerability** on this repository).

Please include:
- OpenWrt version and router architecture (`apk --print-arch` or `opkg print-architecture`)
- breakfree version and proxy core (`xray-core` / `sing-box`)
- Minimal steps to reproduce and expected vs. observed behavior
- If attaching a diagnostic bundle from **Diagnostics -> Create archive on router**, double-check that no personal data remains before sharing.
