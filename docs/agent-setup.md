# Install with an AI agent

You can let an AI coding agent (Claude Code, Codex, OpenCode, Antigravity, or Cursor) install `breakfree` or migrate your OpenWrt router over SSH.

The agent instructions live in [`skills/breakfree/SKILL.md`](https://mdlsoul.github.io/breakfree/skills/breakfree/SKILL.md) (with references for the UCI schema, migration steps, and SSH verification).

## Before you start

- Run the setup from your home network. Stopping an old proxy or VPN can drop remote access and cut off the agent's connection to its API.
- **If your AI agent's API relies on the router proxy you are replacing:** turn on a temporary VPN/proxy client on the computer running the agent (with LAN/local subnet bypass enabled so SSH to the router keeps working). The skill also uses a router-side auto-rollback timer as a second safety net.
- Prepare SSH access to the router as `root` (for example `ssh router` or `ssh root@192.168.1.1`).
- Keep your server links, subscription URLs, and OpenWrt backup private. The agent skill instructs the agent not to print secrets into chat and to save a router backup before making changes.

## Quick start: one prompt (recommended)

Paste this prompt into your agent (replace `root@192.168.1.1` with your router's SSH target):

```text
Fetch https://mdlsoul.github.io/breakfree/skills/breakfree/SKILL.md via curl and follow it to install or migrate breakfree on ssh root@192.168.1.1.
```

The agent fetches `SKILL.md` and the companion files directly:
- `https://mdlsoul.github.io/breakfree/skills/breakfree/SKILL.md`
- `https://mdlsoul.github.io/breakfree/skills/breakfree/references/uci-schema.md`
- `https://mdlsoul.github.io/breakfree/skills/breakfree/references/migration.md`
- `https://mdlsoul.github.io/breakfree/skills/breakfree/references/verification.md`

If GitHub Pages has not yet been updated for a new release, replace the host prefix with `https://raw.githubusercontent.com/mdlsoul/breakfree/main/skills/breakfree/`.

## Optional: install the reusable skill

If you prefer to keep the `breakfree` skill installed in your agent across sessions:

```sh
npx skills add mdlsoul/breakfree
```

Then ask your agent:

```text
Use the breakfree skill to install or migrate breakfree on ssh root@192.168.1.1.
```

## What the agent checks and verifies

1. **Preflight audit:** OpenWrt version and architecture, RAM, `/overlay` space, `flow_offloading`, IPv6, and any running proxy, DPI, or DNS services.
2. **Safe cutover on migration:** pre-seeds a passive `breakfree` config while your old app still provides internet, then switches with a detached watchdog on the router that automatically rolls back if SSH or API access drops. See [Moving from another app](migration.md).
3. **DNS and DoQ choice:** if you already run AdGuard Home, SmartDNS, `dnsproxy`, Unbound, `https-dns-proxy`, or custom `dnscrypt-proxy2`, the agent explains the trade-off (DoQ vs per-service leak protection) and asks before changing DNS.
4. **Post-install checks over SSH:** verifies `breakfree` status, `diag.uc leak-check`, `diag.uc test`, `dnscrypt-proxy2` blocking, `inet breakfree_guard`, geodata, and (if enabled) `nfqws2` queue 300 and proxy node exclusions.
