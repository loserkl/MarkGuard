# MavltGuard AI Collaboration & Engineering Rules

## 1. Architecture & Scope Guardrails
- Follow the 5-layer unidirectional architecture in `docs/ARCHITECTURE.md` (`L4 -> L3 -> L2 -> L1 -> L0`). Never introduce reverse or circular dependencies.
- Keep pure domain logic in `src-tauri/src/domain/` (`L0`) with zero UI, filesystem, or OS API imports so it stays 100% unit-testable.
- Respect `docs/SCOPE.md`: never add L2 kernel firewall drivers, SIP `/System` mutations, disk big-file cleaners (belongs to MarkVault), or cloud telemetry.
- Keep primary navigation strictly `<= 5` top-level views and core source files lean (`<= 60` files in V1).

## 2. UI & Ergonomics Standards (Studio Design System v1)
- Strictly use semantic CSS tokens from `src/styles/tokens.css` and shared primitives from `src/ui/`.
- Never hardcode `#xxxxxx` hex colors, raw pixel font/radius overrides (`text-[13px]`, `rounded-[8px]`, `rounded-2xl`), arbitrary `z-[N]`, `transition-all`, `text-white`, or unstyled `<select>`.
- All numeric metrics, memory sizes, ports, and transfer rates must use `tabular-nums`.
- Support `light / dark / auto` themes and full keyboard accessibility (`Esc`, `Cmd/Ctrl+K`, visible focus rings).
- Window ergonomics: invoking tray/shortcut when the main window is hidden or occluded behind another app focuses and reveals it first before hiding.

## 3. Data Safety & Security Invariants
- SQLite schema migrations in `src-tauri/src/storage/` are strictly additive (`CREATE TABLE IF NOT EXISTS`, `ALTER TABLE ADD COLUMN ... DEFAULT ...`). Never drop or rewrite existing user history.
- Never leave `.unwrap()`, `.expect()`, `dbg!()`, `todo!()`, or `unimplemented!()` in production Rust code.
- Never silently `rm -rf` user or app files: every cleanup or startup disable action MUST go through `QuarantineVault` and record an undo entry in `action_rollback_journal`.
- Never allow terminating protected OS processes or touching `/System/Library/**` or core Microsoft services.
- Never build shell-interpolated privilege elevation commands; L1 elevation must validate canonical paths and execute fixed, whitelisted arguments only.
- Use RFC-5737 dummy IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) in tests, docs, and screenshots.

## 4. Verification & Post-Change Sync
- Every change must pass `npm run check:all` (`tsc --noEmit`, `vitest run` including AST UI conventions gate, `vite build`, `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`).
- Whenever modules, Tauri IPC commands, or DB tables change, update `docs/ARCHITECTURE.md` in the same task.
