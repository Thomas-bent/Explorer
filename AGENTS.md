# Blood-Explorer

Native, ultra-fast Windows Explorer built in **Blood `v0.0.30`** (Win32 + D3D12 + DirectWrite).

## Locked UI Decisions

- **Layout:** Unified Titlebar with integrated tabs — `36 px` titlebar + `40 px` nav toolbar.
- **Theme:** Graphite Steel palette (Dark default + Light mode). Style exclusively via `ui/tokens.blood`.
- **Copy:** English UI, isolated in `core/strings.blood`.
- **Visual rules:** `4 px` spacing grid, `tabular-nums`, single `1.5 px` stroke icon set, flat solid surfaces (no emojis, gradients, or glows).

## Architecture Boundaries

| Layer | Responsibility | Rule |
|---|---|---|
| `core/` | Pure domain logic, state, formatting, `core/strings.blood` | Pure Blood; no OS/FFI imports |
| `services/` | OS/Win32 operations behind Blood `service` traits | Provide in-memory test layers for every service |
| `win32/` | Raw Win32 / COM / D3D12 / DirectWrite bindings | Sole FFI boundary |
| `ui/` | Views, layout, and `ui/tokens.blood` | Test headlessly with `ui.World`; keep `ui.run` out of tests |

## Blood `v0.0.30` Workflow

- **Finish gate:** run `blood check`, `blood test`, `blood lint`, and `blood build explorer.main -o explorer.exe`. (`blood check` and `blood test` auto-sync disk.)
- **On-demand references** (load only the section you need):
  - Syntax, laws, or CLI flags → `blood guide <topic>` (`blood guide list` for topics).
  - Existing stdlib signatures before writing helpers → `blood map --sig 'std.*<kw>*'` or `blood guide std`.
  - Pre-alpha `v0.0.30` idioms and gotchas → `C:\Users\thoma\AppData\Local\Programs\Blood\share\blood\skill\SKILL.md`.

## Windows `ui` Facts

- **GUI subsystem:** `package.blood` sets `ld_flags: ["-Wl,/SUBSYSTEM:WINDOWS"]`; keep it or `explorer.exe` opens a console window.
- **Modifiers:** physical `Ctrl` is `ui.Mods { cmd: true }` (`ctrl` is the Windows key); `Alt` is `opt: true`.
- **Titlebar clicks:** the top `36 px` is `HTCAPTION` unless tabs and `+` are registered as `HTCLIENT` cutouts via `WindowChromeService.set_titlebar_hit_rects`; update them on every tab or width change.

## Graphify

Before refactoring shared modules or changing public signatures, query the Graphify MCP (`query_graph`, `graphify_impact`, `graphify_callers`) to map affected callers and dependencies.

## Git & PR Workflow

Work on feature branches (`feat/...`, `fix/...`, `chore/...`, `ci/...`) — never commit directly to `main`.

1. **One feature = one branch** branched from up-to-date `main`.
2. **Verify locally:** `blood check`, `blood test`, `blood lint`, `blood build explorer.main -o explorer.exe` all pass.
3. **Open PR** targeting `main` and wait until both `ci.yml` and `graphify.yml` are green.
4. **Squash-merge** (`delete_branch_on_merge: true` auto-deletes the remote branch); switch back to `main`, pull, and delete the local feature branch.

## Releases

Bump SemVer `version` in `package.blood` on every user-facing PR. On merge to `main`, `.github/workflows/release.yml` publishes `v<version>` (zip, `install.ps1`, `SHA256SUMS.txt`) to GitHub Releases; an unchanged version skips publishing.

## Swarm Workflow

- Use `/swarm` for non-trivial tasks (only skip it for tiny edits or repo settings changes).
- Maintain a small persistent roster of reusable named agents: `infra`, `core-dev`, `ui-dev`, `verifier`.
- Reuse sleeping `waiting` agents by `@name` across PRs instead of killing and respawning them.
