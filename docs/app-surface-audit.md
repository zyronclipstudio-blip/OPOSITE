# OPOSITE app surface audit

**Branch:** `feat/offline-platform-foundation`
**Scope:** application shell, website UI, desktop GUI, PWA behaviour, session UX and premium-access messaging. Tool adapter repairs are out of scope.

## App surface map

| Surface | Files | Responsibility |
|---|---|---|
| Public landing page | `site/pages/index.js` | Product introduction, navigation, tier overview and launch into the workspace |
| Web workspace | `site/pages/app.js` | Command editor, live command preview, tool explorer, per-tool help, attachments, authorization dialog, execution history and refresh |
| Legal page | `site/pages/legal.js` | Authorized-use policy |
| PWA shell | `site/public/manifest.json`, `site/public/sw.js`, icons | Install metadata, app shell caching and offline navigation fallback |
| Desktop app | `gui/oposite_gui.py`, `gui/tools_panel.py`, `gui/theme.py` | Local Tkinter interface, tool list, settings, update notices and desktop workflows |
| Desktop packaging | `build_exe.ps1`, `.github/workflows/build-exe.yml` | Windows standalone distribution |
| Premium activation | `gui/licensing.py` and backend API | Optional Pro/Pro Max entitlement verification; currently not implemented end-to-end |

## Repairs applied on this branch

- Replaced the single-line web command field with a multi-line command editor. Enter runs; Shift+Enter inserts a line break. The user can edit a suggested command before execution.
- Kept the command in the editor when the session is still starting, instead of clearing it and forcing the user to retype.
- Cancelled stale live-preview requests when the command changes, and handled non-success HTTP responses without leaving stale preview state.
- Added retry behaviour for failed initial session creation and safe handling when browser storage is unavailable.
- Added explicit HTTP error handling for command parsing and execution responses.
- Reduced the mobile activity rail width and adjusted the tool explorer offset and command editor spacing for narrow screens.
- Added `/app/` to the PWA shell cache and bumped the cache version so an already-installed PWA can reopen the workspace shell offline after it has been installed/updated.
- Changed the desktop update fallback from the old Vercel download route to the repository's GitHub Releases page.
- Replaced the dead premium upgrade URL with a clear message that Pro/Pro Max activation and checkout are not enabled; no payment is taken.
- Removed the hardcoded Vercel licence-verification endpoint. Premium verification now requires an explicitly configured `OPOSITE_LICENSE_VERIFY_URL`; with no configured API, it safely refuses activation.
- Added the desktop GUI package to Python compile checks and enabled Windows packaging tests on this branch without publishing a GitHub Release.

## Important boundaries

- Offline PWA shell does not mean remote scans work offline. `/api/*` requests are intentionally never cached; network-backed scans still need a reachable backend and network.
- The existing desktop app executes locally. This branch does not claim that all 106 tools are compatible with every desktop OS or Android.
- There is no native Android project in the repository audit. The PWA can be installed on Android, but it is not a native Android tool runtime.
- Premium checkout and licence verification are not active. The repository backend currently has no `/api/license/verify` route, so inventing a Railway URL would not repair it.
- No Railway deployment, GitHub Release publication, merge, or production change is included.

## Verification gates

1. Next.js static production build on the branch.
2. Python compile and backend safety regression tests, including `gui/` syntax.
3. Windows PyInstaller build on the branch; save an Actions artifact only, skip release publication.
4. Inspect all workflow conclusions on the same final commit.
5. After build checks pass, manually exercise the web editor on a narrow mobile viewport and desktop viewport, including multiline editing, Enter/Shift+Enter, session startup, attachments and authorization dialogs.

Automated build success does not replace real browser/device interaction testing.