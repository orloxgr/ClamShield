# Dependency patches

## Build dependency overrides

The package overrides pin EJS 7.0.2, glob 15.0.8 and minimatch 11.0.18 to avoid
the vulnerable transitive versions requested by the packaging tools. EJS keeps
the CommonJS render API, and the current ASAR tool uses the modern glob and
minimatch APIs. Validate installer packaging when changing these pins; the full
dependency audit includes build tools, even when their affected targets are not
used by the Windows NSIS installer.

The scoped `app-builder-lib` override selects semver 7.8.6 or newer in the
compatible major version. The packager requests an older minor range affected
by [GHSA-rfgr-cjwv-66j6](https://github.com/advisories/GHSA-rfgr-cjwv-66j6).
The override fixes the dependency instead of downgrading the packager or
excluding build dependencies from the security gate.

## Chokidar 6.0.1: Windows startup enumeration

`scripts/patch-chokidar.cjs` fixes a race in the Windows root-parent subscription
in Chokidar 6.0.1. A metadata notification for the watched root can start a live
directory reconciliation while its initial enumeration is still running. Entries
not yet discovered by the initial enumeration are then emitted as `add` events,
despite `ignoreInitial: true`.

The patch keeps the root-parent subscription active during initialization, but
coalesces its invalidations until the initial enumeration and buffered file events
have been processed. It then reconciles the current directory state. It does not
discard new downloads or introduce a startup delay during which changes are
ignored. Shield still scans genuine `add` events, including a file downloaded
again at the same path.

The patch runs automatically through the root `postinstall` script. It accepts
only version 6.0.1 and the exact reviewed upstream or patched file hashes. Normal
builds and the installer security gate verify the patched file, so an installation
with lifecycle scripts disabled cannot silently produce an unfixed installer.

After changing the Chokidar version, review whether the upstream release fixes
this race, update/remove the patch, and run `server/shieldWatcher.test.ts` on
Windows. This test uses real filesystem notifications while slowing the initial
enumeration. It also checks downloads during/after startup, modifications, and
deletion followed by downloading the same file again.

Run:

```sh
npm install
node scripts/patch-chokidar.cjs --check
node --import tsx --test server/shieldWatcher.test.ts server/shieldLifecycle.test.ts server/dependencyPatches.test.ts
```
