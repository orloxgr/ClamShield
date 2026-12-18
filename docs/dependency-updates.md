# Dependency maintenance

Use Node.js 26.15.1 or newer, npm 12.2.3 or newer, and `npm ci`. The lockfile fixes the complete
dependency tree; direct dependencies track stable current releases. Electron
45.8.2 includes its own Node runtime (24.24.0), separate from the developer's
Node installation. ClamAV and YARA are downloaded separately from their official
latest releases; their versions are not pinned by the ClamShield installer.

The application uses Express 5, Vite 8, React 19 and React Router 8. Router
imports use `react-router` directly. The old `react-router-dom` compatibility
package is no longer needed. TypeScript 7 checks the project; the previous
non-strict policy is explicit in tsconfig. Test source fixtures use Babel's
parser and esbuild because TypeScript 7 no longer provides the legacy compiler
JavaScript API. Production checks are not replaced with fixture-only builds.

The ASAR, Electron downloader, universal packager and Squirrel installer helper
overrides select reviewed current versions where electron-builder still pins
older releases. The tar override also applies the patched archive reader to
node-gyp and electron-builder. Validate packaging after changing these overrides.
Other transitive versions follow their owning packages' API compatibility ranges;
the latest version of a parent package does not imply every nested package has
the same major version as its latest standalone release.

The Windows build selects NSIS 3.13 (bundle 2.0.4) and Windows Kits 10.0.26100.0
(signing bundle 1.3.3) explicitly. `scripts/build-toolsets.json` pins the publisher
SHA-256 digests. The compatibility adapter extends only the stable packager's
two toolset-version enums and signing inventory; other configuration validation
remains active. NSIS uses the supported directory overrides for the verified
unified bundle. The installer wrapper also
uses the verified 7-Zip 26.06 executable. Custom NSIS page functions are emitted
after plugin directory registration so the unified bundle can resolve
nsDialogs consistently. In PowerShell, use `npm.cmd` when forwarding explicit
build arguments, for example `npm.cmd run build:exe -- --win nsis --x64 --publish never`,
so npm 12 receives the argument separator unchanged.

## Native SaneSecurity tools

`addons/sanesecurity/server/native-tools.json` pins official source URLs,
versions and SHA-256 hashes for every required MSYS2 package and the official
Windows GnuPG distribution. Helpers are extracted into an isolated directory;
no Cygwin setup, MSYS2 package hooks or GnuPG installer is executed. All package
hashes and executable versions must pass before the staged directory replaces
the active tools. A failed update retains the existing directory, and raises
an error; it does not select an older download. Database signatures must match
the pinned SaneSecurity signing fingerprint before ClamAV load-testing.

Run `npm run native-tools:refresh` to refresh publisher metadata. Review the
diff, validate a clean native install and real database transfer/signatures,
then commit it. `npm run native-tools:check` only checks freshness; it never
edits the inventory. The release security gate performs this check as well as
the full npm audit. Unavailable publisher metadata blocks the gate.

Existing legacy Cygwin helper directories are not used by this version. They
are not recursively deleted automatically, to avoid removing files belonging
to a running older installation. Updating the source does not update an already
installed ClamShield executable.

An npm audit reports published npm advisories; native version/hash checks are
additional controls, not proof that all native libraries are vulnerability-free.

Installer preparation clears only the selected version's generated output. It
does not stop installed ClamShield processes. Close a manually launched
win-unpacked build before rebuilding that same version.
