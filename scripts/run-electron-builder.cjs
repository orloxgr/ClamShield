const fs = require('node:fs');
const path = require('node:path');

function nativeNsisCommand(tool) {
  if (path.basename(tool.path).toLowerCase() !== 'makensis.cmd') return tool;
  // Keep electron-builder's checksum-verified bundle, but call its executable
  // directly. The batch wrapper forwards %* and changes embedded NSIS quotes
  // with cross-spawn's corrected Windows batch argument escaping.
  const directory = path.join(path.dirname(tool.path), 'windows');
  const executable = path.join(directory, 'makensis.exe');
  if (!fs.statSync(executable).isFile()) throw new Error('NSIS native compiler is missing.');
  return { ...tool, path: executable, env: { ...tool.env, NSISDIR: directory } };
}

function configureNativeNsis() {
  if (process.platform !== 'win32') return;
  require('./build-toolsets.cjs').configureSigningToolset();
  const toolsets = require('app-builder-lib/out/toolsets/windows');
  const getMakeNsisPath = toolsets.getMakeNsisPath;
  toolsets.getMakeNsisPath = async (...args) => nativeNsisCommand(await getMakeNsisPath(...args));
}

module.exports = { nativeNsisCommand, configureNativeNsis };
if (require.main === module) {
  configureNativeNsis();
  require('electron-builder/out/cli/cli.js');
}
