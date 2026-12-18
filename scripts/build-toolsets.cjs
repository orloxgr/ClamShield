const inventory = require('./build-toolsets.json');
let schemaConfigured = false;

function verifyVersions() {
  const configured = require('../package.json').build.toolsets;
  if (configured.nsis !== inventory.nsis.version || configured.winCodeSign !== inventory.winCodeSign.version)
    throw new Error('Build toolset versions differ from the reviewed publisher checksums.');
}

function configureSigningToolset() {
  verifyVersions();
  // The stable packager supports these bundles, but its built-in inventory
  // predates the current publisher releases. Keep the new hashes explicit.
  require('app-builder-lib/out/toolsets/windows').wincodesignChecksums[inventory.winCodeSign.version] = inventory.winCodeSign.checksums;
  if (!schemaConfigured) {
    const validator = require('app-builder-lib/out/util/config/schemaValidator');
    const validate = validator.validateSchema;
    validator.validateSchema = (schema, data, options) => {
      // Extend only the two reviewed version enums. All other configuration
      // checks, including rejection of unreviewed toolsets, remain active.
      for (const [name, version] of [['nsis', inventory.nsis.version], ['winCodeSign', inventory.winCodeSign.version]]) {
        const values = schema.definitions?.ToolsetConfig?.properties[name]?.anyOf?.find(entry => Array.isArray(entry.enum))?.enum;
        if (!values) throw new Error('Packager toolset schema changed; review the compatibility adapter.');
        if (!values.includes(version)) values.push(version);
      }
      return validate(schema, data, options);
    };
    schemaConfigured = true;
  }
}

async function prepareNsisToolset() {
  verifyVersions();
  const { downloadBuilderToolset } = require('app-builder-lib/out/util/electronGet');
  const { version, filename, sha256 } = inventory.nsis;
  const directory = await downloadBuilderToolset({
    releaseName: `nsis@${version}`, filenameWithExt: filename,
    checksums: { [filename]: sha256 }
  });
  // Use the packager's supported directory overrides for the unified bundle;
  // its legacy filename lookup is pinned to the older NSIS 3.12 archive.
  process.env.ELECTRON_BUILDER_NSIS_DIR = directory;
  process.env.ELECTRON_BUILDER_NSIS_RESOURCES_DIR = directory;
  return directory;
}

module.exports = { configureSigningToolset, prepareNsisToolset, verifyVersions };
