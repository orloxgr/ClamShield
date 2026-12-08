const fs = require("fs/promises");
const path = require("path");

async function prepareOutputDir(root = path.resolve(__dirname, "..")) {
  const pkg = JSON.parse(await fs.readFile(path.join(root, "package.json"), "utf8"));
  if (!/^\d+\.\d+\.\d+$/.test(pkg.version)) throw new Error("Invalid release version; output cleanup refused.");
  const releaseDir = path.resolve(root, "release");
  const unpackedDir = path.join(releaseDir, pkg.version, "win-unpacked");
  // Only generated output for this version may be removed. In particular,
  // building an installer must not terminate an installed antivirus by name.
  for (const directory of [releaseDir, path.dirname(unpackedDir), unpackedDir]) {
    const info = await fs.lstat(directory).catch(error => {
      if (error.code === "ENOENT") return null;
      throw error;
    });
    if (info?.isSymbolicLink()) throw new Error("Linked release output; cleanup refused.");
  }
  await fs.rm(unpackedDir, { recursive: true, force: true });
}

module.exports = { prepareOutputDir };
if (require.main === module && process.platform === "win32") {
  prepareOutputDir().catch(error => {
    console.error(`Release preparation failed: ${error.message}. Close any application running from this version's win-unpacked directory and retry.`);
    process.exitCode = 1;
  });
}
