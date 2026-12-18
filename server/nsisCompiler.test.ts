import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { spawnSync } from 'node:child_process';

const require = createRequire(import.meta.url);
const { nativeNsisCommand } = require('../scripts/run-electron-builder.cjs');

test('reviewed current toolsets pass schema validation without allowing unknown versions or options', () => {
    require('../scripts/build-toolsets.cjs').configureSigningToolset();
    const { validateSchema } = require('app-builder-lib/out/util/config/schemaValidator');
    const schema = require('app-builder-lib/scheme.json');
    const configured = require('../package.json').build.toolsets;
    assert.doesNotThrow(() => validateSchema(schema, { toolsets: configured }));
    assert.throws(() => validateSchema(schema, { toolsets: { ...configured, nsis: '999.0.0' } }), /Invalid configuration/);
    assert.throws(() => validateSchema(schema, { toolsets: configured, unrecognizedOption: true }), /Invalid configuration/);
});

test('NSIS uses the verified bundle executable and its resource directory without a batch shell', t => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'clamshield-nsis-'));
    t.after(() => {
        assert.equal(path.dirname(path.resolve(root)), path.resolve(os.tmpdir()));
        assert.ok(path.basename(root).startsWith('clamshield-nsis-'));
        fs.rmSync(root, { recursive: true, force: true });
    });
    const tool = { path: path.join(root, 'makensis.cmd'), env: { RETAIN: 'value', NSISDIR: 'wrong' } };
    assert.throws(() => nativeNsisCommand(tool), /ENOENT/);
    const directory = path.join(root, 'windows');
    fs.mkdirSync(directory);
    fs.writeFileSync(path.join(directory, 'makensis.exe'), 'fixture');
    const result = nativeNsisCommand(tool);
    assert.equal(result.path, path.join(directory, 'makensis.exe'));
    assert.deepEqual(result.env, { RETAIN: 'value', NSISDIR: directory });
    assert.equal(tool.env.NSISDIR, 'wrong');
    const direct = { path: '/usr/bin/makensis', env: { EXISTING: 'value' } };
    assert.equal(nativeNsisCommand(direct), direct);
});

test('Windows native NSIS compiler preserves quoted installer commands', { skip: process.platform !== 'win32' }, async t => {
    // Use the same checksum-verified bundle resolution as the actual build.
    const savedDirectory = process.env.ELECTRON_BUILDER_NSIS_DIR;
    const savedResources = process.env.ELECTRON_BUILDER_NSIS_RESOURCES_DIR;
    t.after(() => {
        if (savedDirectory === undefined) delete process.env.ELECTRON_BUILDER_NSIS_DIR;
        else process.env.ELECTRON_BUILDER_NSIS_DIR = savedDirectory;
        if (savedResources === undefined) delete process.env.ELECTRON_BUILDER_NSIS_RESOURCES_DIR;
        else process.env.ELECTRON_BUILDER_NSIS_RESOURCES_DIR = savedResources;
    });
    await require('../scripts/build-toolsets.cjs').prepareNsisToolset();
    const { getMakeNsisPath } = require('app-builder-lib/out/toolsets/windows');
    const tool = nativeNsisCommand(await getMakeNsisPath(require('../scripts/build-toolsets.json').nsis.version));
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'clamshield-nsis-quotes-'));
    t.after(() => {
        assert.equal(path.dirname(path.resolve(root)), path.resolve(os.tmpdir()));
        assert.ok(path.basename(root).startsWith('clamshield-nsis-quotes-'));
        fs.rmSync(root, { recursive: true, force: true });
    });
    const output = path.join(root, 'installer with spaces.exe');
    const result = spawnSync(tool.path, ['-WX', '-INPUTCHARSET', 'UTF8', '-XName "ClamShield test"', `-XOutFile "${output}"`, '-'], {
        input: 'Section\nDetailPrint "quoted compiler test"\nSectionEnd\n',
        env: { ...process.env, ...tool.env }, encoding: 'utf8', windowsHide: true, timeout: 30000
    });
    assert.equal(result.error, undefined);
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.ok(fs.statSync(output).size > 0);
});
