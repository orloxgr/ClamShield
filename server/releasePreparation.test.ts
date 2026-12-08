import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
const { prepareOutputDir } = createRequire(import.meta.url)('../scripts/prepare-release.cjs');

async function fixture(t: any) {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), 'clamshield-build-cleanup-'));
    t.after(async () => {
        assert.equal(path.dirname(path.resolve(root)), path.resolve(os.tmpdir()));
        assert.ok(path.basename(root).startsWith('clamshield-build-cleanup-'));
        await fs.rm(root, { recursive: true, force: true });
    });
    return root;
}

test('release preparation clears only the selected generated directory, preserving installations and other releases', async t => {
    const root = await fixture(t);
    await fs.writeFile(path.join(root, 'package.json'), JSON.stringify({ version: '1.4.9' }));
    const files = ['installed/ClamShield.exe', 'release/1.4.8/win-unpacked/ClamShield.exe', 'release/1.4.9/ClamShield-Setup-1.4.9.exe', 'release/1.4.9/win-unpacked/ClamShield.exe'];
    for (const name of files) {
        await fs.mkdir(path.dirname(path.join(root, name)), { recursive: true });
        await fs.writeFile(path.join(root, name), name);
    }
    await prepareOutputDir(root);
    for (const name of files.slice(0, -1)) assert.equal(await fs.readFile(path.join(root, name), 'utf8'), name);
    await assert.rejects(fs.stat(path.join(root, 'release/1.4.9/win-unpacked')), { code: 'ENOENT' });
});

test('release preparation refuses path traversal and linked output before deleting files', async t => {
    const root = await fixture(t);
    const retained = path.join(root, 'retained');
    await fs.mkdir(retained);
    await fs.writeFile(path.join(retained, 'keep.txt'), 'retained');
    await fs.writeFile(path.join(root, 'package.json'), JSON.stringify({ version: '../retained' }));
    await assert.rejects(prepareOutputDir(root), /Invalid release version/);
    await fs.writeFile(path.join(root, 'package.json'), JSON.stringify({ version: '1.4.9' }));
    await fs.symlink(retained, path.join(root, 'release'), process.platform === 'win32' ? 'junction' : 'dir');
    await assert.rejects(prepareOutputDir(root), /Linked release output/);
    assert.equal(await fs.readFile(path.join(retained, 'keep.txt'), 'utf8'), 'retained');
});
