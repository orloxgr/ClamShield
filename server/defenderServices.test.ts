import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createDefenderServiceController, defenderServiceChangeScript } from './platform/defenderServices';
import { defenderServiceKeys } from '../shared/defenderServices';
import { testModule } from './testModule';

async function fixture(t: any) {
    const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'clamshield-services-'));
    t.after(() => fs.rm(directory, { recursive: true, force: true }));
    return { file: path.join(directory, 'backup.json') };
}
const running = { Name: 'WinDefend', Status: 'Running', StartMode: 'Auto', DelayedAutoStart: true };
const off = { ...running, Status: 'Stopped', StartMode: 'Disabled' };
const selected = { defenderKeepAntivirusServiceStopped: true };

test('default configuration never queries or modifies Windows services', async t => {
    const f = await fixture(t);
    const controller = createDefenderServiceController({ ...f, query: async () => { assert.fail('Unexpected service query'); }, change: async () => { assert.fail('Unexpected change'); } });
    assert.equal((await controller.sync({})).Success, true);
});

test('original configuration is durable before stop; a new controller restores it after restart', async t => {
    const f = await fixture(t);
    const first = createDefenderServiceController({ ...f, query: async () => [running], change: async () => {
        assert.deepEqual(JSON.parse(await fs.readFile(f.file, 'utf8')).WinDefend.original, running);
        return { ...off, Success: true };
    } });
    assert.equal((await first.sync(selected)).Success, true);
    const second = createDefenderServiceController({ ...f, query: async () => [off], change: async (name, original) => {
        assert.equal(name, 'WinDefend'); assert.deepEqual(original, running);
        return { ...running, Success: true };
    } });
    assert.equal((await second.sync({})).Success, true);
    await assert.rejects(fs.stat(f.file), { code: 'ENOENT' });
});

test('access denied stays a failure with a running service; clearing untouched intent makes no service change', async t => {
    const f = await fixture(t); let changes = 0;
    const controller = createDefenderServiceController({ ...f, query: async () => [running], change: async () => { changes++; return { ...running, Success: false, Error: 'Access denied' }; } });
    assert.equal((await controller.sync(selected)).Success, false);
    const state = (await controller.status(selected)).find(service => service.Name === 'WinDefend');
    assert.equal(state?.Status, 'Running'); assert.equal(state?.LastError, 'Access denied'); assert.equal(state?.RequestedOff, true);
    assert.equal((await controller.sync({})).Success, true);
    assert.equal(changes, 1);
});

test('partial stop failure preserves restoration data and periodic retry repairs the disabled startup', async t => {
    const f = await fixture(t); let actual = running; let calls = 0;
    const controller = createDefenderServiceController({ ...f, query: async () => [actual], change: async () => {
        calls++;
        if (calls === 1) { actual = { ...running, Status: 'Stopped' }; return { ...actual, Success: false, Error: 'Startup change blocked' }; }
        actual = off; return { ...off, Success: true };
    } });
    assert.equal((await controller.sync(selected)).Success, false);
    assert.equal((await controller.sync(selected)).Success, true);
    assert.deepEqual(JSON.parse(await fs.readFile(f.file, 'utf8')).WinDefend.original, running);
    assert.equal((await controller.sync(selected)).Success, true);
    assert.equal(calls, 2, 'already disabled services must not receive redundant mutations');
});

test('bad backup data and unreadable initial service state cannot trigger changes', async t => {
    const f = await fixture(t);
    const controller = createDefenderServiceController({ ...f, query: async () => [{ ...running, Error: 'Cannot read service' }], change: async () => { assert.fail('Unexpected change'); } });
    assert.equal((await controller.sync(selected)).Success, false);
    await fs.writeFile(f.file, JSON.stringify({ 'UnrelatedService': { original: running } }));
    await assert.rejects(controller.sync({}), /Invalid Defender service backup/);
    assert.throws(() => defenderServiceChangeScript("WinDefend'; Write-Output bad"), /Invalid Defender service/);
});

test('overlapping stop and restore requests execute in order with the first backup preserved', async t => {
    const f = await fixture(t); let actual = running; const actions: string[] = [];
    const controller = createDefenderServiceController({ ...f, query: async () => [actual], change: async (_name, original) => {
        actions.push(original ? 'restore' : 'stop'); await new Promise(resolve => setTimeout(resolve, 10));
        actual = original ? { ...running, ...original } : off; return { ...actual, Success: true };
    } });
    const results = await Promise.all([controller.sync(selected), controller.sync({})]);
    assert.ok(results.every(result => result.Success)); assert.deepEqual(actions, ['stop', 'restore']); assert.equal(actual.Status, 'Running');
});

test('real PowerShell verifies both service state and startup type and reports a protected-service refusal', { skip: process.platform !== 'win32', timeout: 15000 }, () => {
    // Override every mutating service command. No installed service is touched.
    const mock = `
$ProgressPreference='SilentlyContinue'
$script:mode='Auto'
$script:svc=[pscustomobject]@{Status='Running'}
$script:svc | Add-Member ScriptMethod WaitForStatus { param($value,$timeout) if ($this.Status -ne $value) { throw 'Still running' } }
function Get-Service { $script:svc }
function Get-CimInstance { [pscustomobject]@{StartMode=$script:mode} }
function Stop-Service { $script:svc.Status='Stopped' }
function Set-Service { $script:mode='Disabled' }
`;
    const execute = (prefix: string) => {
        const script = prefix + defenderServiceChangeScript('WinDefend');
        const output = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], { encoding: 'utf8', windowsHide: true, stdio: 'pipe' });
        return JSON.parse(output.split('CLAMSHIELD_JSON_START')[1].split('CLAMSHIELD_JSON_END')[0]);
    };
    assert.equal(execute(mock).Success, true);
    const refused = execute(mock + "function Stop-Service { throw 'Access denied by protected service' }\n");
    assert.equal(refused.Success, false); assert.equal(refused.Status, 'Running'); assert.equal(refused.StartMode, 'Auto'); assert.match(refused.Error, /Access denied/);
    const falseStop = execute(mock + 'function Stop-Service {}\n');
    assert.equal(falseStop.Success, false); assert.equal(falseStop.Status, 'Running');
});

test('periodic service enforcement starts on launch, retries and never overlaps', async () => {
    let tick: () => Promise<void>; let changes = 0; let release: () => void;
    let held = false;
    const worker = testModule('server/platform/defenderWorker.ts', {
        './defender': { autoDisableDefender: async () => { assert.fail('Legacy preference pause is not selected'); } },
        './defenderServices': { defenderServiceKeys, hasDefenderServiceBackup: async () => false, serializeDefenderChange: (fn: any) => fn(),
            syncDefenderServices: async () => { changes++; if (held) await new Promise<void>(resolve => { release = resolve; }); return { Success: true }; } }
    }, { setInterval(fn: any) { tick = fn; return { unref() {} }; }, clearInterval() {} });
    const context: any = { settings: selected, defenderTimer: null };
    const schedule = worker.createScheduleDefenderEnforcement(context);
    await schedule(true); assert.equal(changes, 1);
    held = true;
    const pending = tick!(); await tick!(); assert.equal(changes, 2);
    release!(); await pending;
    held = false; await tick!(); assert.equal(changes, 3);
});

test('Restore Defender cancels all persisted stop choices before restoring; partial restoration stays a failure', async () => {
    let handler: any; const steps: string[] = []; let saved: any;
    const route = testModule('modules/settings/server/routes/postApiRestoreDefender.ts', {
        '../service': { saveConfig: async (settings: any) => { saved = settings; steps.push('saved'); } },
        '../../../../server/platform/defender': { restoreDefenderPreferences: async () => { steps.push('preferences'); return { Success: true }; } },
        '../../../../server/platform/defenderServices': { defenderServiceKeys, serializeDefenderChange: (fn: any) => fn(),
            syncDefenderServices: async () => { steps.push('services'); return { Success: false, Services: [{ Success: false, Error: 'Restoration blocked' }] }; } }
    });
    const context = { settings: { ...selected, autoDisableDefender: true }, scheduleDefenderEnforcement: async () => { steps.push('timer'); } };
    route.registerPostApiRestoreDefender({ post(_path: string, fn: any) { handler = fn; } }, context);
    let status: number; let body: any;
    await handler({}, { status(code: number) { status = code; return this; }, json(value: any) { body = value; } });
    assert.equal(saved.autoDisableDefender, false);
    for (const key of defenderServiceKeys) assert.equal(saved[key], false);
    assert.deepEqual(steps, ['saved', 'timer', 'services', 'preferences']);
    assert.equal(status!, 409); assert.equal(body.success, false); assert.equal(body.Message, 'Restoration blocked');
});

test('a protected service refusing to stop cannot turn off the existing scanning-pause enforcement', async () => {
    let pauses = 0;
    const worker = testModule('server/platform/defenderWorker.ts', {
        './defender': { autoDisableDefender: async () => { pauses++; } },
        './defenderServices': { defenderServiceKeys, hasDefenderServiceBackup: async () => true,
            getDefenderServicesStatus: async () => [{ Name: 'WinDefend', Status: 'Running', StartMode: 'Auto' }],
            serializeDefenderChange: (fn: any) => fn(), syncDefenderServices: async () => ({ Success: false, Services: [] }) }
    }, { console: { warn() {} }, setInterval() { return { unref() {} }; }, clearInterval() {} });
    await worker.createScheduleDefenderEnforcement({ settings: { ...selected, autoDisableDefender: true }, defenderTimer: null })(true);
    assert.equal(pauses, 1);
});

test('service-setting requests persist explicit intent without reporting a refused stop as applied', async () => {
    let handler: any; let saved: any;
    const route = testModule('modules/settings/server/routes/postApiSettings.ts', {
        '../service': { saveConfig: async (settings: any) => { saved = settings; } },
        '../validation': { normalizeSettingsPatch: () => ({ patch: selected, unknownKeys: [], rejectedKeys: [] }) },
        '../../../../server/platform/defenderServices': { defenderServiceKeys, serializeDefenderChange: (fn: any) => fn(),
            syncDefenderServices: async () => ({ Success: false, Services: [{ ...running, Success: false, Error: 'Access denied' }] }) }
    });
    route.registerPostApiSettings({ post(_path: string, fn: any) { handler = fn; } }, { settings: {}, scheduleDefenderEnforcement: async () => {} });
    let result: any;
    await handler({ body: selected }, { json(body: any) { result = body; }, status() { return this; } });
    assert.equal(saved.defenderKeepAntivirusServiceStopped, true);
    assert.equal(result.success, true, 'preference saved'); assert.equal(result.defenderServices.Success, false, 'service not stopped');
});
