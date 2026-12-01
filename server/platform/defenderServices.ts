import fs from 'node:fs/promises';
import path from 'node:path';
import { programDataDir } from '../core/paths';
import { runPowerShellJson } from './processes';
import { defenderServiceOptions, defenderServiceKeys } from '../../shared/defenderServices';
export { defenderServiceOptions, defenderServiceKeys };

// Only these fixed service names can reach SCM. Settings and saved data never
// supply commands, service names, registry paths or executable paths.
export type DefenderServiceState = {
    Name: string; Status: string; StartMode: string; DelayedAutoStart?: boolean; Error?: string;
};
type SavedService = { original: DefenderServiceState; error?: string; attemptedAt?: string };
type Journal = Record<string, SavedService>;
const journalPath = path.join(programDataDir, 'defender-services.json');
let changes: Promise<unknown> = Promise.resolve();
export function serializeDefenderChange<T>(operation: () => Promise<T>): Promise<T> {
    const result = changes.then(operation);
    changes = result.catch(() => {});
    return result;
}

export function defenderServicesStatusScript() {
    return `
$items = foreach ($name in @('WdNisSvc', 'WinDefend', 'MDCoreSvc')) {
    try {
        $service = Get-Service -Name $name -ErrorAction Stop
        $config = Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction Stop
        [ordered]@{ Name=$name; Status=[string]$service.Status; StartMode=[string]$config.StartMode; DelayedAutoStart=($config.DelayedAutoStart -eq $true) }
    } catch { [ordered]@{ Name=$name; Status='Unavailable'; StartMode='Unknown'; Error=$_.Exception.Message } }
}
'CLAMSHIELD_JSON_START'
ConvertTo-Json -InputObject @($items) -Depth 4 -Compress
'CLAMSHIELD_JSON_END'
`;
}

export function defenderServiceChangeScript(name: string, original?: DefenderServiceState) {
    if (!defenderServiceOptions.some(option => option.name === name)) throw new Error('Invalid Defender service.');
    if (original && !['Auto', 'Manual', 'Disabled'].includes(original.StartMode)) throw new Error('Invalid saved service startup mode.');
    const startup = original ? { Auto: 'Automatic', Manual: 'Manual', Disabled: 'Disabled' }[original.StartMode] : 'Disabled';
    return `
$ErrorActionPreference = 'Stop'
$name = '${name}'
$failure = $null
try {
    ${original ? `Set-Service -Name $name -StartupType ${startup} -ErrorAction Stop
    ${original.StartMode === 'Auto' ? `& sc.exe config $name start= ${original.DelayedAutoStart ? 'delayed-auto' : 'auto'} | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not restore delayed automatic startup.' }` : ''}
    ${original.Status === 'Running' ? `Start-Service -Name $name -ErrorAction Stop
    (Get-Service -Name $name).WaitForStatus('Running', [TimeSpan]::FromSeconds(10))` : ''}` : `# Do not force dependent services, terminate processes, change ACLs or bypass PPL.
    $service = Get-Service -Name $name -ErrorAction Stop
    if ($service.Status -ne 'Stopped') {
        Stop-Service -Name $name -ErrorAction Stop
        $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(10))
    }
    Set-Service -Name $name -StartupType Disabled -ErrorAction Stop`}
} catch { $failure = $_.Exception.Message }
try {
    $actual = Get-Service -Name $name -ErrorAction Stop
    $config = Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction Stop
    $verified = ${original ? `($config.StartMode -eq '${original.StartMode}')${original.Status === 'Running' ? " -and ($actual.Status -eq 'Running')" : ''}${original.StartMode === 'Auto' ? ` -and (($config.DelayedAutoStart -eq $true) -eq $${original.DelayedAutoStart ? 'true' : 'false'})` : ''}` : "($actual.Status -eq 'Stopped') -and ($config.StartMode -eq 'Disabled')"}
    $result = [ordered]@{ Name=$name; Status=[string]$actual.Status; StartMode=[string]$config.StartMode; Success=($verified -and -not $failure); Error=$failure }
} catch { $result = [ordered]@{ Name=$name; Status='Unavailable'; StartMode='Unknown'; Success=$false; Error=$_.Exception.Message } }
'CLAMSHIELD_JSON_START'
$result | ConvertTo-Json -Depth 4 -Compress
'CLAMSHIELD_JSON_END'
`;
}

export function createDefenderServiceController(options: {
    file?: string;
    query?: () => Promise<DefenderServiceState[]>;
    change?: (name: string, original?: DefenderServiceState) => Promise<any>;
} = {}) {
    const file = options.file || journalPath;
    const query = options.query || (() => runPowerShellJson(defenderServicesStatusScript()));
    const change = options.change || ((name, original) => runPowerShellJson(defenderServiceChangeScript(name, original)));
    let tail: Promise<unknown> = Promise.resolve();
    async function read(): Promise<Journal> {
        let text: string;
        try { if ((await fs.stat(file)).size > 65536) throw new Error('Defender service backup is too large.'); text = await fs.readFile(file, 'utf8'); }
        catch (error: any) { if (error.code === 'ENOENT') return {}; throw error; }
        const saved = JSON.parse(text);
        if (!saved || typeof saved !== 'object' || Array.isArray(saved)) throw new Error('Invalid Defender service backup.');
        for (const [name, entry] of Object.entries(saved) as [string, SavedService][]) {
            if (!defenderServiceOptions.some(option => option.name === name) || entry?.original?.Name !== name ||
                !['Auto', 'Manual', 'Disabled'].includes(entry.original.StartMode) ||
                !['Running', 'Stopped'].includes(entry.original.Status) ||
                (entry.original.DelayedAutoStart !== undefined && typeof entry.original.DelayedAutoStart !== 'boolean') ||
                (entry.error !== undefined && (typeof entry.error !== 'string' || entry.error.length > 16384)) ||
                (entry.attemptedAt !== undefined && (typeof entry.attemptedAt !== 'string' || entry.attemptedAt.length > 64)))
                throw new Error('Invalid Defender service backup. No service changes were made.');
        }
        return saved;
    }
    async function write(saved: Journal) {
        if (!Object.keys(saved).length) { await fs.unlink(file).catch((error: any) => { if (error.code !== 'ENOENT') throw error; }); return; }
        await fs.mkdir(path.dirname(file), { recursive: true });
        const temporary = file + '.tmp';
        await fs.writeFile(temporary, JSON.stringify(saved, null, 2), { mode: 0o600 });
        await fs.rename(temporary, file);
    }
    async function status(settings: any) {
        const saved = await read();
        const actual = await query();
        return defenderServiceOptions.map(option => ({ ...actual.find(service => service.Name === option.name), Name: option.name,
            RequestedOff: settings[option.key] === true, RestorePending: Boolean(saved[option.name]) && settings[option.key] !== true,
            LastError: saved[option.name]?.error || null, AttemptedAt: saved[option.name]?.attemptedAt || null }));
    }
    function sync(settings: any): Promise<any> {
        // Capture intent now; overlapping UI requests and timer ticks execute in order.
        const desired = Object.fromEntries(defenderServiceOptions.map(option => [option.key, settings[option.key] === true]));
        const work = tail.then(async () => {
            const saved = await read();
            if (!Object.values(desired).some(Boolean) && !Object.keys(saved).length) return { Success: true, Services: [] };
            const actual = await query();
            const results: any[] = [];
            // Restore the antivirus before its network inspection dependency.
            const restoring = [...defenderServiceOptions].reverse().filter(option => !desired[option.key] && saved[option.name]);
            const stopping = defenderServiceOptions.filter(option => desired[option.key]);
            for (const option of [...restoring, ...stopping]) {
                const original = actual.find(service => service.Name === option.name);
                const restore = !desired[option.key];
                const backup = saved[option.name]?.original;
                if (restore && original && !original.Error && original.Status === backup.Status && original.StartMode === backup.StartMode &&
                    Boolean(original.DelayedAutoStart) === Boolean(backup.DelayedAutoStart)) {
                    delete saved[option.name];
                    await write(saved);
                    results.push({ ...original, Success: true });
                    continue;
                }
                if (!restore && !saved[option.name]) {
                    if (!original || original.Error || !['Running', 'Stopped'].includes(original.Status) || !['Auto', 'Manual', 'Disabled'].includes(original.StartMode)) {
                        results.push({ Name: option.name, Success: false, Error: original?.Error || 'Could not read the original service state. No change was attempted.' });
                        continue;
                    }
                    saved[option.name] = { original };
                    // A crash or failed stop must never lose the original startup configuration.
                    await write(saved);
                }
                if (!restore && original?.Status === 'Stopped' && original?.StartMode === 'Disabled') {
                    saved[option.name].error = undefined;
                    await write(saved);
                    results.push({ ...original, Success: true });
                    continue;
                }
                let result;
                try { result = await change(option.name, restore ? saved[option.name].original : undefined); }
                catch (error: any) { result = { Name: option.name, Success: false, Error: error.message }; }
                results.push(result);
                if (restore && result.Success === true) delete saved[option.name];
                else { saved[option.name].error = result.Success === true ? undefined : result.Error || 'Windows did not apply the requested service state.'; saved[option.name].attemptedAt = new Date().toISOString(); }
                await write(saved);
            }
            return { Success: results.every(result => result.Success === true), Services: results };
        });
        tail = work.catch(() => {});
        return work;
    }
    return { sync, status };
}

const controller = createDefenderServiceController();
export const hasDefenderServiceBackup = () => fs.access(journalPath).then(() => true, () => false);
export const syncDefenderServices = (settings: any) => process.platform === 'win32' ? controller.sync(settings) : Promise.resolve({ Success: false, Unsupported: true, Services: [] });
export const getDefenderServicesStatus = (settings: any) => process.platform === 'win32' ? controller.status(settings) : Promise.resolve([]);
