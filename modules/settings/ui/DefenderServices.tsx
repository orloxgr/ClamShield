import { useEffect, useState } from 'react';
import { t } from '../../../src/lib/i18n';
import { defenderServiceOptions } from '../../../shared/defenderServices';

export default function DefenderServices({ settings, services, onSaved, onRefresh }: {
    settings: any; services: any[]; onSaved: (patch: Record<string, boolean>) => void; onRefresh: () => Promise<any>;
}) {
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [failedServices, setFailedServices] = useState<any[]>([]);
    const hasIntent = defenderServiceOptions.some(option => settings[option.key] === true);
    const restoring = services.some(service => service.RestorePending);
    useEffect(() => { if (!hasIntent && !restoring) { setError(null); setFailedServices([]); } }, [hasIntent, restoring]);
    async function configure(key?: string, value?: boolean) {
        setBusy(true); setError(null);
        try {
            // Retry sends the same requested values; the server verifies them again.
            const patch = key ? { [key]: value === true } : Object.fromEntries(defenderServiceOptions.map(option => [option.key, settings[option.key] === true]));
            const response = await fetch('/api/settings', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(patch) });
            const data = await response.json();
            if (!response.ok || !data.success) throw new Error(data.error || t('settings.settings_save_failed'));
            onSaved(patch);
            const result = data.defenderServices;
            setFailedServices(result?.Services?.filter((service: any) => service.Success !== true) || []);
            if (result?.Success !== true) setError(result?.Error || t('settings.defender_services_incomplete'));
            await onRefresh();
        } catch (failure: any) { setError(failure.message); }
        finally { setBusy(false); }
    }
    return <div className="space-y-3 border-t border-slate-800 pt-4" data-defender-services>
        <div className="flex items-center justify-between gap-3">
            <h4 className="text-sm font-medium text-slate-200">{t('settings.defender_services')}</h4>
            <button type="button" disabled={busy} onClick={() => configure()} className="text-xs px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-50">{t(busy ? 'settings.defender_services_applying' : 'settings.defender_services_retry')}</button>
        </div>
        <p className="text-xs text-slate-400">{t('settings.defender_services_help')}</p>
        {defenderServiceOptions.map(option => {
            const service = services.find(item => item.Name === option.name);
            const off = service?.Status === 'Stopped' && service?.StartMode === 'Disabled';
            const issue = service?.LastError || service?.Error;
            return <div key={option.name} className="rounded-lg border border-slate-800 p-3 text-xs space-y-2">
                <div className="flex justify-between gap-3 items-center">
                    <div className="min-w-0"><div className="text-slate-200 font-medium">{t(option.label)}</div><div className="text-slate-500 mt-1">{option.name}</div></div>
                    <span data-service-state={option.name} className={off ? 'text-emerald-400' : 'text-amber-300'}>{t(off ? 'settings.defender_service_off' : service?.Status === 'Running' ? 'settings.defender_service_running' : service?.Status === 'Stopped' ? 'settings.defender_service_stopped' : 'settings.defender_service_unavailable')}</span>
                </div>
                <label className="flex justify-between items-center gap-3 text-slate-300">
                    {t('settings.defender_service_keep_stopped')}
                    <input type="checkbox" aria-label={option.name} checked={settings[option.key] === true} disabled={busy} onChange={event => configure(option.key, event.target.checked)} className="w-4 h-4 rounded border-slate-600 bg-slate-800 text-indigo-500"/>
                </label>
                {service?.RestorePending && <p className="text-amber-300">{t('settings.defender_service_restore_pending')}</p>}
                {issue && <p className="text-amber-300 break-words">{issue}</p>}
            </div>;
        })}
        {error && <div role="alert" className="text-xs text-amber-300 space-y-1"><p>{error}</p>{failedServices.map(service => <p key={service.Name}>{service.Name}: {service.Error}</p>)}</div>}
    </div>;
}
