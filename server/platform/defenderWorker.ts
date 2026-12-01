import { englishText } from "../../shared/localization/runtime";
import { normalizePositiveNumber } from "../../modules/settings/server/validation";
import { ApplicationContext } from "../core/applicationContext";
import { autoDisableDefender } from "./defender";
import { defenderServiceKeys, getDefenderServicesStatus, hasDefenderServiceBackup, serializeDefenderChange, syncDefenderServices } from './defenderServices';
export function createScheduleDefenderEnforcement(context: Pick<ApplicationContext, "defenderTimer" | "settings">) {
    let running = false;
    const enforce = async () => {
        if (running) return;
        running = true;
        try {
            await serializeDefenderChange(async () => {
                // A refused service stop must not disable the existing scanning-pause policy.
                if (context.settings.autoDisableDefender) {
                    const antivirus = context.settings.defenderKeepAntivirusServiceStopped
                        ? (await getDefenderServicesStatus(context.settings).catch(() => [])).find(service => service.Name === 'WinDefend') : null;
                    if (antivirus?.Status !== 'Stopped' || antivirus?.StartMode !== 'Disabled') await autoDisableDefender();
                }
                const result = await syncDefenderServices(context.settings);
                if (!result.Success && !result.Unsupported)
                    console.warn('Defender service changes were not fully applied:', result.Services);
            });
        } catch (error: any) {
            console.warn(englishText("backend.platform.scheduled_defender_pause_failed"), error.message);
        } finally { running = false; }
    };
    return async (runNow = true) => {
        if (context.defenderTimer)
            clearInterval(context.defenderTimer);
        context.defenderTimer = null;
        if (!context.settings.autoDisableDefender && !defenderServiceKeys.some(key => context.settings[key] === true) && !await hasDefenderServiceBackup())
            return;
        if (runNow) await enforce();
        const intervalMinutes = normalizePositiveNumber(context.settings.defenderEnforceIntervalMinutes, 5, 1, 1440);
        context.defenderTimer = setInterval(enforce, intervalMinutes * 60 * 1000);
        context.defenderTimer.unref?.();
    };
}
