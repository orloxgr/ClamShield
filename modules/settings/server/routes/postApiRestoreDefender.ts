import { ApplicationContext } from "../../../../server/core/applicationContext";
import { restoreDefenderPreferences } from "../../../../server/platform/defender";
import { defenderServiceKeys, serializeDefenderChange, syncDefenderServices } from '../../../../server/platform/defenderServices';
import { saveConfig } from '../service';
export function registerPostApiRestoreDefender(app: any, context: ApplicationContext) {
    app.post("/api/restore-defender", async (req, res) => {
        try {
            const settings = { ...context.settings, autoDisableDefender: false,
                ...Object.fromEntries(defenderServiceKeys.map(key => [key, false])) };
            await saveConfig(settings, { keys: ['autoDisableDefender', ...defenderServiceKeys] });
            context.settings = settings;
            await context.scheduleDefenderEnforcement(false);
            const { services, result } = await serializeDefenderChange(async () => ({ services: await syncDefenderServices(settings), result: await restoreDefenderPreferences() }));
            const success = services.Success === true && result.Success === true;
            res.status(success ? 200 : 409).json({ ...result, Success: success, success, settings, Services: services.Services,
                Message: success ? result.Message : services.Services.find((service: any) => service.Success !== true)?.Error || result.Message });
        }
        catch (e: any) {
            res.status(500).json({ error: e.message });
        }
    });
}
