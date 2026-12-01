import { ApplicationContext } from "../../../../server/core/applicationContext";
import { getDefenderStatus } from "../../../../server/platform/defender";
import { getDefenderServicesStatus } from '../../../../server/platform/defenderServices';
export function registerGetApiDefenderStatus(app: any, context: ApplicationContext) {
    app.get("/api/defender-status", async (req, res) => {
        try {
            const [status, services] = await Promise.all([getDefenderStatus(), getDefenderServicesStatus(context.settings)]);
            res.json({ ...status, Services: services });
        }
        catch (e: any) {
            res.status(500).json({ error: e.message });
        }
    });
}
