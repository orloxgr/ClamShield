import type { ApplicationContext } from "../../../../server/core/applicationContext";
import { ensureAppStateReady } from "../../../../server/core/database/migrations";
import { getAppStateDb } from "../../../../server/core/database/schema";
import { createClamSubmitService } from "../clamSubmit";
import { englishText } from "../../../../shared/localization/runtime";

export function registerClamSubmitRoutes(app: any, context: ApplicationContext) {
    const service = createClamSubmitService({ getDb: getAppStateDb, getSettings: () => context.settings });
    app.get("/api/exceptions/clamsubmit-contact", async (_req: any, res: any) => {
        try { await ensureAppStateReady(); res.json({ success: true, contact: service.contact() }); }
        catch { res.status(500).json({ success: false, error: englishText("exceptions.clamsubmit.contact_load_failed") }); }
    });
    app.post("/api/exceptions/clamsubmit", async (req: any, res: any) => {
        try {
            await ensureAppStateReady();
            const report = await service.submit(String(req.body?.path || ""), req.body?.contact);
            res.json({ success: true, report });
        } catch (error: any) { res.status(400).json({ success: false, error: error.message,
            ...(error.diagnostic ? { diagnostic: error.diagnostic } : {}) }); }
    });
}
