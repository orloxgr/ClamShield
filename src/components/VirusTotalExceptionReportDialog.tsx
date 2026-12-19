import { useState } from "react";
import { localizeText, t, useLanguage } from "../lib/i18n";
import { type ExceptionItem, openReportUrl } from "../lib/exceptionReporting";
import { virusTotalReportUrl } from "../../addons/virustotal/shared/finding";
import Modal from "./Modal";

// VirusTotal is an aggregator. Opening its report is not a false-positive
// submission and must never mark the exception as sent or call clamsubmit.
export default function VirusTotalExceptionReportDialog({ item, report, onClose }: {
    item: ExceptionItem; report: any; onClose: () => void;
}) {
    useLanguage();
    const [error, setError] = useState("");
    const [busy, setBusy] = useState(false);
    const url = virusTotalReportUrl(report.sha256);
    const open = async (target: string) => {
        setBusy(true); setError("");
        try { await openReportUrl(target); }
        catch (e: any) { setError(e.message); }
        finally { setBusy(false); }
    };
    const button = "rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-sm hover:bg-slate-700 disabled:opacity-40";
    return <Modal title={t("exceptions.vt_report.open_report")} onClose={onClose} busy={busy}>
        <div className="space-y-4 overflow-y-auto px-6 py-4">
            <div className="break-all text-sm text-slate-400">{item.path.split(/[\\/]/).pop()}<br/>{report.threatName}</div>
            <p className="text-sm">{t("exceptions.vt_report.guidance")}</p>
            {!url && <p className="text-sm text-amber-200">{t("exceptions.vt_report.hash_missing")}</p>}
            {error && <p role="alert" className="text-sm text-red-200">{localizeText(error)}</p>}
        </div>
        <div className="flex flex-wrap justify-end gap-2 border-t border-slate-800 px-6 py-4">
            {url && <button className={button} disabled={busy} onClick={() => void open(url)}>{t("exceptions.vt_report.open_report")}</button>}
            <button className={button} disabled={busy} onClick={onClose}>{t("common.exception_report_dialog.close")}</button>
        </div>
    </Modal>;
}
