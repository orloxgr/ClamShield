import { useEffect, useRef, useState } from "react";
import { localizeText, t, useLanguage } from "../lib/i18n";
import { exceptionApi, type ExceptionItem } from "../lib/exceptionReporting";
import Modal from "./Modal";

const text = (key: string) => t(`exceptions.clamsubmit.${key}`);
const button = "rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-sm hover:bg-slate-700 disabled:opacity-40";

// Mounted only by the user's Direct submit action, never by report preview or Details.
export default function ClamSubmitDialog({ item, report, onClose, onBack, onUpdate }: {
    item: ExceptionItem; report: any; onClose: () => void;
    onUpdate: (path: string, report: any) => void; onBack: () => void;
}) {
    useLanguage();
    const [contact, setContact] = useState({ name: "", email: "" });
    const [phase, setPhase] = useState<"loading" | "contact" | "sending" | "success" | "error">(report.clamSubmitSubmittedAt ? "success" : "loading");
    const [error, setError] = useState("");
    const [diagnostic, setDiagnostic] = useState<any>(null);
    const [warning, setWarning] = useState(report.clamSubmitStatusWarning || "");
    const [contactLoaded, setContactLoaded] = useState(false);
    const initialized = useRef(false), sending = useRef(false);
    const eligible = String(report.engine).toLowerCase() === "clamav"
        && typeof report.threatName === "string" && report.threatName.trim().length > 0
        && report.threatName.length <= 1024 && !/[\x00-\x1f\x7f]/.test(report.threatName)
        && !/\.UNOFFICIAL$|^VirusTotal[: ]/i.test(report.threatName);
    const submit = async (sender: typeof contact) => {
        if (sending.current) return;
        sending.current = true;
        setPhase("sending"); setError(""); setDiagnostic(null);
        try {
            const data = await exceptionApi("/api/exceptions/clamsubmit", { path: item.path, contact: sender });
            if (data.report?.reportStatus !== "submitted" || !data.report?.clamSubmitSubmittedAt) throw new Error(text("failed"));
            onUpdate(item.path, data.report);
            setWarning(data.report.clamSubmitStatusWarning || "");
            setPhase("success");
        } catch (e: any) { setError(e.message); setDiagnostic(e.diagnostic || null); setPhase("error"); }
        finally { sending.current = false; }
    };
    const loadContact = async () => {
        setPhase("loading"); setError("");
        try {
            const data = await exceptionApi("/api/exceptions/clamsubmit-contact");
            if (typeof data.contact?.name !== "string" || typeof data.contact?.email !== "string") throw new Error(text("contact_load_failed"));
            setContact(data.contact);
            setContactLoaded(true);
            if (data.contact.name && data.contact.email) await submit(data.contact);
            else setPhase("contact");
        } catch (e: any) { setError(e.message); setPhase("error"); }
    };
    useEffect(() => {
        // Ref survives StrictMode's effect replay. The backend also coalesces
        // duplicate requests and remembers confirmed submissions.
        if (initialized.current) return;
        initialized.current = true;
        if (!report.clamSubmitSubmittedAt && eligible) void loadContact();
    }, []);
    const busy = eligible && (phase === "loading" || phase === "sending");
    const needsContact = phase === "contact" || (phase === "error" && contactLoaded);
    return <Modal title={text("direct_submit")} onClose={onClose} busy={busy}>
        <div className="space-y-4 overflow-y-auto px-6 py-4">
            <div className="break-all text-sm text-slate-400">{item.path.split(/[\\/]/).pop()}<br/>{report.threatName}</div>
            {!eligible ? <p role="alert" className="text-amber-200">{text("official_only")}</p> : <>
                {phase === "loading" && <p role="status">{t("common.exception_report_dialog.preparing_report_preview")}</p>}
                {phase === "sending" && <p role="status">{text("sending")}</p>}
                {phase === "success" && <p role="status" className="text-emerald-200">{text("success")}</p>}
                {warning && <p role="status" className="text-amber-200">{localizeText(warning)}</p>}
                {error && <p role="alert" className="text-red-200">{localizeText(error)}</p>}
                {error && diagnostic && <details className="text-xs text-slate-400">
                    <summary className="cursor-pointer">{t("common.ui_error_boundary.technical_details")}</summary>
                    <pre className="mt-2 overflow-auto whitespace-pre-wrap break-all">{JSON.stringify(diagnostic, null, 2)}</pre>
                </details>}
                {needsContact && <form id="clamsubmit-contact" className="space-y-3" onSubmit={e => { e.preventDefault(); void submit(contact); }}>
                    <label className="block text-sm" htmlFor="clamsubmit-name">{text("name")}
                        <input id="clamsubmit-name" required autoComplete="name" maxLength={256} value={contact.name} onChange={e => setContact({ ...contact, name: e.target.value })} className="mt-1 block w-full rounded border border-slate-700 bg-slate-900 p-2"/>
                    </label>
                    <label className="block text-sm" htmlFor="clamsubmit-email">{text("email")}
                        <input id="clamsubmit-email" required type="email" autoComplete="email" maxLength={254} value={contact.email} onChange={e => setContact({ ...contact, email: e.target.value })} className="mt-1 block w-full rounded border border-slate-700 bg-slate-900 p-2"/>
                    </label>
                </form>}
            </>}
        </div>
        <div className="flex justify-end gap-2 border-t border-slate-800 px-6 py-4">
            <button className={`${button} mr-auto`} disabled={busy} onClick={onBack}>{text("back_to_report")}</button>
            {eligible && needsContact && <button className={`${button} text-emerald-200`} type="submit" form="clamsubmit-contact">{phase === "error" ? text("retry") : text("direct_submit")}</button>}
            {eligible && phase === "error" && !needsContact && <button className={button} onClick={() => void loadContact()}>{text("retry")}</button>}
            <button className={button} disabled={busy} onClick={onClose}>{t("common.exception_report_dialog.close")}</button>
        </div>
    </Modal>;
}
