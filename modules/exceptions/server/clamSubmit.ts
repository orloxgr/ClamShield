import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import { hashFile } from "../../../server/core/utils";
import { normalizedStatePath, parseAppStateJson } from "../../../server/core/database/values";
import { insertExceptionReportRow } from "./rows";
import { getFalsePositiveProvider } from "./reports";
import { englishText } from "../../../shared/localization/runtime";
import { ensureAppTempDir } from "../../../server/platform/processes";

type Contact = { name: string; email: string };
const message = (key: string) => englishText(`exceptions.clamsubmit.${key}`);

export function clamSubmitEligible(report: any) {
    return String(report?.engine || "").toLowerCase() === "clamav"
        && getFalsePositiveProvider(report).id === "clamav"
        && typeof report.threatName === "string" && report.threatName.trim().length > 0
        && report.threatName.length <= 1024 && !/[\x00-\x1f\x7f]/.test(report.threatName)
        && !/\.UNOFFICIAL$|^VirusTotal[: ]/i.test(report.threatName);
}

export function validateClamSubmitContact(value: any): Contact {
    const name = typeof value?.name === "string" ? value.name.trim() : "";
    const email = typeof value?.email === "string" ? value.email.trim() : "";
    if (!name || name.length > 256 || /[\x00-\x1f\x7f]/.test(name)
        || email.length > 254 || !/^[^\s@\x00-\x1f\x7f]+@[^\s@\x00-\x1f\x7f]+\.[^\s@\x00-\x1f\x7f]+$/.test(email))
        throw new Error(message("contact_required"));
    return { name, email };
}

export function clamSubmitProcessFailure(output: string, exitCode: number | null,
    reason: "timeout" | "output_limit" | "spawn" | "" = "") {
    const response = /Unexpected (report form|presigned POST|S3 upload|report submission) HTTP status:\s*(\d{3})/i.exec(output);
    const http = response?.[2] || /HTTP(?:\/[\d.]+)?(?:\s+status)?[:\s]+(\d{3})/i.exec(output)?.[1];
    const httpStatus = http ? Number(http) : null;
    const stage = response ? ({ "report form": "REPORT_FORM", "presigned post": "PREPARE_UPLOAD",
        "s3 upload": "UPLOAD_FILE", "report submission": "SUBMIT_REPORT" } as Record<string, string>)[response[1].toLowerCase()] : "PROCESS";
    const blocked = httpStatus === 403 || /forbidden|cloudflare/i.test(output);
    const formChanged = /Report form does not contain (?:an authenticity token|a CSRF token)/i.test(output);
    const code = reason ? `CLAMSUBMIT_${reason.toUpperCase()}` : httpStatus ? `CLAMSUBMIT_HTTP_${httpStatus}`
        : formChanged ? "CLAMSUBMIT_FORM_INVALID" : /certificate|ssl|tls/i.test(output) ? "CLAMSUBMIT_TLS_ERROR"
        : /resolve|connect|network/i.test(output) ? "CLAMSUBMIT_CONNECTION_ERROR" : "CLAMSUBMIT_UNCONFIRMED";
    // Never return or log process arguments, raw output, cookies, CSRF tokens,
    // signed upload fields, sample paths, names or email addresses.
    const diagnostic = { code, stage, exitCode, ...(httpStatus ? { httpStatus } : {}) };
    return Object.assign(new Error(message(reason === "timeout" ? "timeout" : reason === "spawn" ? "tool_unavailable"
        : blocked ? "blocked" : "failed")), { diagnostic });
}

export function runClamSubmit(executable: string, args: string[], timeoutMs = 90_000): Promise<void> {
    return new Promise((resolve, reject) => {
        let output = "", failed: "timeout" | "output_limit" | "" = "", settled = false;
        const fail = (error: ReturnType<typeof clamSubmitProcessFailure>) => {
            if (settled) return;
            settled = true;
            console.error("[clamsubmit]", JSON.stringify(error.diagnostic));
            reject(error);
        };
        const child = spawn(executable, args, { shell: false, windowsHide: true,
            cwd: path.dirname(executable), stdio: ["ignore", "pipe", "pipe"] });
        const timer = setTimeout(() => { failed = "timeout"; child.kill(); }, timeoutMs);
        const collect = (chunk: Buffer) => {
            if (output.length + chunk.length > 64 * 1024) {
                failed = "output_limit"; child.kill();
            } else output += chunk.toString();
        };
        child.stdout.on("data", collect);
        child.stderr.on("data", collect);
        child.once("error", () => { clearTimeout(timer); fail(clamSubmitProcessFailure("", null, "spawn")); });
        child.once("close", code => {
            clearTimeout(timer);
            if (settled) return;
            if (!failed && code === 0 && /\bSubmission success!/.test(output)) { settled = true; resolve(); }
            else fail(clamSubmitProcessFailure(output, code, failed));
        });
    });
}

export function createClamSubmitService(deps: {
    getDb: () => any;
    getSettings: () => any;
    run?: typeof runClamSubmit;
    getTemporaryRoot?: () => Promise<string>;
}) {
    const pending = new Map<string, Promise<any>>();
    const confirmed = new Map<string, any>();
    const db = () => {
        const database = deps.getDb();
        database.exec("CREATE TABLE IF NOT EXISTS clam_submit_contact (id INTEGER PRIMARY KEY CHECK(id=1), name TEXT NOT NULL, email TEXT NOT NULL)");
        return database;
    };
    const contact = (): Contact => {
        const row = db().prepare("SELECT name,email FROM clam_submit_contact WHERE id=1").get();
        return row ? { name: String(row.name), email: String(row.email) } : { name: "", email: "" };
    };
    const readReport = (key: string) => {
        const row = db().prepare("SELECT r.payload FROM exception_reports r JOIN exceptions e ON e.normalized_path=r.normalized_path WHERE r.normalized_path=?").get(key);
        if (!row) throw new Error(message("missing_report"));
        return parseAppStateJson(row.payload, {});
    };
    const submit = (value: string, suppliedContact?: Contact) => {
        const key = normalizedStatePath(value);
        if (pending.has(key)) return pending.get(key)!;
        const task = (async () => {
            const report = readReport(key);
            if (!clamSubmitEligible(report)) throw new Error(message("official_only"));
            const cached = confirmed.get(key);
            if (cached?.sha256 === report.sha256 && cached?.threatName === report.threatName) return cached;
            // A repeated click after a confirmed submission must not upload again.
            if (report.clamSubmitSubmittedAt) return { ...report, reportStatus: "submitted" };
            const sender = validateClamSubmitContact(suppliedContact || contact());
            const settings = deps.getSettings();
            if (!settings.clamavDir) throw new Error(message("tool_unavailable"));
            const executable = path.join(path.resolve(settings.clamavDir), "clamsubmit.exe");
            try { await fs.access(executable); } catch { throw new Error(message("tool_unavailable")); }
            if (typeof report.sha256 !== "string" || !/^[a-f0-9]{64}$/i.test(report.sha256))
                throw new Error(message("hash_unavailable"));
            if (typeof report.originalPath !== "string" || normalizedStatePath(report.originalPath) !== key)
                throw new Error(message("missing_report"));
            try {
                if (!(await fs.stat(report.originalPath)).isFile()) throw new Error();
            } catch { throw new Error(message("file_unavailable")); }
            db().prepare("INSERT OR REPLACE INTO clam_submit_contact(id,name,email) VALUES(1,?,?)").run(sender.name, sender.email);
            // Use the application's existing excluded workspace so Shield cannot
            // quarantine its own submission snapshot, even when Temp is watched.
            const temporaryRoot = path.resolve(await (deps.getTemporaryRoot || ensureAppTempDir)());
            const directory = await fs.mkdtemp(path.join(temporaryRoot, "clamshield-submit-"));
            try {
                const sample = path.join(directory, path.basename(report.originalPath));
                try { await fs.copyFile(report.originalPath, sample); }
                catch { throw new Error(message("file_unavailable")); }
                await fs.chmod(sample, 0o600);
                if ((await hashFile(sample)).toLowerCase() !== report.sha256.toLowerCase())
                    throw new Error(message("file_changed"));
                await (deps.run || runClamSubmit)(executable, ["-e", sender.email, "-N", sender.name,
                    "-p", sample, "-V", report.threatName]);
                const submitted = { ...report, reportStatus: "submitted", reportSentAt: Date.now(), clamSubmitSubmittedAt: Date.now() };
                // Re-read so we never recreate a removed exception or overwrite
                // changes made while the upload was in progress.
                let current: any;
                try { current = readReport(key); } catch { return submitted; }
                if (current.sha256 !== report.sha256 || current.threatName !== report.threatName)
                    return submitted;
                current = { ...current, reportStatus: "submitted", reportSentAt: submitted.reportSentAt, clamSubmitSubmittedAt: submitted.clamSubmitSubmittedAt };
                try { insertExceptionReportRow(db(), key, current); }
                catch {
                    const warning = { ...submitted, clamSubmitStatusWarning: message("status_save_failed") };
                    confirmed.set(key, warning);
                    return warning;
                }
                return current;
            } finally {
                // Only remove the directory created above; cleanup cannot turn a
                // confirmed upload into an apparent failure that invites resubmission.
                const resolved = path.resolve(directory);
                if (path.dirname(resolved) === temporaryRoot && path.basename(resolved).startsWith("clamshield-submit-")) {
                    await fs.rm(resolved, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 })
                        .catch(() => console.warn("ClamAV submission temporary sample cleanup failed."));
                }
            }
        })();
        pending.set(key, task);
        void task.finally(() => pending.delete(key)).catch(() => {});
        return task;
    };
    return { contact, submit };
}
