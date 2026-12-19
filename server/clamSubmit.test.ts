import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { clamSubmitEligible, clamSubmitProcessFailure, createClamSubmitService, runClamSubmit, validateClamSubmitContact } from "../modules/exceptions/server/clamSubmit";
import { insertExceptionReportRow } from "../modules/exceptions/server/rows";
import { normalizedStatePath } from "./core/database/values";
import { exceptionQuery, reportStatus, updateReportStatus } from "../modules/exceptions/server/reporting";

const sender = { name: 'Test " & $(whoami)', email: "test@example.invalid" };
async function fixture(t: any, run: typeof runClamSubmit) {
    const directory = await fs.mkdtemp(path.join(os.tmpdir(), "clamshield-submit-test-"));
    const db = new DatabaseSync(":memory:");
    t.after(async () => {
        db.close();
        const resolved = path.resolve(directory);
        assert.equal(path.dirname(resolved), path.resolve(os.tmpdir()));
        assert.ok(path.basename(resolved).startsWith("clamshield-submit-test-"));
        await fs.rm(resolved, { recursive: true, force: true });
    });
    db.exec(`CREATE TABLE exceptions(normalized_path TEXT PRIMARY KEY, path TEXT);
        CREATE TABLE exception_reports(normalized_path TEXT PRIMARY KEY, original_path TEXT, threat_name TEXT, engine TEXT, source TEXT,
        yara_ruleset TEXT, sha256 TEXT, detected_at INTEGER, added_at INTEGER, false_positive_opened_at INTEGER,
        false_positive_last_opened_at INTEGER, false_positive_channels TEXT, payload TEXT);`);
    const file = path.join(directory, "sample with spaces.txt");
    await fs.writeFile(file, "Harmless submission test fixture. Never uploaded.");
    await fs.writeFile(path.join(directory, "clamsubmit.exe"), "not an executable; runner is injected");
    const key = normalizedStatePath(file);
    const report: any = { originalPath: file, engine: "ClamAV", threatName: "Win.Test.Signature", sha256: createHash("sha256").update(await fs.readFile(file)).digest("hex") };
    db.prepare("INSERT INTO exceptions VALUES(?,?)").run(key, file);
    const save = () => insertExceptionReportRow(db, key, report);
    save();
    const deps = { getDb: () => db, getSettings: () => ({ clamavDir: directory }), getTemporaryRoot: async () => directory, run };
    return { directory, db, file, key, report, save, deps, service: createClamSubmitService(deps) };
}

test("ClamAV submission snapshots the known sample, uses literal arguments, persists confirmation and contact, and deduplicates", async t => {
    let calls = 0, snapshot = "";
    const f = await fixture(t, async (executable, args) => {
        calls++;
        assert.equal(executable, path.join(f.directory, "clamsubmit.exe"));
        assert.deepEqual(args.slice(0, 4), ["-e", sender.email, "-N", sender.name]);
        assert.deepEqual(args.slice(6), ["-V", f.report.threatName]);
        assert.equal(args[4], "-p"); snapshot = args[5];
        assert.notEqual(snapshot, f.file);
        assert.equal(path.basename(snapshot), path.basename(f.file));
        assert.deepEqual(await fs.readFile(snapshot), await fs.readFile(f.file));
    });
    const first = f.service.submit(f.file, sender), second = f.service.submit(f.file, sender);
    assert.equal(first, second);
    const sent = await first;
    assert.equal(calls, 1); assert.equal(reportStatus(sent), "submitted");
    assert.ok(sent.clamSubmitSubmittedAt); assert.ok(sent.reportSentAt);
    await assert.rejects(fs.access(snapshot));
    const restarted = createClamSubmitService(f.deps);
    assert.deepEqual(restarted.contact(), sender);
    assert.equal(reportStatus(await restarted.submit(f.file)), "submitted");
    assert.equal(calls, 1, "Confirmed submissions must not be sent again after restart");
    const q = exceptionQuery({ status: "submitted" });
    assert.equal(f.db.prepare(`SELECT COUNT(*) AS n FROM exceptions e LEFT JOIN exception_reports r ON e.normalized_path=r.normalized_path${q.where}`).get(...q.params)?.n, 1);
    assert.equal(updateReportStatus(sent, "prepare").reportStatus, "submitted");
    assert.equal(updateReportStatus(sent, "sent").reportSentAt, sent.reportSentAt);
    assert.throws(() => updateReportStatus({}, "submitted"));
    assert.equal(updateReportStatus(sent, "reset").clamSubmitSubmittedAt, undefined);
});

test("Changed samples, missing hashes/files/reports and third-party findings never reach the submission tool", async t => {
    let calls = 0;
    const f = await fixture(t, async () => { calls++; });
    for (const threatName of ["SecuriteInfo.Test.UNOFFICIAL", "SaneSecurity.Test", "Win.Custom.UNOFFICIAL", "VirusTotal: 3 detections", "Win.Test\0oops"]) {
        f.report.threatName = threatName; f.save();
        await assert.rejects(f.service.submit(f.file, sender), /official/i);
    }
    assert.equal(clamSubmitEligible({ engine: "YARA", threatName: "Test" }), false);
    f.report.threatName = "Win.Test"; f.report.sha256 = ""; f.save();
    await assert.rejects(f.service.submit(f.file, sender), /hash/i);
    f.report.sha256 = "a".repeat(64); f.save();
    await assert.rejects(f.service.submit(f.file, sender), /changed/i);
    await fs.unlink(f.file);
    await assert.rejects(f.service.submit(f.file, sender), /unavailable/i);
    f.db.exec("DELETE FROM exceptions");
    await assert.rejects(f.service.submit(f.file, sender), /no longer/i);
    assert.equal(calls, 0);
});

test("Rejected submissions leave the report unsent and clean the temporary file; retry can succeed", async t => {
    let fail = true, snapshot = "";
    const f = await fixture(t, async (_exe, args) => { snapshot = args[5]; if (fail) throw new Error("Fixture refused submission"); });
    await assert.rejects(f.service.submit(f.file, sender), /Fixture refused/);
    await assert.rejects(fs.access(snapshot));
    const stored = JSON.parse(String(f.db.prepare("SELECT payload FROM exception_reports").get()?.payload));
    assert.equal(stored.clamSubmitSubmittedAt, undefined);
    fail = false;
    assert.equal(reportStatus(await f.service.submit(f.file)), "submitted");
});

test("A confirmed submission never recreates a removed exception or overwrites a newer detection", async t => {
    const f = await fixture(t, async () => { f.db.exec("DELETE FROM exception_reports; DELETE FROM exceptions"); });
    assert.equal(reportStatus(await f.service.submit(f.file, sender)), "submitted");
    assert.equal(f.db.prepare("SELECT COUNT(*) AS n FROM exception_reports").get()?.n, 0);
    const g = await fixture(t, async () => { g.report.threatName = "Win.New.Detection"; g.save(); });
    await g.service.submit(g.file, sender);
    const current = JSON.parse(String(g.db.prepare("SELECT payload FROM exception_reports").get()?.payload));
    assert.equal(current.threatName, "Win.New.Detection"); assert.equal(current.reportStatus, undefined);
});

test("A local save failure after upload stays confirmed with a warning and cannot trigger duplicate upload", async t => {
    let calls = 0;
    const f = await fixture(t, async () => {
        calls++;
        f.db.exec("CREATE TRIGGER refuse_report_write BEFORE INSERT ON exception_reports BEGIN SELECT RAISE(FAIL, 'fixture write refused'); END;");
    });
    const result = await f.service.submit(f.file, sender);
    assert.equal(reportStatus(result), "submitted"); assert.match(result.clamSubmitStatusWarning, /submitted.*not.*saved/i);
    await f.service.submit(f.file, sender); assert.equal(calls, 1);
});

test("clamsubmit contact validation rejects missing, malformed and control-character arguments", () => {
    for (const value of [{}, { ...sender, email: "invalid" }, { ...sender, name: "bad\0name" }, { ...sender, email: "x@y.z\nnext" }]) assert.throws(() => validateClamSubmitContact(value));
    assert.deepEqual(validateClamSubmitContact({ name: ` ${sender.name} `, email: ` ${sender.email} ` }), sender);
});

test("Process adapter requires both a zero exit and explicit success, handles errors and bounds execution/output without a shell", async () => {
    const run = (script: string, timeout = 5000) => runClamSubmit(process.execPath, ["-e", script], timeout);
    await run("console.log('Submission success!')");
    await assert.rejects(run("console.log('Submission success!');process.exit(1)"), /not confirm/i);
    await assert.rejects(run("console.log('usage')"), /not confirm/i);
    await assert.rejects(run("console.error('Unexpected report form HTTP status: 403 (expected 200-299).');process.exit(1)"), (error: any) => {
        assert.match(error.message, /blocked.*not confirmed/i);
        assert.deepEqual(error.diagnostic, { code: "CLAMSUBMIT_HTTP_403", stage: "REPORT_FORM", exitCode: 1, httpStatus: 403 });
        return true;
    });
    await assert.rejects(run("setInterval(()=>{},1000)", 150), /timeout/i);
    await assert.rejects(run("process.stdout.write('x'.repeat(70000));setInterval(()=>{},1000)"), /not confirm/i);
    await assert.rejects(runClamSubmit(path.join(os.tmpdir(), "no-such-clamsubmit-test.exe"), []), /unavailable/i);
});

test("Submission diagnostics distinguish remote stages and local failures without exposing process output or personal data", () => {
    const cases: [string, string, string, number?][] = [
        ["Unexpected report form HTTP status: 403 (expected 200-299).", "CLAMSUBMIT_HTTP_403", "REPORT_FORM", 403],
        ["Unexpected presigned POST HTTP status: 429 (expected 200-299).", "CLAMSUBMIT_HTTP_429", "PREPARE_UPLOAD", 429],
        ["Unexpected S3 upload HTTP status: 500 (expected 200-299).", "CLAMSUBMIT_HTTP_500", "UPLOAD_FILE", 500],
        ["Unexpected report submission HTTP status: 403 (expected 300-399).", "CLAMSUBMIT_HTTP_403", "SUBMIT_REPORT", 403],
        ["HTTP 403 Forbidden", "CLAMSUBMIT_HTTP_403", "PROCESS", 403],
        ["Report form does not contain an authenticity token.", "CLAMSUBMIT_FORM_INVALID", "PROCESS"],
        ["SSL certificate problem", "CLAMSUBMIT_TLS_ERROR", "PROCESS"],
        ["Could not resolve host", "CLAMSUBMIT_CONNECTION_ERROR", "PROCESS"],
        ["Unrecognized response", "CLAMSUBMIT_UNCONFIRMED", "PROCESS"],
    ];
    const privateOutput = '\nC:\\private\\sample.dll Test Person test@example.invalid cookie=secret csrf-token=secret https://upload.invalid/?signature=secret';
    for (const [output, code, stage, httpStatus] of cases) {
        const error = clamSubmitProcessFailure(output + privateOutput, 1);
        assert.deepEqual(error.diagnostic, { code, stage, exitCode: 1, ...(httpStatus ? { httpStatus } : {}) });
        assert.doesNotMatch(JSON.stringify({ message: error.message, diagnostic: error.diagnostic }), /sample|Test Person|example\.invalid|secret|upload\.invalid/);
        assert.doesNotMatch(error.message, /update/i, "HTTP failures do not imply an outdated ClamAV installation");
    }
    for (const reason of ["timeout", "output_limit", "spawn"] as const) {
        assert.equal(clamSubmitProcessFailure(privateOutput, null, reason).diagnostic.code, `CLAMSUBMIT_${reason.toUpperCase()}`);
    }
});
