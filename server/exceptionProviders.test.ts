import assert from "node:assert/strict";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { getFalsePositiveProvider, buildFalsePositiveProviderReport } from "../modules/exceptions/server/reports";
import { clamSubmitEligible } from "../modules/exceptions/server/clamSubmit";
import { exceptionQuery, providerSql } from "../modules/exceptions/server/reporting";
import { virusTotalReportUrl } from "../addons/virustotal/shared/finding";
import { getSignatureProvider, signatureProviderSql } from "../shared/signatureProviders";

const hash = "a".repeat(64);
test("Existing VirusTotal exceptions and legacy mislabeled records are routed and filtered as VirusTotal, never ClamAV", () => {
    const records = [
        { engine: "VirusTotal", threatName: "VirusTotal: 1 detection" },
        { engine: "ClamAV", threatName: "VirusTotal: 2 detections" },
        { engine: "", threatName: "VirusTotal: 3 detections" },
        { engine: "ClamAV", threatName: "Win.Trojan.Agent" },
        { engine: "ClamAV", threatName: "SecuriteInfo.Test.UNOFFICIAL" },
        { engine: "ClamAV", threatName: "SaneSecurity.Test.UNOFFICIAL" },
        { engine: "YARA", threatName: "Rule.Test" },
    ];
    const expected = ["VirusTotal", "VirusTotal", "VirusTotal", "ClamAV", "SecuriteInfo", "SaneSecurity", "YARA Forge"];
    const db = new DatabaseSync(":memory:");
    try {
        db.exec("CREATE TABLE exceptions(normalized_path TEXT, path TEXT, added_at INTEGER); CREATE TABLE exception_reports(normalized_path TEXT, engine TEXT, threat_name TEXT);");
        for (const [i, record] of records.entries()) {
            db.prepare("INSERT INTO exceptions VALUES(?,?,?)").run(String(i), `file-${i}`, i);
            db.prepare("INSERT INTO exception_reports VALUES(?,?,?)").run(String(i), record.engine, record.threatName);
            const name = db.prepare(`SELECT ${providerSql} AS name FROM exceptions e JOIN exception_reports r ON e.normalized_path=r.normalized_path WHERE e.normalized_path=?`).get(String(i))?.name;
            assert.equal(name, expected[i]);
            const provider = getFalsePositiveProvider({ ...record, sha256: hash });
            if (i < 3) {
                assert.equal(provider.id, "virustotal"); assert.equal(provider.method, "report");
                assert.equal(provider.url, virusTotalReportUrl(hash));
                assert.equal(clamSubmitEligible(record), false);
            } else assert.notEqual(provider.id, "virustotal");
        }
        const find = (provider: string) => {
            const q = exceptionQuery({ provider });
            return db.prepare(`SELECT e.path FROM exceptions e JOIN exception_reports r ON e.normalized_path=r.normalized_path${q.where} ORDER BY ${q.orderBy}`).all(...q.params).map(r => r.path);
        };
        assert.deepEqual(find("VirusTotal"), ["file-2", "file-1", "file-0"]);
        assert.deepEqual(find("ClamAV"), ["file-3"]);
        assert.equal(getFalsePositiveProvider({ engine: "VirusTotal" }).url, "");
        assert.equal(clamSubmitEligible(records[3]), true);
        const instructions = buildFalsePositiveProviderReport(getFalsePositiveProvider(records[0]), [], {});
        assert.match(instructions, /VirusTotal report/); assert.doesNotMatch(instructions, /Cisco Talos|antivirus vendors/);
    } finally { db.close(); }
});

test("VirusTotal report links are built only from validated hashes", () => {
    for (const value of ["", "../report", "javascript:alert(1)", "https://attacker.invalid", null, "a".repeat(63), "a".repeat(65)]) assert.equal(virusTotalReportUrl(value), "");
    assert.equal(virusTotalReportUrl(hash.toUpperCase()), `https://www.virustotal.com/gui/file/${hash}/detection`);
});

test("Signature publishers, including SecuriteInfo YARA signatures scanned by ClamAV, control filters and reporting", () => {
    const cases = [
        ["ClamAV", "YARA.SecuriteInfo_Suspicious_Phishing_Mail_1.UNOFFICIAL", "SecuriteInfo", "securiteinfo"],
        ["ClamAV", "YARA.SecuriteInfo_Suspicious_Phishing_2_2.UNOFFICIAL", "SecuriteInfo", "securiteinfo"],
        ["YARA", "YARA.SecuriteInfo_PUA_JS_Obfus.UNOFFICIAL", "SecuriteInfo", "securiteinfo"],
        ["YARA", "YARA: SecuriteInfo.com.Test.UNOFFICIAL", "SecuriteInfo", "securiteinfo"],
        ["ClamAV", "SecuriteInfo.com.HTML-123.UNOFFICIAL", "SecuriteInfo", "securiteinfo"],
        ["ClamAV", "YARA.SaneSecurity.Test.UNOFFICIAL", "SaneSecurity", "sanesecurity"],
        ["YARA", "YARA: SaneSecurity.Test", "SaneSecurity", "sanesecurity"],
        ["ClamAV", "Win.Custom.UNOFFICIAL", "Unknown", "unknown"],
        ["ClamAV", "YARA.Custom_Rule.UNOFFICIAL", "Unknown", "unknown"],
        ["ClamAV", "Win.Trojan.Agent-123", "ClamAV", "clamav"],
        ["ClamAV", "Win.SecuriteInfo_Test", "ClamAV", "clamav"],
        ["YARA", "YARA: Forge_Rule", "YARA Forge", "yara-forge"],
        ["VirusTotal", "VirusTotal: 1 detection", "VirusTotal", "virustotal"],
    ];
    const db = new DatabaseSync(":memory:");
    try {
        db.exec("CREATE TABLE exceptions(normalized_path TEXT, path TEXT, added_at INTEGER); CREATE TABLE exception_reports(normalized_path TEXT, engine TEXT, threat_name TEXT);");
        for (const [i, [engine, threatName, expected, providerId]] of cases.entries()) {
            const finding = { engine, threatName };
            assert.equal(getSignatureProvider(finding), expected, threatName);
            const provider = getFalsePositiveProvider(finding);
            assert.equal(provider.id, providerId, threatName);
            assert.equal(finding.engine, engine, "Finding engine remains separate from signature provider");
            if (expected === "SecuriteInfo") { assert.equal(provider.method, "email"); assert.equal(provider.email, "webmaster@securiteinfo.com"); }
            if (expected === "ClamAV") { assert.equal(provider.method, "form"); assert.equal(provider.url, "https://www.clamav.net/reports/fp"); }
            assert.equal(clamSubmitEligible(finding), expected === "ClamAV");
            db.prepare("INSERT INTO exceptions VALUES(?,?,?)").run(String(i), `file-${i}`, i);
            db.prepare("INSERT INTO exception_reports VALUES(?,?,?)").run(String(i), engine, threatName);
            for (const [sql, label] of [[providerSql, expected], [signatureProviderSql("r.engine", "r.threat_name", "YARA"), expected === "YARA Forge" ? "YARA" : expected]]) {
                assert.equal(db.prepare(`SELECT ${sql} AS provider FROM exception_reports r WHERE normalized_path=?`).get(String(i))?.provider, label, threatName);
            }
        }
        for (const provider of ["ClamAV", "SecuriteInfo", "SaneSecurity", "Unknown"]) {
            const query = exceptionQuery({ provider });
            const filtered = db.prepare(`SELECT r.engine,r.threat_name FROM exceptions e JOIN exception_reports r ON e.normalized_path=r.normalized_path${query.where}`).all(...query.params);
            assert.equal(filtered.length, cases.filter(c => c[2] === provider).length);
            assert.ok(filtered.every(row => getSignatureProvider(row) === provider));
        }
    } finally { db.close(); }
});
