import { isVirusTotalFinding } from "../addons/virustotal/shared/finding";

export type SignatureProvider = "ClamAV" | "SecuriteInfo" | "SaneSecurity" | "YARA Forge" | "VirusTotal" | "Unknown";

// ClamAV can run third-party YARA signatures. A YARA prefix describes the
// signature format; known publisher names take precedence over the scan engine.
export function getSignatureProvider(finding: any): SignatureProvider {
    if (!finding) return "Unknown";
    if (isVirusTotalFinding(finding)) return "VirusTotal";
    const name = String(finding.threatName || finding.threat_name || "").trim();
    const signature = name.replace(/^yara[.:]\s*/i, "");
    const engine = String(finding.engine || "").trim().toLowerCase();
    if (/^securiteinfo(?:[._-]|$)/i.test(signature)) return "SecuriteInfo";
    if (/^sanesecurity(?:[._-]|$)/i.test(signature)) return "SaneSecurity";
    if (engine === "yara" || /^yara:/i.test(name)) return "YARA Forge";
    if (/\.unofficial$/i.test(name) || /^yara[.:]/i.test(name)) return "Unknown";
    return name && (!engine || engine === "clamav") ? "ClamAV" : "Unknown";
}

// Column expressions and labels are fixed by callers, never taken from requests.
// Keep SQL filtering and report routing on the same publisher-first rules.
export function signatureProviderSql(engineColumn: string, nameColumn: string, yaraLabel: "YARA" | "YARA Forge" = "YARA Forge") {
    const engine = `LOWER(TRIM(COALESCE(${engineColumn},'')))`;
    const name = `LOWER(TRIM(COALESCE(${nameColumn},'')))`;
    const signature = `(CASE WHEN ${name} GLOB 'yara[.:]*' THEN LTRIM(SUBSTR(${name},6)) ELSE ${name} END)`;
    return `CASE
        WHEN ${engine} = 'virustotal' OR ${name} = 'virustotal' OR ${name} LIKE 'virustotal:%' OR ${name} LIKE 'virustotal %' THEN 'VirusTotal'
        WHEN ${signature} = 'securiteinfo' OR ${signature} GLOB 'securiteinfo[._-]*' THEN 'SecuriteInfo'
        WHEN ${signature} = 'sanesecurity' OR ${signature} GLOB 'sanesecurity[._-]*' THEN 'SaneSecurity'
        WHEN ${engine} = 'yara' OR ${name} LIKE 'yara:%' THEN '${yaraLabel}'
        WHEN ${name} LIKE '%.unofficial' OR ${name} GLOB 'yara[.:]*' THEN 'Unknown'
        WHEN ${name} <> '' AND ${engine} IN ('','clamav') THEN 'ClamAV'
        ELSE 'Unknown' END`;
}
