export function isVirusTotalFinding(finding: any): boolean {
    return String(finding?.engine || "").trim().toLowerCase() === "virustotal"
        || /^virustotal(?:[:\s]|$)/i.test(String(finding?.threatName || finding?.threat_name || "").trim());
}

export function virusTotalReportUrl(sha256: unknown): string {
    return typeof sha256 === "string" && /^[a-f0-9]{64}$/i.test(sha256)
        ? `https://www.virustotal.com/gui/file/${sha256.toLowerCase()}/detection` : "";
}
