export function displayDate(value?: string) {
  if (!value) return "Unbekannt";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? "Unbekannt" : parsed.toLocaleDateString("de-DE");
}

export function statusPresentation(status?: string): { label: string; tone: "ok" | "warning" | "error" | "unknown" } {
  switch (status) {
    case "valid": return { label: "Gültig", tone: "ok" };
    case "warning": return { label: "Läuft bald ab", tone: "warning" };
    case "critical": return { label: "Dringend erneuern", tone: "error" };
    case "expired": return { label: "Abgelaufen", tone: "error" };
    case "not_yet_valid": return { label: "Noch nicht gültig", tone: "warning" };
    default: return { label: "Unbekannt", tone: "unknown" };
  }
}

export function publicCertificatePem(value: string) {
  return value.length <= 16384 && /^\s*-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*$/.test(value);
}

export function fingerprintGroups(value?: string): string[] {
  const hex = value?.replaceAll(":", "").toUpperCase();
  if (!hex || !/^[0-9A-F]{64}$/.test(hex)) return [];
  return hex.match(/.{8}/g)!.map(group => group.match(/.{2}/g)!.join(":"));
}
