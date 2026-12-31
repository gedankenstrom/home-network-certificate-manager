export type EnrollmentRule = { cidr: string; ports: number[]; schemes: ("http" | "https")[] };

// Certificate filenames provide names only. They do not identify a backend or port.
export function certificateNameOptions(certificates: { domain: string; status: string }[]): string[] {
  return [...new Set(certificates.filter(c => c.status !== "error").map(c => c.domain.toLowerCase())
    .filter(domain => domain.length <= 253 && domain.includes(".") &&
      domain.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) &&
      !/\.\d+$/.test(domain)))].sort();
}

function ipv4(value: string): number | null {
  const parts = value.split(".");
  if (parts.length !== 4 || parts.some(p => !/^(0|[1-9][0-9]{0,2})$/.test(p) || Number(p) > 255)) return null;
  return parts.reduce((n, p) => ((n << 8) | Number(p)) >>> 0, 0);
}

export function enrollmentAllowed(address: string, port: number, scheme: string, rules: EnrollmentRule[], privateNetworks = false): boolean {
  const ip = ipv4(address);
  if (ip === null || !Number.isInteger(port) || port < 1 || port > 65535 || !["http", "https"].includes(scheme)) return false;
  const isPrivate = (ip >>> 24) === 10 || (ip >>> 20) === 0xac1 || (ip >>> 16) === 0xc0a8;
  if (!isPrivate) return false;
  if (privateNetworks) return true;
  return rules.some(rule => {
    const [base, bitsText, extra] = rule.cidr.split("/");
    const network = ipv4(base);
    const bits = Number(bitsText);
    if (network === null || extra !== undefined || !/^\d{1,2}$/.test(bitsText ?? "") || bits < 0 || bits > 32) return false;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return (ip & mask) === (network & mask) && rule.ports.includes(port)
      && rule.schemes.some(s => s === scheme);
  });
}
