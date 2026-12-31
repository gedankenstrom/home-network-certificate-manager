export type EnrollmentRule = { cidr: string; ports: number[]; schemes: ("http" | "https")[] };

function ipv4(value: string): number | null {
  const parts = value.split(".");
  if (parts.length !== 4 || parts.some(p => !/^(0|[1-9][0-9]{0,2})$/.test(p) || Number(p) > 255)) return null;
  return parts.reduce((n, p) => ((n << 8) | Number(p)) >>> 0, 0);
}

export function enrollmentAllowed(address: string, port: number, scheme: string, rules: EnrollmentRule[]): boolean {
  const ip = ipv4(address);
  if (ip === null || !Number.isInteger(port)) return false;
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
