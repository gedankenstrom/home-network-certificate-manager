export type CertificateCounts = { total: number; valid: number; warning: number; critical: number; expired: number; errors: number };
export type CaHealth = { status: string; health: { reachable: boolean }; acme: { reachable: boolean } };

export function overviewHealth(certificates: CertificateCounts | null, ca: CaHealth | null,
  infrastructure: { status: string } | null, hasError: boolean) {
  const attention = certificates ? certificates.warning + certificates.critical + certificates.expired + certificates.errors : 0;
  const caIssue = !!ca && (ca.status !== "ok" || !ca.health.reachable || !ca.acme.reachable);
  const unknown = hasError || !certificates || !ca || !infrastructure;
  const problem = attention > 0 || caIssue || (!!infrastructure && infrastructure.status !== "ok");
  return { attention, caIssue, unknown, problem };
}

export function trustHealthy(lifecycle: { status: string; chain_valid: boolean;
  root: { status: string } | null; intermediate: { status: string } | null } | null,
  ca: CaHealth | null, loadError: boolean) {
  return !loadError && !!lifecycle && lifecycle.status === "ok" && lifecycle.chain_valid
    && lifecycle.root?.status === "valid" && lifecycle.intermediate?.status === "valid"
    && !!ca && ca.health.reachable && ca.acme.reachable;
}
