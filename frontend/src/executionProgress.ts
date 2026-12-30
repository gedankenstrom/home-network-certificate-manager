export type TimelineState = "done" | "current" | "pending" | "unknown";

const steps = ["Sicherung und Rückweg vorbereiten", "Vertrauensstelle umstellen",
  "Dienstzertifikate erneuern", "Abschlussprüfung"];

// Host completion still leaves the dashboard's independent checks outstanding.
export function renewalTimeline(phase?: string, disconnected = false, checking = false, unconfirmed = false) {
  const index = ({ approving: -1, starting: -1, preparing: 0, ready: 0, switching: 1, renewing: 2,
    verifying: 3, completed: checking ? 3 : 4 } as Record<string, number>)[phase ?? ""];
  return steps.map((title, i) => {
    let state: TimelineState = !phase ? "pending" : "unknown";
    if (index !== undefined) state = i < index ? "done" :
      i === index ? (disconnected || unconfirmed ? "unknown" : "current") : "pending";
    return { title, state };
  });
}
