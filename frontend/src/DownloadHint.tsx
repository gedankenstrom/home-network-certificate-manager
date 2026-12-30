type Props = {
  kind: "necessary" | "optional" | "backup";
  location: string;
  next: string;
  reuse?: string;
};

export function DownloadHint({ kind, location, next, reuse }: Props) {
  return <div className="download-hint">
    <small><strong>{kind === "necessary" ? "Für diesen Schritt benötigt" :
      kind === "backup" ? "Sicherungsdatei" : "Optionaler Download"}</strong></small>
    <small>Speichern · {location}</small>
    <small>Nächster Schritt · {next}</small>
    {reuse && <small>Später · {reuse}</small>}
  </div>;
}
