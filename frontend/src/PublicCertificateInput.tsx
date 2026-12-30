import { useState } from "react";
import { validatePublicFile } from "./publicFiles";

/** Reject secret and malformed files before they ever leave the browser. */
export function PublicCertificateInput({ label, hint, ready, onRead }: {
  label: string; hint: string; ready: boolean; onRead: (file: File | undefined) => void;
}) {
  const [message, setMessage] = useState("");
  const [invalid, setInvalid] = useState(false);
  return <label className="setup-field">{label}<small>{hint}</small>
    <input type="file" accept=".crt,.cer,.pem" onChange={async event => {
      const input = event.currentTarget;
      const file = input.files?.[0];
      onRead(undefined); setMessage(""); setInvalid(false);
      if (!file) return;
      try {
        if (file.size > 16384) throw Error();
        const problem = validatePublicFile(await file.text(), "certificate");
        if (problem) { setInvalid(true); setMessage(problem); input.value = ""; return; }
        setMessage("Öffentliches Zertifikat erkannt. Die Vertrauenskette wird im nächsten Schritt geprüft.");
        onRead(file);
      } catch {
        setInvalid(true); setMessage("Datei nicht lesbar oder zu groß. Wähle genau ein öffentliches PEM-Zertifikat.");
        input.value = "";
      }
    }}/>
    {(message || ready) && <small role={invalid ? "alert" : "status"}>{message || "✓ Zertifikat ausgewählt"}</small>}
  </label>;
}
