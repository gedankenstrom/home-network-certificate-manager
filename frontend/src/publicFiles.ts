export type PublicFileKind = "receipt" | "key" | "certificate";

function derBytes(pem: string, label: string): Uint8Array {
  const match = pem.trim().match(new RegExp("^-----BEGIN " + label + "-----\\s+([A-Za-z0-9+/=\\r\\n]+)\\s+-----END " + label + "-----$"));
  if (!match) throw Error();
  const data = atob(match[1].replace(/\s/g, ""));
  return Uint8Array.from(data, c => c.charCodeAt(0));
}
// Read only the DER envelope. The host still verifies signatures, CA constraints
// and trust. This prevents accidental uploads of unrelated or secret files.
function item(bytes: Uint8Array, offset: number) {
  if (offset + 2 > bytes.length) throw Error();
  const tag = bytes[offset++]; let size = bytes[offset++];
  if (size & 128) {
    const n = size & 127;
    if (!n || n > 4 || offset + n > bytes.length) throw Error();
    size = 0;
    for (let i = 0; i < n; i++) size = size * 256 + bytes[offset++];
  }
  if (offset + size > bytes.length) throw Error();
  return { tag, start: offset, end: offset + size };
}
function sequence(bytes: Uint8Array, offset: number) {
  const x = item(bytes, offset); if (x.tag !== 0x30) throw Error(); return x;
}
function certDate(bytes: Uint8Array, offset: number) {
  const x = item(bytes, offset);
  const s = String.fromCharCode(...bytes.slice(x.start, x.end));
  const m = s.match(/^(\d{2}|\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/);
  if (!m || (x.tag !== 0x17 && x.tag !== 0x18)) throw Error();
  let year = Number(m[1]);
  if (m[1].length === 2) year += year < 50 ? 2000 : 1900;
  const time = Date.UTC(year, Number(m[2])-1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
  if (!Number.isFinite(time)) throw Error();
  return { time, end: x.end };
}
export function validatePublicFile(text: string, kind: PublicFileKind): string | null {
  if (/PRIVATE KEY|AGE-SECRET-KEY/i.test(text)) return "Diese Datei enthält einen privaten Schlüssel. Niemals hochladen.";
  try {
    if (kind === "receipt") {
      const obj = JSON.parse(text), r = obj.record;
      if (!r || r.version !== 1 || r.check !== "age-manifest" ||
        !/^[a-f0-9]{64}$/.test(r.archive_sha256) || !/^[A-F0-9]{64}$/.test(r.root_sha256) ||
        !Number.isSafeInteger(r.file_count) || r.file_count < 1 || !Number.isSafeInteger(r.verified_at) ||
        typeof obj.signature !== "string" || !atob(obj.signature).length) throw Error();
    } else {
      const bytes = derBytes(text, kind === "key" ? "PUBLIC KEY" : "CERTIFICATE");
      const outer = sequence(bytes, 0);
      if (outer.end !== bytes.length) throw Error();
      const first = item(bytes, outer.start);
      if (kind === "key") {
        if (first.tag !== 0x30 || item(bytes, first.end).tag !== 0x03) throw Error();
      } else {
        const tbs = sequence(bytes, outer.start);
        let pos = tbs.start;
        if (bytes[pos] === 0xa0) pos = item(bytes, pos).end;
        for (let i = 0; i < 3; i++) pos = item(bytes, pos).end; // serial, signature, issuer
        const validity = sequence(bytes, pos);
        const from = certDate(bytes, validity.start), until = certDate(bytes, from.end);
        if (Date.now() < from.time) return "Das Zertifikat ist noch nicht gültig. Prüfe auch die Gerätezeit.";
        if (Date.now() > until.time) return "Das Zertifikat ist abgelaufen. Wähle das gültige Zertifikat.";
      }
    }
    return null;
  } catch {
    return kind === "receipt" ? "Das ist kein gültiger HNC-Prüfbericht. Erstelle receipt.json mit dem Offline-Werkzeug."
      : kind === "key" ? "Wähle signing.pub mit einem öffentlichen PEM-Schlüssel."
      : "Wähle genau ein öffentliches PEM-Zertifikat (.crt oder .pem).";
  }
}
