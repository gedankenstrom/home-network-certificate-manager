export function renewalFailureHint(code?: string): string {
  switch (code) {
    case "acme_tls": return "Die sichere Verbindung zur Ausgabestelle konnte nicht geprüft werden. Prüfe die CA-Kette und die Systemzeit.";
    case "acme_dns": return "Die DNS-Prüfung ist fehlgeschlagen. Prüfe die DNS-Anbindung und die Berechtigung für die Prüf-Records.";
    case "acme_deployment": return "Die Bereitstellung des Zertifikats ist fehlgeschlagen. Prüfe die Verbindung zum Nginx Proxy Manager und dessen Zuordnung.";
    case "acme_connection": return "Die Ausgabestelle war nicht erreichbar. Prüfe DNS und die Verbindung zur CA.";
    case "acme_authorization": return "Die Ausgabestelle hat die Domain-Prüfung abgelehnt. Prüfe die DNS-Einträge und die verwaltete Zone.";
    case "acme_unknown": return "Der ACME-Client meldete einen Fehler ohne eindeutig erkannte Ursache. Prüfe das Host-Protokoll.";
    default: return "Die Ursache wurde bei diesem Lauf nicht erfasst. Prüfe das Host-Protokoll vor einem neuen Versuch.";
  }
}
