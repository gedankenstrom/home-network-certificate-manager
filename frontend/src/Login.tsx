import { useEffect, useState, type ReactNode } from "react";
import { LockKeyhole, ShieldCheck } from "lucide-react";
import { apiFetch, setCsrfToken } from "./api";

export type AuthSession = { username: string; csrf: string };

export function AuthGate({ children }: {
  children: (session: AuthSession, logout: () => Promise<void>) => ReactNode;
}) {
  const [session, setSession] = useState<AuthSession | null>(null);
  const [loading, setLoading] = useState(true);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const accept = (value: AuthSession) => {
    setCsrfToken(value.csrf);
    setSession(value);
  };
  useEffect(() => {
    let active = true;
    void fetch("/api/auth/session", { credentials: "same-origin", cache: "no-store" })
      .then(async response => {
        if (response.ok && active) accept(await response.json() as AuthSession);
        else if (response.status === 403 && active) {
          const result = await response.json() as { https_url?: string };
          if (result.https_url?.startsWith("https://")) window.location.replace(result.https_url);
        }
      }).catch(() => { /* The login form can retry. */ })
      .finally(() => { if (active) setLoading(false); });
    const expire = () => { setCsrfToken(""); setSession(null); setError("Sitzung abgelaufen. Bitte erneut anmelden."); };
    window.addEventListener("hnc-session-expired", expire);
    return () => { active = false; window.removeEventListener("hnc-session-expired", expire); };
  }, []);

  const login = async () => {
    setBusy(true); setError("");
    try {
      const response = await fetch("/api/auth/login", {
        method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: username.trim(), password }),
      });
      if (!response.ok) {
        const detail = await response.json() as { detail?: string };
        throw new Error(detail.detail || "Anmeldung fehlgeschlagen.");
      }
      accept(await response.json() as AuthSession);
      setPassword("");
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Anmeldung fehlgeschlagen."); }
    finally { setBusy(false); }
  };
  const logout = async () => {
    try {
      const response = await apiFetch("/api/auth/logout", { method: "POST" });
      if (!response.ok && response.status !== 401) throw new Error();
      setCsrfToken(""); setSession(null); setError(""); setPassword("");
    } catch { setError("Abmeldung fehlgeschlagen. Bitte erneut versuchen."); }
  };
  if (session) return <>{error && <div role="alert" className="auth-alert">{error}</div>}{children(session, logout)}</>;
  return <main className="login-screen">
    <section className="panel login-panel">
      <div className="brand-icon"><ShieldCheck size={25} /></div>
      <div className="eyebrow">HOME NETWORK / PKI</div>
      <h1>Certificate Manager</h1>
      <p>Mit deinem Benutzerkonto anmelden.</p>
      {loading ? <p>Anmeldung wird geprüft …</p> : <form onSubmit={event => { event.preventDefault(); void login(); }}>
        <label>Benutzername<input value={username} onChange={event => setUsername(event.target.value)} autoComplete="username" placeholder="z. B. admin" required maxLength={64} /></label>
        <label>Passwort<input type="password" value={password} onChange={event => setPassword(event.target.value)} autoComplete="current-password" required maxLength={1024} /></label>
        {error && <p role="alert" className="error">{error}</p>}
        <button className="primary-button" disabled={busy || !username.trim() || !password} type="submit">
          <LockKeyhole size={16} /> {busy ? "Anmeldung läuft …" : "Anmelden"}
        </button>
      </form>}
    </section>
  </main>;
}
