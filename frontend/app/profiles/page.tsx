"use client";

import {
  CheckCircle2,
  KeyRound,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
  XCircle
} from "lucide-react";
import { FormEvent, useCallback, useEffect, useState } from "react";
import { NavRail } from "@/components/NavRail";
import { Select } from "@/components/Select";
import {
  buildLoginConfig,
  emptyLoginForm,
  parseCustomHeaders,
  type LoginFormFields
} from "@/lib/credentials";
import type {
  AuthCheckReport,
  CredentialProfileList,
  CredentialProfileSummary,
  CredentialSecretsInput,
  EngagementSummary
} from "@/lib/types";

type EditorState = {
  id: string | null;
  name: string;
  description: string;
  engagementId: string;
  replaceCredentials: boolean;
  headersText: string;
  login: LoginFormFields;
  secondEnabled: boolean;
  secondUsername: string;
  secondPassword: string;
};

const newEditor = (): EditorState => ({
  id: null,
  name: "",
  description: "",
  engagementId: "",
  replaceCredentials: true,
  headersText: "",
  login: { ...emptyLoginForm },
  secondEnabled: false,
  secondUsername: "",
  secondPassword: ""
});

export default function ProfilesPage() {
  const [profiles, setProfiles] = useState<CredentialProfileSummary[]>([]);
  const [enabled, setEnabled] = useState(true);
  const [encryptionConfigured, setEncryptionConfigured] = useState(true);
  const [engagements, setEngagements] = useState<EngagementSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [editor, setEditor] = useState<EditorState | null>(null);
  const [saving, setSaving] = useState(false);
  const [editorError, setEditorError] = useState("");
  const [validating, setValidating] = useState<{ id: string; target: string } | null>(null);
  const [validationBusy, setValidationBusy] = useState(false);
  const [validationResult, setValidationResult] = useState<Record<string, AuthCheckReport>>({});

  const load = useCallback(async () => {
    setError("");
    try {
      const res = await fetch("/api/credential-profiles", { cache: "no-store" });
      if (res.status === 401) return redirectToLogin();
      const payload = (await res.json().catch(() => ({}))) as Partial<CredentialProfileList> & { error?: string };
      if (!res.ok) throw new Error(payload.error ?? "Could not load auth profiles");
      setEnabled(Boolean(payload.enabled));
      setEncryptionConfigured(Boolean(payload.encryptionConfigured));
      setProfiles(Array.isArray(payload.profiles) ? payload.profiles : []);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load auth profiles");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => void load(), 0);
    fetch("/api/engagements?pageSize=100", { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : { engagements: [] }))
      .then((p: { engagements?: EngagementSummary[] }) =>
        setEngagements(Array.isArray(p.engagements) ? p.engagements : [])
      )
      .catch(() => setEngagements([]));
    return () => window.clearTimeout(timer);
  }, [load]);

  function startEdit(profile: CredentialProfileSummary) {
    setEditorError("");
    setEditor({
      ...newEditor(),
      id: profile.id,
      name: profile.name,
      description: profile.description ?? "",
      engagementId: profile.engagementId ?? "",
      replaceCredentials: false,
      login: { ...emptyLoginForm, loginUrl: profile.loginUrl ?? "", username: profile.loginUsername ?? "" }
    });
  }

  async function saveEditor(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!editor) return;
    setEditorError("");

    const body: Record<string, unknown> = {
      name: editor.name,
      description: editor.description,
      engagementId: editor.engagementId
    };
    if (editor.replaceCredentials) {
      const credentials = buildSecrets(editor);
      if (typeof credentials === "string") {
        setEditorError(credentials);
        return;
      }
      body.credentials = credentials;
    }

    setSaving(true);
    try {
      const res = await fetch(
        editor.id ? `/api/credential-profiles/${editor.id}` : "/api/credential-profiles",
        {
          method: editor.id ? "PATCH" : "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body)
        }
      );
      if (res.status === 401) return redirectToLogin();
      const payload = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) throw new Error(payload.error ?? "Could not save the profile");
      setEditor(null);
      await load();
    } catch (err) {
      setEditorError(err instanceof Error ? err.message : "Could not save the profile");
    } finally {
      setSaving(false);
    }
  }

  async function deleteProfile(profile: CredentialProfileSummary) {
    const usage = profile.targetCount > 0
      ? ` ${profile.targetCount} target(s) use it and will be left without credentials.`
      : "";
    if (!window.confirm(`Delete auth profile "${profile.name}"?${usage}`)) return;
    const res = await fetch(`/api/credential-profiles/${profile.id}`, { method: "DELETE" });
    if (res.status === 401) return redirectToLogin();
    if (!res.ok) {
      const payload = (await res.json().catch(() => ({}))) as { error?: string };
      setError(payload.error ?? "Could not delete the profile");
      return;
    }
    if (editor?.id === profile.id) setEditor(null);
    await load();
  }

  async function runValidation(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!validating) return;
    setValidationBusy(true);
    try {
      const res = await fetch(`/api/credential-profiles/${validating.id}/validate`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ target: validating.target })
      });
      if (res.status === 401) return redirectToLogin();
      const payload = (await res.json().catch(() => ({}))) as AuthCheckReport & { error?: string };
      const report: AuthCheckReport = res.ok
        ? payload
        : {
            ok: false,
            message: payload.error ?? "Validation failed",
            target: validating.target,
            checkedAt: new Date().toISOString()
          };
      setValidationResult((current) => ({ ...current, [validating.id]: report }));
      if (res.ok) {
        setValidating(null);
        await load();
      }
    } finally {
      setValidationBusy(false);
    }
  }

  return (
    <main className="appShell">
      <NavRail />

      <section className="workbench">
        <div className="surface" style={{ marginTop: 18 }}>
          <div className="surfaceHeader">
            <div>
              <h2>Auth Profiles</h2>
              <span>
                {loading
                  ? "Loading..."
                  : enabled
                    ? `${profiles.length} saved profile(s) - credentials are encrypted and never shown again`
                    : "Persistence unavailable"}
              </span>
            </div>
            <div className="headerActions">
              <button className="iconButton" onClick={() => void load()} title="Refresh" type="button">
                <RefreshCw size={16} aria-hidden="true" />
              </button>
              <button
                className="iconButton iconButtonAccent"
                disabled={!enabled || !encryptionConfigured}
                onClick={() => { setEditorError(""); setEditor(newEditor()); }}
                title={encryptionConfigured ? "New auth profile" : "Set RULESCAN_CREDENTIAL_KEY to save profiles"}
                type="button"
              >
                <Plus size={17} aria-hidden="true" />
              </button>
            </div>
          </div>

          {error && <div className="formNotice danger">{error}</div>}
          {enabled && !encryptionConfigured && (
            <div className="formNotice warn">
              <ShieldAlert size={15} aria-hidden="true" />
              RULESCAN_CREDENTIAL_KEY is not set on the backend, so profiles can&apos;t be saved.
              Generate one with <code>openssl rand -hex 32</code> and restart the stack.
            </div>
          )}

          {editor && (
            <form className="registryEditor" onSubmit={saveEditor}>
              <div className="registryEditorTitle">
                <KeyRound size={14} aria-hidden="true" />
                <strong>{editor.id ? `Edit "${editor.name}"` : "New auth profile"}</strong>
              </div>
              <div className="engagementPanel">
                <label className="wide2">
                  <span>Name</span>
                  <input
                    value={editor.name}
                    onChange={(e) => setEditor({ ...editor, name: e.target.value })}
                    placeholder="Staging admin"
                    required
                  />
                </label>
                <label className="wide2">
                  <span>Restrict to job</span>
                  <Select
                    ariaLabel="Restrict to job"
                    value={editor.engagementId}
                    onChange={(engagementId) => setEditor({ ...editor, engagementId })}
                    options={[
                      { value: "", label: "Any job" },
                      ...engagements.map((eng) => ({
                        value: eng.id,
                        label: `${eng.customerName} - ${eng.engagementName}`
                      }))
                    ]}
                  />
                </label>
                <label className="wide">
                  <span>Description</span>
                  <input
                    value={editor.description}
                    onChange={(e) => setEditor({ ...editor, description: e.target.value })}
                    placeholder="Role, environment, who issued the account..."
                  />
                </label>

                {editor.id && (
                  <label className="authInlineToggle wide">
                    <input
                      checked={editor.replaceCredentials}
                      onChange={(e) => setEditor({ ...editor, replaceCredentials: e.target.checked })}
                      type="checkbox"
                    />
                    <span>Replace the saved credentials (they can&apos;t be shown or partially edited)</span>
                  </label>
                )}

                {editor.replaceCredentials && (
                  <CredentialFields editor={editor} onChange={setEditor} />
                )}
              </div>

              {editorError && <div className="formNotice danger">{editorError}</div>}
              <div className="registryEditorActions">
                <button className="ghostButton" onClick={() => setEditor(null)} type="button">Cancel</button>
                <button className="runButton" disabled={saving} type="submit">
                  {saving && <Loader2 size={15} className="spin" aria-hidden="true" />}
                  {editor.id ? "Save changes" : "Save profile"}
                </button>
              </div>
            </form>
          )}

          {!loading && enabled && profiles.length === 0 && !editor && (
            <div className="mutedBlock">
              No auth profiles yet. Save a login flow or auth headers once, check that they work,
              then pick the profile on the scan form or attach it to a target.
            </div>
          )}

          {profiles.length > 0 && (
            <div className="registryTable">
              <div className="registryHead profileGrid">
                <span>Profile</span>
                <span>Credentials</span>
                <span>Job</span>
                <span>Last check</span>
                <span>Used by</span>
                <span />
              </div>
              {profiles.map((profile) => {
                const report = validationResult[profile.id];
                return (
                  <div className="registryRowGroup" key={profile.id}>
                    <div className="registryRow profileGrid">
                      <span className="registryName">
                        <strong>{profile.name}</strong>
                        {profile.description && <em>{profile.description}</em>}
                      </span>
                      <span className="registryChips">
                        {profile.loginUsername && (
                          <span className="chip">login: {profile.loginUsername}</span>
                        )}
                        {profile.secondaryLoginUsername && (
                          <span className="chip">2nd: {profile.secondaryLoginUsername}</span>
                        )}
                        {profile.headerNames.map((name) => (
                          <span className="chip" key={name}>{name}</span>
                        ))}
                      </span>
                      <span className="mutedText">
                        {profile.customerName ? `${profile.customerName}` : "Any job"}
                      </span>
                      <span>
                        <ValidationBadge profile={profile} />
                      </span>
                      <span className="mutedText">
                        {profile.targetCount} target(s), {profile.scanCount} scan(s)
                      </span>
                      <span className="rowActions">
                        <button
                          className="ghostButton"
                          onClick={() => setValidating({
                            id: profile.id,
                            target: profile.lastValidationTarget ?? ""
                          })}
                          type="button"
                        >
                          Check
                        </button>
                        <button className="iconButton" onClick={() => startEdit(profile)} title="Edit" type="button">
                          <Pencil size={14} aria-hidden="true" />
                        </button>
                        <button className="iconButton" onClick={() => void deleteProfile(profile)} title="Delete" type="button">
                          <Trash2 size={14} aria-hidden="true" />
                        </button>
                      </span>
                    </div>

                    {validating?.id === profile.id && (
                      <form className="inlineCheck" onSubmit={runValidation}>
                        <input
                          autoFocus
                          value={validating.target}
                          onChange={(e) => setValidating({ ...validating, target: e.target.value })}
                          placeholder="https://app.example.com - the site these credentials belong to"
                          required
                        />
                        <button className="runButton" disabled={validationBusy} type="submit">
                          {validationBusy && <Loader2 size={15} className="spin" aria-hidden="true" />}
                          Sign in now
                        </button>
                        <button className="ghostButton" onClick={() => setValidating(null)} type="button">Cancel</button>
                      </form>
                    )}

                    {report && (
                      <div className={`formNotice ${report.ok ? "ok" : "danger"}`}>
                        {report.ok
                          ? <CheckCircle2 size={15} aria-hidden="true" />
                          : <XCircle size={15} aria-hidden="true" />}
                        {report.message}
                        {report.landingUrl && <span className="mutedText"> - landed on {report.landingUrl}</span>}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </section>
    </main>
  );
}

function CredentialFields({
  editor,
  onChange
}: {
  editor: EditorState;
  onChange: (next: EditorState) => void;
}) {
  const login = editor.login;
  const setLogin = (patch: Partial<LoginFormFields>) =>
    onChange({ ...editor, login: { ...login, ...patch } });

  return (
    <>
      <label className="wide">
        <span>Auth headers</span>
        <textarea
          value={editor.headersText}
          onChange={(e) => onChange({ ...editor, headersText: e.target.value })}
          placeholder={"Cookie: session=abc123\nAuthorization: Bearer eyJhbGciOi..."}
          rows={3}
          spellCheck={false}
          autoComplete="off"
        />
      </label>

      <label className="authInlineToggle wide">
        <input
          checked={login.enabled}
          onChange={(e) => setLogin({ enabled: e.target.checked })}
          type="checkbox"
        />
        <span>Sign in with a login form</span>
      </label>

      {login.enabled && (
        <>
          <label className="wide2">
            <span>Login URL</span>
            <input value={login.loginUrl} onChange={(e) => setLogin({ loginUrl: e.target.value })} placeholder="/login" />
          </label>
          <label>
            <span>Method</span>
            <Select
              ariaLabel="Login method"
              value={login.method}
              onChange={(method) => setLogin({ method })}
              options={[{ value: "POST", label: "POST" }, { value: "GET", label: "GET" }]}
            />
          </label>
          <label>
            <span>Success URL</span>
            <input value={login.successUrl} onChange={(e) => setLogin({ successUrl: e.target.value })} placeholder="/account" />
          </label>
          <label>
            <span>User field</span>
            <input value={login.usernameField} onChange={(e) => setLogin({ usernameField: e.target.value })} />
          </label>
          <label>
            <span>Password field</span>
            <input value={login.passwordField} onChange={(e) => setLogin({ passwordField: e.target.value })} />
          </label>
          <label>
            <span>Username</span>
            <input value={login.username} onChange={(e) => setLogin({ username: e.target.value })} autoComplete="off" />
          </label>
          <label>
            <span>Password</span>
            <input value={login.password} onChange={(e) => setLogin({ password: e.target.value })} type="password" autoComplete="new-password" />
          </label>
          <label className="wide2">
            <span>Success text</span>
            <input value={login.successText} onChange={(e) => setLogin({ successText: e.target.value })} placeholder="Sign out" />
          </label>
          <label className="wide2">
            <span>Failure text</span>
            <input value={login.failureText} onChange={(e) => setLogin({ failureText: e.target.value })} placeholder="Invalid password" />
          </label>
          <label className="wide">
            <span>Extra form fields</span>
            <textarea
              value={login.extraFieldsText}
              onChange={(e) => setLogin({ extraFieldsText: e.target.value })}
              placeholder={"remember=true"}
              rows={2}
              spellCheck={false}
            />
          </label>

          <label className="authInlineToggle wide">
            <input
              checked={editor.secondEnabled}
              onChange={(e) => onChange({ ...editor, secondEnabled: e.target.checked })}
              type="checkbox"
            />
            <span>Second account for cross-account IDOR checks (same login form)</span>
          </label>
          {editor.secondEnabled && (
            <>
              <label className="wide2">
                <span>Second username</span>
                <input value={editor.secondUsername} onChange={(e) => onChange({ ...editor, secondUsername: e.target.value })} autoComplete="off" />
              </label>
              <label className="wide2">
                <span>Second password</span>
                <input value={editor.secondPassword} onChange={(e) => onChange({ ...editor, secondPassword: e.target.value })} type="password" autoComplete="new-password" />
              </label>
            </>
          )}
        </>
      )}
    </>
  );
}

function ValidationBadge({ profile }: { profile: CredentialProfileSummary }) {
  if (profile.lastValidationOk == null) {
    return <span className="scanStatusBadge">Never checked</span>;
  }
  return (
    <span
      className={`scanStatusBadge ${profile.lastValidationOk ? "completed" : "failed"}`}
      title={`${profile.lastValidationMessage ?? ""}${profile.lastValidationTarget ? ` (${profile.lastValidationTarget})` : ""}`}
    >
      {profile.lastValidationOk ? "Works" : "Failed"}
      {profile.lastValidatedAt && ` - ${formatRelative(profile.lastValidatedAt)}`}
    </span>
  );
}

function buildSecrets(editor: EditorState): CredentialSecretsInput | string {
  const customHeaders = parseCustomHeaders(editor.headersText);
  const login = buildLoginConfig(editor.login);
  if (editor.login.enabled && !login) {
    return "The login flow needs a login URL, username and password.";
  }
  const secondaryLogin = editor.secondEnabled
    ? buildLoginConfig({
        ...editor.login,
        username: editor.secondUsername,
        password: editor.secondPassword
      })
    : null;
  if (editor.secondEnabled && !secondaryLogin) {
    return "The second account needs a username and password.";
  }
  if (Object.keys(customHeaders).length === 0 && !login) {
    return "Add at least one auth header or a login flow.";
  }
  return { customHeaders, login, secondaryLogin };
}

function formatRelative(value: string) {
  const time = new Date(value).getTime();
  if (Number.isNaN(time)) return "";
  const minutes = Math.round((Date.now() - time) / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours}h ago`;
  return new Date(value).toLocaleDateString();
}

function redirectToLogin() {
  const from = `${window.location.pathname}${window.location.search}`;
  window.location.replace(`/login?from=${encodeURIComponent(from)}`);
}
