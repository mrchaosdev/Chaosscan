"use client";

import { Crosshair, Loader2, Pencil, Play, Plus, RefreshCw, ShieldCheck, Trash2 } from "lucide-react";
import { useRouter } from "next/navigation";
import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { NavRail } from "@/components/NavRail";
import { Select } from "@/components/Select";
import type {
  CredentialProfileList,
  CredentialProfileSummary,
  EngagementSummary,
  ScanJobResponse,
  TargetList,
  TargetSummary
} from "@/lib/types";

type Engine = "rulescan" | "zap" | "nmap" | "nikto";

const ENGINE_LABELS: Record<Engine, string> = {
  rulescan: "Chaos",
  zap: "OWASP ZAP",
  nmap: "Nmap",
  nikto: "Nikto"
};

type EditorState = {
  id: string | null;
  name: string;
  baseUrl: string;
  engagementId: string;
  customerName: string;
  engagementName: string;
  scopeHostsText: string;
  engine: Engine;
  maxPages: number;
  activeChecks: boolean;
  credentialProfileId: string;
  notes: string;
};

type LaunchState = { target: TargetSummary; authorized: boolean; authorizedBy: string };

const newEditor = (engagementId: string): EditorState => ({
  id: null,
  name: "",
  baseUrl: "",
  engagementId,
  customerName: "",
  engagementName: "",
  scopeHostsText: "",
  engine: "rulescan",
  maxPages: 50,
  activeChecks: false,
  credentialProfileId: "",
  notes: ""
});

export default function TargetsPage() {
  const router = useRouter();
  const [targets, setTargets] = useState<TargetSummary[]>([]);
  const [enabled, setEnabled] = useState(true);
  const [engagements, setEngagements] = useState<EngagementSummary[]>([]);
  const [profiles, setProfiles] = useState<CredentialProfileSummary[]>([]);
  const [jobFilter, setJobFilter] = useState(() =>
    typeof window === "undefined"
      ? ""
      : new URLSearchParams(window.location.search).get("engagementId") ?? ""
  );
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [editor, setEditor] = useState<EditorState | null>(null);
  const [saving, setSaving] = useState(false);
  const [editorError, setEditorError] = useState("");
  const [launch, setLaunch] = useState<LaunchState | null>(null);
  const [launching, setLaunching] = useState(false);
  const [launchError, setLaunchError] = useState("");

  const load = useCallback(async (filter: string) => {
    setError("");
    try {
      const query = filter ? `?engagementId=${encodeURIComponent(filter)}` : "";
      const res = await fetch(`/api/targets${query}`, { cache: "no-store" });
      if (res.status === 401) return redirectToLogin();
      const payload = (await res.json().catch(() => ({}))) as Partial<TargetList> & { error?: string };
      if (!res.ok) throw new Error(payload.error ?? "Could not load targets");
      setEnabled(Boolean(payload.enabled));
      setTargets(Array.isArray(payload.targets) ? payload.targets : []);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load targets");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => void load(jobFilter), 0);
    return () => window.clearTimeout(timer);
  }, [jobFilter, load]);

  useEffect(() => {
    fetch("/api/engagements?pageSize=100", { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : { engagements: [] }))
      .then((p: { engagements?: EngagementSummary[] }) =>
        setEngagements(Array.isArray(p.engagements) ? p.engagements : [])
      )
      .catch(() => setEngagements([]));
    fetch("/api/credential-profiles", { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : { profiles: [] }))
      .then((p: Partial<CredentialProfileList>) =>
        setProfiles(Array.isArray(p.profiles) ? p.profiles : [])
      )
      .catch(() => setProfiles([]));
  }, []);

  const editorProfiles = useMemo(
    () => profiles.filter(
      (profile) => !profile.engagementId || profile.engagementId === editor?.engagementId
    ),
    [editor?.engagementId, profiles]
  );

  function startEdit(target: TargetSummary) {
    setEditorError("");
    setEditor({
      id: target.id,
      name: target.name,
      baseUrl: target.baseUrl,
      engagementId: target.engagementId,
      customerName: "",
      engagementName: "",
      scopeHostsText: target.scopeHosts.join(", "),
      engine: (target.engine as Engine) ?? "rulescan",
      maxPages: target.maxPages,
      activeChecks: target.activeChecks,
      credentialProfileId: target.credentialProfileId ?? "",
      notes: target.notes ?? ""
    });
  }

  async function saveEditor(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!editor) return;
    setEditorError("");
    if (!editor.engagementId && !editor.customerName.trim()) {
      setEditorError("Pick a job or type a customer name for a new one.");
      return;
    }
    setSaving(true);
    try {
      const res = await fetch(editor.id ? `/api/targets/${editor.id}` : "/api/targets", {
        method: editor.id ? "PATCH" : "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          name: editor.name,
          baseUrl: editor.baseUrl,
          engagementId: editor.engagementId || undefined,
          customerName: editor.engagementId ? undefined : editor.customerName,
          engagementName: editor.engagementId ? undefined : editor.engagementName,
          scopeHosts: editor.scopeHostsText.split(/[,\n]/).map((v) => v.trim()).filter(Boolean),
          engine: editor.engine,
          maxPages: editor.maxPages,
          activeChecks: editor.activeChecks,
          credentialProfileId: editor.engine === "rulescan" ? editor.credentialProfileId : "",
          notes: editor.notes
        })
      });
      if (res.status === 401) return redirectToLogin();
      const payload = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) throw new Error(payload.error ?? "Could not save the target");
      setEditor(null);
      await load(jobFilter);
    } catch (err) {
      setEditorError(err instanceof Error ? err.message : "Could not save the target");
    } finally {
      setSaving(false);
    }
  }

  async function deleteTarget(target: TargetSummary) {
    if (!window.confirm(`Delete target "${target.name}"? Its past scans stay in History and Jobs.`)) return;
    const res = await fetch(`/api/targets/${target.id}`, { method: "DELETE" });
    if (res.status === 401) return redirectToLogin();
    if (!res.ok) {
      const payload = (await res.json().catch(() => ({}))) as { error?: string };
      setError(payload.error ?? "Could not delete the target");
      return;
    }
    await load(jobFilter);
  }

  function requestScan(target: TargetSummary) {
    setLaunchError("");
    const needsAuthorization = target.activeChecks || target.engine !== "rulescan";
    if (needsAuthorization) {
      setLaunch({ target, authorized: false, authorizedBy: "" });
    } else {
      void startScan({ target, authorized: false, authorizedBy: "" });
    }
  }

  async function startScan(state: LaunchState) {
    setLaunching(true);
    setLaunchError("");
    try {
      const res = await fetch(`/api/targets/${state.target.id}/scans`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          authorized: state.authorized,
          authorizedBy: state.authorizedBy.trim() || undefined
        })
      });
      if (res.status === 401) return redirectToLogin();
      const payload = (await res.json().catch(() => ({}))) as Partial<ScanJobResponse> & { error?: string };
      if (!res.ok || !payload.scanId) throw new Error(payload.error ?? "Could not start the scan");
      router.push(`/?scan=${payload.scanId}`);
    } catch (err) {
      setLaunchError(err instanceof Error ? err.message : "Could not start the scan");
      setLaunch(state);
    } finally {
      setLaunching(false);
    }
  }

  return (
    <main className="appShell">
      <NavRail />

      <section className="workbench">
        <div className="surface" style={{ marginTop: 18 }}>
          <div className="surfaceHeader">
            <div>
              <h2>Targets</h2>
              <span>
                {loading
                  ? "Loading..."
                  : enabled
                    ? `${targets.length} saved target(s) - set a site up once, then rescan it in one click`
                    : "Persistence unavailable"}
              </span>
            </div>
            <div className="headerActions">
              <div className="registryFilter">
                <Select
                  ariaLabel="Filter by job"
                  value={jobFilter}
                  onChange={setJobFilter}
                  options={[
                    { value: "", label: "All jobs" },
                    ...engagements.map((eng) => ({
                      value: eng.id,
                      label: `${eng.customerName} - ${eng.engagementName}`
                    }))
                  ]}
                />
              </div>
              <button className="iconButton" onClick={() => void load(jobFilter)} title="Refresh" type="button">
                <RefreshCw size={16} aria-hidden="true" />
              </button>
              <button
                className="iconButton iconButtonAccent"
                disabled={!enabled}
                onClick={() => { setEditorError(""); setEditor(newEditor(jobFilter)); }}
                title="New target"
                type="button"
              >
                <Plus size={17} aria-hidden="true" />
              </button>
            </div>
          </div>

          {error && <div className="formNotice danger">{error}</div>}

          {editor && (
            <form className="registryEditor" onSubmit={saveEditor}>
              <div className="registryEditorTitle">
                <Crosshair size={14} aria-hidden="true" />
                <strong>{editor.id ? `Edit "${editor.name}"` : "New target"}</strong>
              </div>
              <div className="engagementPanel">
                <label className="wide2">
                  <span>Base URL</span>
                  <input
                    value={editor.baseUrl}
                    onChange={(e) => setEditor({ ...editor, baseUrl: e.target.value })}
                    placeholder="https://app.example.com"
                    required
                  />
                </label>
                <label className="wide2">
                  <span>Name</span>
                  <input
                    value={editor.name}
                    onChange={(e) => setEditor({ ...editor, name: e.target.value })}
                    placeholder="Defaults to the host name"
                  />
                </label>
                <label className="wide2">
                  <span>Job</span>
                  <Select
                    ariaLabel="Job"
                    value={editor.engagementId}
                    onChange={(engagementId) => setEditor({ ...editor, engagementId })}
                    options={[
                      { value: "", label: "New job..." },
                      ...engagements.map((eng) => ({
                        value: eng.id,
                        label: `${eng.customerName} - ${eng.engagementName}`
                      }))
                    ]}
                  />
                </label>
                {editor.engagementId ? (
                  <label className="wide2">
                    <span>Scope hosts</span>
                    <input
                      value={editor.scopeHostsText}
                      onChange={(e) => setEditor({ ...editor, scopeHostsText: e.target.value })}
                      placeholder="app.example.com, *.example.com (defaults to the URL's host)"
                    />
                  </label>
                ) : (
                  <>
                    <label>
                      <span>Customer</span>
                      <input
                        value={editor.customerName}
                        onChange={(e) => setEditor({ ...editor, customerName: e.target.value })}
                        placeholder="Acme Corp"
                      />
                    </label>
                    <label>
                      <span>Engagement</span>
                      <input
                        value={editor.engagementName}
                        onChange={(e) => setEditor({ ...editor, engagementName: e.target.value })}
                        placeholder="Web assessment"
                      />
                    </label>
                    <label className="wide">
                      <span>Scope hosts</span>
                      <input
                        value={editor.scopeHostsText}
                        onChange={(e) => setEditor({ ...editor, scopeHostsText: e.target.value })}
                        placeholder="app.example.com, *.example.com (defaults to the URL's host)"
                      />
                    </label>
                  </>
                )}
                <label>
                  <span>Engine</span>
                  <Select
                    ariaLabel="Engine"
                    value={editor.engine}
                    onChange={(engine) => setEditor({ ...editor, engine })}
                    options={(Object.keys(ENGINE_LABELS) as Engine[]).map((value) => ({
                      value,
                      label: ENGINE_LABELS[value]
                    }))}
                  />
                </label>
                <label>
                  <span>Max pages</span>
                  <input
                    type="number"
                    min={1}
                    max={500}
                    value={editor.maxPages}
                    onChange={(e) => setEditor({ ...editor, maxPages: Number(e.target.value) || 1 })}
                  />
                </label>
                <label className="wide2">
                  <span>Auth profile</span>
                  <Select
                    ariaLabel="Auth profile"
                    disabled={editor.engine !== "rulescan"}
                    value={editor.engine === "rulescan" ? editor.credentialProfileId : ""}
                    onChange={(credentialProfileId) => setEditor({ ...editor, credentialProfileId })}
                    options={[
                      {
                        value: "",
                        label: editor.engine === "rulescan" ? "None (unauthenticated)" : "Only the Chaos engine scans authenticated"
                      },
                      ...editorProfiles.map((profile) => ({ value: profile.id, label: profile.name }))
                    ]}
                  />
                </label>
                <label className="authInlineToggle wide">
                  <input
                    checked={editor.activeChecks || editor.engine !== "rulescan"}
                    disabled={editor.engine !== "rulescan"}
                    onChange={(e) => setEditor({ ...editor, activeChecks: e.target.checked })}
                    type="checkbox"
                  />
                  <span>
                    Active checks (injection, XSS, SSRF...). Every launch still asks you to confirm
                    you&apos;re authorized; that confirmation is never saved.
                  </span>
                </label>
                <label className="wide">
                  <span>Notes</span>
                  <input
                    value={editor.notes}
                    onChange={(e) => setEditor({ ...editor, notes: e.target.value })}
                    placeholder="Test window, contacts, exclusions..."
                  />
                </label>
              </div>

              {editorError && <div className="formNotice danger">{editorError}</div>}
              <div className="registryEditorActions">
                <button className="ghostButton" onClick={() => setEditor(null)} type="button">Cancel</button>
                <button className="runButton" disabled={saving} type="submit">
                  {saving && <Loader2 size={15} className="spin" aria-hidden="true" />}
                  {editor.id ? "Save changes" : "Save target"}
                </button>
              </div>
            </form>
          )}

          {launch && (
            <form
              className="registryEditor"
              onSubmit={(event) => {
                event.preventDefault();
                const state = launch;
                setLaunch(null);
                void startScan(state);
              }}
            >
              <div className="registryEditorTitle">
                <ShieldCheck size={14} aria-hidden="true" />
                <strong>Confirm authorization for {launch.target.name}</strong>
              </div>
              <p className="mutedText">
                This scan sends active test payloads ({ENGINE_LABELS[launch.target.engine as Engine] ?? launch.target.engine}
                {launch.target.activeChecks ? ", active checks" : ""}) to {launch.target.scopeHosts.join(", ")}.
              </p>
              <div className="engagementPanel">
                <label className="authInlineToggle wide">
                  <input
                    checked={launch.authorized}
                    onChange={(e) => setLaunch({ ...launch, authorized: e.target.checked })}
                    type="checkbox"
                    required
                  />
                  <span>I have written authorization to actively test this scope.</span>
                </label>
                <label className="wide2">
                  <span>Authorized by (optional)</span>
                  <input
                    value={launch.authorizedBy}
                    onChange={(e) => setLaunch({ ...launch, authorizedBy: e.target.value })}
                    placeholder="Name / ticket of who signed off"
                  />
                </label>
              </div>
              <div className="registryEditorActions">
                <button className="ghostButton" onClick={() => setLaunch(null)} type="button">Cancel</button>
                <button className="runButton" disabled={!launch.authorized || launching} type="submit">
                  <Play size={15} aria-hidden="true" /> Start scan
                </button>
              </div>
            </form>
          )}
          {launchError && <div className="formNotice danger">{launchError}</div>}

          {!loading && enabled && targets.length === 0 && !editor && (
            <div className="mutedBlock">
              No targets{jobFilter ? " in this job" : ""} yet. Add a site with its engine, page budget and
              auth profile, then rescan it from here whenever you need a fresh result.
            </div>
          )}

          {targets.length > 0 && (
            <div className="registryTable">
              <div className="registryHead targetGrid">
                <span>Target</span>
                <span>Job</span>
                <span>Scan settings</span>
                <span>Last scan</span>
                <span />
              </div>
              {targets.map((target) => (
                <div className="registryRow targetGrid" key={target.id}>
                  <span className="registryName">
                    <strong>{target.name}</strong>
                    <em>{target.baseUrl}</em>
                  </span>
                  <span className="registryName">
                    <span>{target.customerName}</span>
                    <em>{target.engagementName}</em>
                  </span>
                  <span className="registryChips">
                    <span className="chip">{ENGINE_LABELS[target.engine as Engine] ?? target.engine}</span>
                    <span className="chip">{target.maxPages} pages</span>
                    {target.activeChecks && <span className="chip warn">active</span>}
                    {target.credentialProfileName && (
                      <span className="chip accent">auth: {target.credentialProfileName}</span>
                    )}
                  </span>
                  <span>
                    {target.lastScan ? (
                      <button
                        className="lastScanLink"
                        onClick={() => router.push(`/?scan=${target.lastScan?.id}`)}
                        title="Open this scan"
                        type="button"
                      >
                        <span className={`scanStatusBadge ${target.lastScan.status}`}>{target.lastScan.status}</span>
                        <span className="mutedText">
                          {target.lastScan.findingCount} finding(s)
                          {target.lastScan.criticalCount + target.lastScan.highCount > 0 &&
                            `, ${target.lastScan.criticalCount + target.lastScan.highCount} crit/high`}
                          {" - "}
                          {new Date(target.lastScan.createdAt).toLocaleDateString()}
                        </span>
                      </button>
                    ) : (
                      <span className="mutedText">Never scanned</span>
                    )}
                  </span>
                  <span className="rowActions">
                    <button
                      className="runButton compact"
                      disabled={launching}
                      onClick={() => requestScan(target)}
                      title="Scan now with the saved settings"
                      type="button"
                    >
                      <Play size={14} aria-hidden="true" /> Scan
                    </button>
                    <button className="iconButton" onClick={() => startEdit(target)} title="Edit" type="button">
                      <Pencil size={14} aria-hidden="true" />
                    </button>
                    <button className="iconButton" onClick={() => void deleteTarget(target)} title="Delete" type="button">
                      <Trash2 size={14} aria-hidden="true" />
                    </button>
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>
    </main>
  );
}

function redirectToLogin() {
  const from = `${window.location.pathname}${window.location.search}`;
  window.location.replace(`/login?from=${encodeURIComponent(from)}`);
}
