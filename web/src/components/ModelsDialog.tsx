// Local AI & Models manager: configure, download (opt-in from Hugging Face),
// and start/stop local llama-server instances for Model A (naming & agent LLM)
// and Model B (OSS function embeddings), plus local oss-index.db status.

import { useEffect, useState } from 'react';
import { api, type ModelsConfig, type ModelsStatus } from '../api';
import { Modal } from './Dialogs';
import { PathPickerModal } from './PathPicker';
import { refreshModelsStatus, setState, useStore } from '../store';

type Tab = 'llm' | 'embed' | 'agent' | 'presets';

function fmtBytes(n?: number): string {
  if (!n || n <= 0) return '0 B';
  if (n >= 1e9) return (n / 1e9).toFixed(2) + ' GB';
  if (n >= 1e6) return (n / 1e6).toFixed(1) + ' MB';
  if (n >= 1e3) return (n / 1e3).toFixed(0) + ' KB';
  return n + ' B';
}

const close = () => setState({ dialog: null });

export function ModelsDialog({ initialTab = 'llm' }: { initialTab?: Tab }) {
  const cached = useStore((s) => s.modelsStatus);
  const agent = useStore((s) => s.agent);
  // Models run on another computer: the app starts no servers.
  const app = useStore((s) => s.features.app);
  const [st, setSt] = useState<ModelsStatus | null>(cached);
  const [cfg, setCfg] = useState<ModelsConfig | null>(cached?.config ?? null);
  const [tab, setTab] = useState<Tab>(app ? 'agent' : initialTab);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [showLog, setShowLog] = useState(false);
  // Agent & endpoint settings (unified here so all AI config lives in one dialog)
  const [agEndpoint, setAgEndpoint] = useState(agent?.endpoint ?? 'http://127.0.0.1:8080/v1');
  const [agModel, setAgModel] = useState(agent?.model ?? '');
  const [agTemp, setAgTemp] = useState(agent?.temperature ?? 0.2);
  const [agMaxSteps, setAgMaxSteps] = useState(agent?.maxSteps ?? 60);
  const [agMaxToolChars, setAgMaxToolChars] = useState(agent?.maxToolChars ?? 8000);
  const [agApiKey, setAgApiKey] = useState('');
  const [agModels, setAgModels] = useState<string[]>([]);
  const [agProbe, setAgProbe] = useState('');
  const agLocal = /:\/\/(127\.|localhost|\[::1\])/.test(agEndpoint);
  const [picker, setPicker] = useState<null | {
    title: string;
    mode: 'file' | 'dir';
    initialPath?: string;
    ext?: string;
    field: keyof ModelsConfig;
    autoSave?: 'probe' | 'save';
  }>(null);

  useEffect(() => {
    if (!agent) return;
    setAgEndpoint(agent.endpoint);
    setAgModel(agent.model);
    setAgTemp(agent.temperature);
    setAgMaxSteps(agent.maxSteps);
    setAgMaxToolChars(agent.maxToolChars);
  }, [agent]);

  const saveAgentSettings = async () => {
    const c = await api.setAgentConfig({
      endpoint: agEndpoint,
      model: agModel,
      temperature: agTemp,
      maxSteps: agMaxSteps,
      maxToolChars: agMaxToolChars,
      ...(agApiKey ? { apiKey: agApiKey } : {}),
    });
    setState({ agent: c });
    return c;
  };

  const testAgentEndpoint = async () => {
    setAgProbe('Testing…');
    try {
      await saveAgentSettings();
      const r = await api.agentModels();
      setAgModels(r.models ?? []);
      setAgProbe(r.reachable ? `reachable, ${r.models?.length ?? 0} model(s)` : `not reachable: ${r.error ?? ''}`);
    } catch (e: any) {
      setAgProbe(String(e.message ?? e));
    }
  };

  const load = async (refreshGpus = false, syncCfg = false) => {
    try {
      const s = await api.modelsStatus(refreshGpus);
      setSt(s);
      setState({ modelsStatus: s });
      if (syncCfg || !cfg) setCfg(s.config);
      return s;
    } catch (e: any) {
      setErr(String(e.message ?? e));
      return null;
    }
  };

  useEffect(() => {
    void load(true, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Poll while a server is starting/loading or a download is active.
  useEffect(() => {
    const active = st?.llm.loading || st?.embed.loading || st?.download.running;
    if (!active) return;
    const t = setInterval(() => {
      void load(false, !!st?.download.running);
    }, 1000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [st?.llm.loading, st?.embed.loading, st?.download.running]);

  const patchCfg = (p: Partial<ModelsConfig>) =>
    setCfg((prev) => (prev ? { ...prev, ...p } : prev));

  const saveConfig = async (overrideCfg?: ModelsConfig, refreshGpus = false) => {
    const target = overrideCfg ?? cfg;
    if (!target) return;
    setBusy(true);
    setErr('');
    try {
      const s = await api.setModelsConfig(target);
      setSt(s);
      setCfg(s.config);
      setState({ modelsStatus: s });
      if (refreshGpus) await load(true, false);
    } catch (e: any) {
      setErr(String(e.message ?? e));
    } finally {
      setBusy(false);
    }
  };

  const startSlot = async (slot: 'llm' | 'embed', overrides?: Partial<ModelsConfig>) => {
    setBusy(true);
    setErr('');
    try {
      const payload = { ...(cfg ?? {}), ...(overrides ?? {}) };
      const s = await api.startModel(slot, payload);
      setSt(s);
      setCfg(s.config);
      setState({ modelsStatus: s });
      if (slot === 'llm') {
        const ac = await api.agentConfig();
        setState({ agent: ac });
      }
    } catch (e: any) {
      setErr(String(e.message ?? e));
    } finally {
      setBusy(false);
    }
  };

  const stopSlot = async (slot: 'llm' | 'embed') => {
    setBusy(true);
    setErr('');
    try {
      const s = await api.stopModel(slot);
      setSt(s);
      setState({ modelsStatus: s });
    } catch (e: any) {
      setErr(String(e.message ?? e));
    } finally {
      setBusy(false);
    }
  };

  const startDownload = async (presetId: string) => {
    setErr('');
    try {
      const d = await api.downloadModel(presetId);
      setSt((prev) => (prev ? { ...prev, download: d } : prev));
    } catch (e: any) {
      setErr(String(e.message ?? e));
    }
  };

  const cancelDownload = async () => {
    try {
      await api.cancelDownload();
      await load(false, false);
    } catch (e: any) {
      setErr(String(e.message ?? e));
    }
  };

  const applyPreset = async (presetId: string) => {
    const pr = st?.presets.find((p) => p.id === presetId);
    if (!pr || !cfg) return;
    const patch: Partial<ModelsConfig> = {};
    let hasDraft = false;
    for (const f of pr.files) {
      if (f.role === 'llm') patch.llmModel = f.dest;
      if (f.role === 'draft') { patch.llmDraft = f.dest; hasDraft = true; }
      if (f.role === 'embed') patch.embedModel = f.dest;
      if (f.role === 'oss_index') patch.ossIndexPath = f.dest;
    }
    if (pr.slot === 'llm' && !hasDraft) patch.llmDraft = '';
    const next = { ...cfg, ...patch };
    setCfg(next);
    const s = await api.setModelsConfig(next);
    setSt(s);
    setState({ modelsStatus: s });
    setTab(pr.slot);
  };

  const dl = st?.download;
  const dlPct = dl && dl.bytesExpected > 0
    ? Math.min(100, Math.round((100 * dl.bytesDownloaded) / dl.bytesExpected))
    : 0;

  const llmStatusText = st?.llm.reachable
    ? `Running & ready (${st.llm.endpoint})`
    : st?.llm.loading
      ? 'Loading model into VRAM…'
      : 'Stopped';
  const embedStatusText = st?.embed.reachable
    ? `Running & ready (${st.embed.endpoint})`
    : st?.embed.loading
      ? 'Loading encoder into VRAM…'
      : 'Stopped';

  return (
    <Modal title={app ? 'AI agent' : 'Local AI & Models'} onClose={() => { void refreshModelsStatus(); close(); }}>
      <div hidden={app} style={{ display: app ? 'none' : 'flex', gap: 6, marginBottom: 10, borderBottom: '1px solid var(--border)', paddingBottom: 6 }}>
        <button className={'btn small' + (tab === 'llm' ? ' primary' : '')} onClick={() => setTab('llm')}>
          <span style={{ color: st?.llm.reachable ? 'var(--ok)' : st?.llm.loading ? 'var(--warn)' : 'var(--fg-dim)' }}>●</span>{' '}
          Model A · Naming &amp; Agent
        </button>
        <button className={'btn small' + (tab === 'embed' ? ' primary' : '')} onClick={() => setTab('embed')}>
          <span style={{ color: st?.embed.reachable ? 'var(--ok)' : st?.embed.loading ? 'var(--warn)' : 'var(--fg-dim)' }}>●</span>{' '}
          Model B · OSS &amp; CVE
        </button>
        <button className={'btn small' + (tab === 'agent' ? ' primary' : '')} onClick={() => setTab('agent')}>
          Agent &amp; Endpoint
        </button>
        <button className={'btn small' + (tab === 'presets' ? ' primary' : '')} onClick={() => setTab('presets')}>
          Downloads{dl?.running ? ` (${dlPct}%)` : ''}
        </button>
      </div>

      {!st || !cfg ? (
        err ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div className="warn">Failed to load model manager: {err}</div>
            {err.includes('404') && (
              <div style={{ fontSize: 12, color: 'var(--fg-dim)' }}>
                The running <code>kraftwerk-server</code> binary does not expose <code>/api/models/status</code> yet — rebuild and restart <code>kraftwerk-server</code>.
              </div>
            )}
            <div>
              <button className="btn small" onClick={() => { setErr(''); void load(true, true); }}>
                Retry
              </button>
            </div>
          </div>
        ) : (
          <div className="progress"><div className="spinner" /> Loading model manager…</div>
        )
      ) : (
        <>
          {/* Shared runtime settings */}
          {(tab === 'llm' || tab === 'embed') && (
            <div className="settings-section" style={{ marginBottom: 10 }}>
              <div className="settings-title">Runtime</div>
              <div className="row">
                <label>llama-server</label>
                <input
                  type="text"
                  value={cfg.llamaServerBin}
                  placeholder={st.llamaServerBinResolved || 'path to llama-server (or add to PATH)'}
                  onChange={(e) => patchCfg({ llamaServerBin: e.target.value })}
                />
                <button
                  className="btn small"
                  disabled={busy}
                  onClick={() => setPicker({
                    title: 'Select llama-server executable',
                    mode: 'file',
                    initialPath: cfg.llamaServerBin || st.llamaServerBinResolved || '',
                    field: 'llamaServerBin',
                    autoSave: 'probe',
                  })}
                >
                  Browse…
                </button>
                <button className="btn small" disabled={busy} onClick={() => void saveConfig(undefined, true)}>
                  Probe
                </button>
              </div>
              {!st.llamaServerFound && (
                <div className="warn" style={{ marginTop: 4 }}>
                  <code>llama-server</code> not found on PATH. Enter or browse to its full path above to launch models from Studio.
                </div>
              )}
              <div className="row">
                <label>Models folder</label>
                <input
                  type="text"
                  value={cfg.modelsDir}
                  onChange={(e) => patchCfg({ modelsDir: e.target.value })}
                />
                <button
                  className="btn small"
                  disabled={busy}
                  onClick={() => setPicker({
                    title: 'Select models folder',
                    mode: 'dir',
                    initialPath: cfg.modelsDir,
                    field: 'modelsDir',
                    autoSave: 'save',
                  })}
                >
                  Browse…
                </button>
                <button className="btn small" disabled={busy} onClick={() => void saveConfig()}>Scan</button>
              </div>
              <div className="row">
                <label>GPU device</label>
                <select value={cfg.gpuDevice} onChange={(e) => patchCfg({ gpuDevice: e.target.value })}>
                  <option value="">
                    {st.gpus.length > 1
                      ? (() => {
                          const best = [...st.gpus].sort((a, b) => (b.freeMiB ?? 0) - (a.freeMiB ?? 0))[0];
                          return `Auto (best VRAM: ${best.label})`;
                        })()
                      : 'Auto (default)'}
                  </option>
                  {st.gpus.map((g) => (
                    <option key={g.id} value={g.id}>{g.label}</option>
                  ))}
                </select>
              </div>
            </div>
          )}

          {/* Tab 1: Model A */}
          {tab === 'llm' && (
            <div className="settings-section">
              <div className="settings-title" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span>Model A · Naming &amp; Agent LLM</span>
                <span style={{ fontSize: 12, color: st.llm.reachable ? 'var(--ok)' : st.llm.loading ? 'var(--warn)' : 'var(--fg-dim)' }}>
                  ● {llmStatusText}
                </span>
              </div>
              <div className="row">
                <label>Model GGUF</label>
                <input
                  type="text"
                  list="kw-gguf-files"
                  value={cfg.llmModel}
                  placeholder="select or paste path to .gguf"
                  onChange={(e) => patchCfg({ llmModel: e.target.value })}
                />
                <button
                  className="btn small"
                  disabled={busy}
                  onClick={() => setPicker({
                    title: 'Select Model A (.gguf)',
                    mode: 'file',
                    initialPath: cfg.llmModel || cfg.modelsDir,
                    ext: '.gguf',
                    field: 'llmModel',
                  })}
                >
                  Browse…
                </button>
              </div>
              <div className="row">
                <label>Draft GGUF</label>
                <input
                  type="text"
                  list="kw-gguf-files"
                  value={cfg.llmDraft}
                  placeholder="optional DFlash drafter .gguf (blank = off)"
                  onChange={(e) => patchCfg({ llmDraft: e.target.value })}
                />
                <button
                  className="btn small"
                  disabled={busy}
                  onClick={() => setPicker({
                    title: 'Select DFlash drafter (.gguf)',
                    mode: 'file',
                    initialPath: cfg.llmDraft || cfg.llmModel || cfg.modelsDir,
                    ext: '.gguf',
                    field: 'llmDraft',
                  })}
                >
                  Browse…
                </button>
              </div>
              <datalist id="kw-gguf-files">
                {st.localFiles.map((f) => (
                  <option key={f.path} value={f.path}>{f.name} ({fmtBytes(f.sizeBytes)})</option>
                ))}
              </datalist>
              <div className="row">
                <label>Port / Ctx</label>
                <input type="number" min={1024} max={65535} style={{ width: 90, flex: 'none' }}
                       value={cfg.llmPort} onChange={(e) => patchCfg({ llmPort: Number(e.target.value) })} />
                <input type="number" min={4096} max={131072} step={4096} style={{ width: 100, flex: 'none' }}
                       title="Total KV cache context (shared across Parallel slots)"
                       value={cfg.llmCtxSize} onChange={(e) => patchCfg({ llmCtxSize: Number(e.target.value) })} />
                <span className="hint">Parallel</span>
                <input type="number" min={1} max={16} style={{ width: 60, flex: 'none' }}
                       title="Concurrent slots (1 gives the Agent the entire context window without splitting VRAM)"
                       value={cfg.llmParallel} onChange={(e) => patchCfg({ llmParallel: Number(e.target.value) })} />
                <span className="hint">Think</span>
                <input type="number" min={-1} max={8192} style={{ width: 65, flex: 'none' }}
                       title="--reasoning-budget (0 disables thinking tokens for fast naming)"
                       value={cfg.llmReasoningBudget} onChange={(e) => patchCfg({ llmReasoningBudget: Number(e.target.value) })} />
              </div>
              {(() => {
                const perSlot = Math.floor((cfg.llmCtxSize || 0) / Math.max(1, cfg.llmParallel || 1));
                const tooSmall = perSlot < 16384;
                const hugeKv = (cfg.llmCtxSize || 0) > 65536;
                return (
                  <div className="hint" style={{ marginTop: 2, color: tooSmall || hugeKv ? 'var(--warn)' : undefined }}>
                    Effective context: <b>{perSlot.toLocaleString()} tokens / request</b>
                    {tooSmall && ' — too small for AgentPane tool loops; set Parallel = 1 and Ctx = 32768 or 40960.'}
                    {!tooSmall && hugeKv && ' — very large total Ctx can spill KV cache to CPU RAM and slow decode; use Parallel = 1 with Ctx = 32768–40960 instead.'}
                  </div>
                );
              })()}
              <div className="row" style={{ marginTop: 8, gap: 6 }}>
                <button className="btn primary" disabled={busy || !cfg.llmModel} onClick={() => void startSlot('llm')}>
                  {st.llm.managed ? 'Restart Model A' : 'Start Model A'}
                </button>
                <button className="btn" disabled={busy || !st.llm.managed} onClick={() => void stopSlot('llm')}>
                  Stop
                </button>
                <button className="btn small" onClick={() => setShowLog((v) => !v)}>
                  {showLog ? 'Hide log' : 'Show log'}
                </button>
              </div>
              {st.llm.lastError && <div className="error-box" style={{ marginTop: 6 }}>{st.llm.lastError}</div>}
              {showLog && st.llm.logTail && (
                <pre className="mono" style={{ maxHeight: 160, overflow: 'auto', fontSize: 11, marginTop: 6, padding: 6, background: 'var(--bg-alt)' }}>
                  {st.llm.logTail}
                </pre>
              )}
            </div>
          )}

          {/* Tab 2: Model B & OSS Index */}
          {tab === 'embed' && (
            <div className="settings-section">
              <div className="settings-title" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span>Model B · OSS Function Index &amp; Embeddings</span>
                <span style={{ fontSize: 12, color: st.embed.reachable ? 'var(--ok)' : st.embed.loading ? 'var(--warn)' : 'var(--fg-dim)' }}>
                  ● {embedStatusText}
                </span>
              </div>
              <div className="row">
                <label>OSS index DB</label>
                <input
                  type="text"
                  value={cfg.ossIndexPath}
                  placeholder="~/.cache/kraftwerk/oss-index.db"
                  onChange={(e) => patchCfg({ ossIndexPath: e.target.value })}
                />
                <button
                  className="btn small"
                  disabled={busy}
                  onClick={() => setPicker({
                    title: 'Select oss-index.db',
                    mode: 'file',
                    initialPath: cfg.ossIndexPath || '~/.cache/kraftwerk',
                    ext: '.db,.sqlite,.sqlite3',
                    field: 'ossIndexPath',
                    autoSave: 'save',
                  })}
                >
                  Browse…
                </button>
                <button className="btn small" disabled={busy} onClick={() => void saveConfig()}>Check</button>
              </div>
              <div className="hint" style={{ marginBottom: 8 }}>
                {st.ossIndex.exists ? (
                  <span style={{ color: 'var(--ok)' }}>
                    ✓ Loaded: {st.ossIndex.projects ?? 0} libraries · {(st.ossIndex.signatures ?? 0).toLocaleString()} signatures
                    {st.ossIndex.embeddingDim ? ` · ${st.ossIndex.embeddingDim}-d Model B vectors` : ' · Tier 1 structural only'}
                    {st.ossIndex.sizeBytes ? ` (${fmtBytes(st.ossIndex.sizeBytes)})` : ''}
                  </span>
                ) : (
                  <span style={{ color: 'var(--warn)' }}>
                    oss-index.db not found. Download it in the "Download presets" tab or build with build_oss_index.py.
                  </span>
                )}
              </div>
              <div className="row">
                <label>Encoder GGUF</label>
                <input
                  type="text"
                  list="kw-gguf-files"
                  value={cfg.embedModel}
                  placeholder="kraftwerk-re-oss-embed-0.6b-v1-q8_0.gguf"
                  onChange={(e) => patchCfg({ embedModel: e.target.value })}
                />
                <button
                  className="btn small"
                  disabled={busy}
                  onClick={() => setPicker({
                    title: 'Select Model B encoder (.gguf)',
                    mode: 'file',
                    initialPath: cfg.embedModel || cfg.modelsDir,
                    ext: '.gguf',
                    field: 'embedModel',
                  })}
                >
                  Browse…
                </button>
              </div>
              <div className="row">
                <label>Embed port</label>
                <input type="number" min={1024} max={65535} style={{ width: 90, flex: 'none' }}
                       value={cfg.embedPort} onChange={(e) => patchCfg({ embedPort: Number(e.target.value) })} />
                <span className="hint">Automatically used by CVE Check and OSS Libraries scan when running.</span>
              </div>
              <div className="row" style={{ marginTop: 8, gap: 6 }}>
                <button className="btn primary" disabled={busy || !cfg.embedModel} onClick={() => void startSlot('embed')}>
                  {st.embed.managed ? 'Restart Model B' : 'Start Model B'}
                </button>
                <button className="btn" disabled={busy || !st.embed.managed} onClick={() => void stopSlot('embed')}>
                  Stop
                </button>
                <button className="btn small" onClick={() => setShowLog((v) => !v)}>
                  {showLog ? 'Hide log' : 'Show log'}
                </button>
              </div>
              {st.embed.lastError && <div className="error-box" style={{ marginTop: 6 }}>{st.embed.lastError}</div>}
              {showLog && st.embed.logTail && (
                <pre className="mono" style={{ maxHeight: 160, overflow: 'auto', fontSize: 11, marginTop: 6, padding: 6, background: 'var(--bg-alt)' }}>
                  {st.embed.logTail}
                </pre>
              )}
            </div>
          )}

          {/* Tab 3: Agent & Endpoint */}
          {tab === 'agent' && (
            <div className="settings-section">
              <div className="settings-title">Agent &amp; OpenAI-Compatible Endpoint</div>
              <div className="row">
                <label>Endpoint</label>
                <input type="text" value={agEndpoint} onChange={(e) => setAgEndpoint(e.target.value)} />
              </div>
              {!agLocal && (
                <div className="warn" style={{ marginTop: 4 }}>
                  This endpoint is not on this machine: code from the binary will be sent there.
                </div>
              )}
              <div className="row">
                <label>Model</label>
                <input type="text" value={agModel} onChange={(e) => setAgModel(e.target.value)} list="kw-agent-models" placeholder="server default" />
                <datalist id="kw-agent-models">{agModels.map((m) => <option key={m} value={m} />)}</datalist>
              </div>
              <div className="row">
                <label>Temperature</label>
                <input type="number" step="0.05" min="0" max="2" value={agTemp} onChange={(e) => setAgTemp(Number(e.target.value))} />
              </div>
              <div className="row">
                <label>Max steps</label>
                <input type="number" min="1" max="200" value={agMaxSteps} onChange={(e) => setAgMaxSteps(Number(e.target.value))} />
              </div>
              <div className="row">
                <label>Tool output cap</label>
                <input type="number" min="500" step="500" value={agMaxToolChars} onChange={(e) => setAgMaxToolChars(Number(e.target.value))} />
              </div>
              <div className="row">
                <label>API key</label>
                <input type="text" value={agApiKey} onChange={(e) => setAgApiKey(e.target.value)} placeholder={agent?.hasApiKey ? '(set)' : 'not needed for local llama-server'} />
              </div>
              <div className="hint" style={{ marginTop: 6 }}>
                {app ? 'An OpenAI-compatible server on your network, for example llama-server on a PC in your network, or a service. The code the agent reads is sent there.'
                  : 'Starting local Model A updates the endpoint automatically; change it here to point at any remote or custom OpenAI-compatible server.'}
              </div>
              {agProbe && <div className="hint" style={{ marginTop: 4 }}>{agProbe}</div>}
              <div className="row" style={{ marginTop: 8, gap: 6 }}>
                <button className="btn" onClick={() => void testAgentEndpoint()}>Test endpoint</button>
                <button
                  className="btn primary"
                  onClick={async () => {
                    await saveAgentSettings();
                    setAgProbe('Saved.');
                  }}
                >
                  Save agent settings
                </button>
              </div>
            </div>
          )}

          {/* Tab 4: Presets & Download */}
          {tab === 'presets' && (
            <div className="settings-section">
              <div className="settings-title">Kraftwerk RE Models (Hugging Face)</div>
              {st.offline && (
                <div className="warn" style={{ marginBottom: 8 }}>
                  <code>KRAFTWERK_OFFLINE</code> is set: network downloads are disabled.
                </div>
              )}
              {dl?.running && (
                <div style={{ marginBottom: 10, padding: 8, border: '1px solid var(--border)', borderRadius: 4 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                    <span>
                      Downloading <b>{dl.currentFile}</b> ({dl.fileIndex}/{dl.fileTotal}) — {fmtBytes(dl.bytesDownloaded)} / ~{fmtBytes(dl.bytesExpected)} ({dlPct}%)
                    </span>
                    <button className="btn small" onClick={() => void cancelDownload()}>Cancel</button>
                  </div>
                  <div className="naming-bar"><div style={{ width: dlPct + '%' }} /></div>
                </div>
              )}
              {dl?.error && !dl.running && (
                <div className="error-box" style={{ marginBottom: 8 }}>{dl.error}</div>
              )}
              {st.presets.map((pr) => (
                <div key={pr.id} style={{ padding: 8, marginBottom: 8, border: '1px solid var(--border)', borderRadius: 4 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                    <div>
                      <b>{pr.label}</b>{' '}
                      <span style={{ color: 'var(--fg-dim)', fontSize: 12 }}>({fmtBytes(pr.approxBytes)})</span>
                      <div style={{ fontSize: 12, color: 'var(--fg-dim)', marginTop: 2 }}>{pr.description}</div>
                    </div>
                    <div style={{ display: 'flex', gap: 6, flexShrink: 0 }}>
                      {pr.installed ? (
                        <button className="btn small primary" onClick={() => void applyPreset(pr.id)}>
                          Use preset ✓
                        </button>
                      ) : (
                        <button
                          className="btn small primary"
                          disabled={st.offline || !!dl?.running}
                          onClick={() => void startDownload(pr.id)}
                        >
                          Download
                        </button>
                      )}
                    </div>
                  </div>
                  <div style={{ fontSize: 11, color: 'var(--fg-dim)', marginTop: 4 }} className="mono">
                    {pr.files.map((f) => (
                      <div key={f.filename}>
                        {f.present ? '✓' : '○'} {f.filename} ({f.repo})
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </>
      )}

      {err && <div className="error-box" style={{ marginTop: 8 }}>{err}</div>}

      <div className="actions" style={{ marginTop: 10 }}>
        {cfg && tab !== 'presets' && (
          <button className="btn" disabled={busy} onClick={() => void saveConfig()}>Save config</button>
        )}
        <button className="btn primary" onClick={() => { void refreshModelsStatus(); close(); }}>Close</button>
      </div>
      {picker && cfg && (
        <PathPickerModal
          title={picker.title}
          mode={picker.mode}
          initialPath={picker.initialPath}
          ext={picker.ext}
          extraRoots={cfg.modelsDir ? [{ label: 'Models folder', path: cfg.modelsDir }] : undefined}
          onClose={() => setPicker(null)}
          onSelect={(chosen) => {
            const p = picker;
            setPicker(null);
            const next: ModelsConfig = { ...cfg, [p.field]: chosen };
            setCfg(next);
            if (p.autoSave === 'probe') void saveConfig(next, true);
            else if (p.autoSave === 'save') void saveConfig(next, false);
          }}
        />
      )}
    </Modal>
  );
}
