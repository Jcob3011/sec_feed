import React, { useEffect, useState, useCallback } from 'react';
import {
  AnalystNote,
  api,
  AlertNotification,
  buildExportUrl,
  clearAuth,
  CollectorStatus,
  getStoredUser,
  saveAuth,
  UserInfo,
  Vulnerability,
  VulnStats,
  WatchlistRule,
} from './api';

type Tab = 'feed' | 'sources' | 'watchlists' | 'alerts';

const STATUS_LABELS: Record<string, string> = {
  NEW: 'Nowe',
  INVESTIGATING: 'W analizie',
  MITIGATED: 'Załatane',
  IGNORED: 'Zignorowane',
};

export default function App() {
  const [tab, setTab] = useState<Tab>('feed');
  const [user, setUser] = useState<UserInfo | null>(getStoredUser());
  const [notice, setNotice] = useState<{ msg: string; error?: boolean } | null>(null);

  const [vulns, setVulns] = useState<Vulnerability[]>([]);
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [notesByVuln, setNotesByVuln] = useState<Record<number, AnalystNote[]>>({});
  const [noteDraft, setNoteDraft] = useState('');
  const [stats, setStats] = useState<VulnStats | null>(null);
  const [cacheStats, setCacheStats] = useState<Record<string, any> | null>(null);
  const [query, setQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [sourceFilter, setSourceFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');

  const [collectorStatus, setCollectorStatus] = useState<CollectorStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [srcId, setSrcId] = useState('');
  const [srcName, setSrcName] = useState('');
  const [srcUrl, setSrcUrl] = useState('');
  const [srcFormat, setSrcFormat] = useState('RSS');

  const [watchlists, setWatchlists] = useState<WatchlistRule[]>([]);
  const [alerts, setAlerts] = useState<AlertNotification[]>([]);
  const [newRuleName, setNewRuleName] = useState('');
  const [newRuleKeyword, setNewRuleKeyword] = useState('');
  const [newRuleSeverity, setNewRuleSeverity] = useState('HIGH');
  const [newRuleSource, setNewRuleSource] = useState('');
  const [newRuleWebhook, setNewRuleWebhook] = useState('');

  const [showAuthModal, setShowAuthModal] = useState(false);
  const [authMode, setAuthMode] = useState<'login' | 'register'>('login');
  const [authName, setAuthName] = useState('');
  const [authEmail, setAuthEmail] = useState('');
  const [authPassword, setAuthPassword] = useState('');

  const [showAddVuln, setShowAddVuln] = useState(false);
  const [vTitle, setVTitle] = useState('');
  const [vCve, setVCve] = useState('');
  const [vVendor, setVVendor] = useState('');
  const [vSeverity, setVSeverity] = useState('HIGH');
  const [vDesc, setVDesc] = useState('');

  const notify = (msg: string, error = false) => {
    setNotice({ msg, error });
    setTimeout(() => setNotice(null), 5000);
  };

  const loadFeed = useCallback(async () => {
    try {
      const [list, st, cst] = await Promise.all([
        api.getVulnerabilities({
          query,
          severity: severityFilter,
          source: sourceFilter,
          status: statusFilter,
        }),
        api.getStats(),
        api.getCacheStats(),
      ]);
      setVulns(list);
      setStats(st);
      setCacheStats(cst);
    } catch (err: any) {
      notify(err.message || 'Nie udało się pobrać listy podatności', true);
    }
  }, [query, severityFilter, sourceFilter, statusFilter]);

  const loadCollector = useCallback(async () => {
    try {
      setCollectorStatus(await api.getCollectorStatus());
    } catch (err: any) {
      notify(err.message || 'Brak połączenia z usługą zbierania źródeł', true);
    }
  }, []);

  const loadProtected = useCallback(async () => {
    if (!user) {
      setWatchlists([]);
      setAlerts([]);
      return;
    }
    try {
      const [wl, al] = await Promise.all([api.getWatchlists(), api.getNotifications()]);
      setWatchlists(wl);
      setAlerts(al);
    } catch (err: any) {
      notify(err.message || 'Nie udało się pobrać danych konta', true);
    }
  }, [user]);

  useEffect(() => {
    loadFeed();
    loadCollector();
  }, [loadFeed, loadCollector]);

  useEffect(() => {
    loadProtected();
  }, [loadProtected]);

  const loadNotesFor = async (vulnId: number) => {
    try {
      const list = await api.getNotes(vulnId);
      setNotesByVuln((prev) => ({ ...prev, [vulnId]: list }));
    } catch {
    }
  };

  const handleToggleRow = (id: number) => {
    if (expandedId === id) {
      setExpandedId(null);
      return;
    }
    setExpandedId(id);
    setNoteDraft('');
    loadNotesFor(id);
  };

  const handleAddNote = async (e: React.FormEvent, vulnId: number) => {
    e.preventDefault();
    if (!noteDraft.trim()) return;
    try {
      await api.addNote(vulnId, noteDraft.trim());
      setNoteDraft('');
      await loadNotesFor(vulnId);
      notify('Dodano notatkę');
    } catch (err: any) {
      notify(err.message || 'Wymagane zalogowanie', true);
    }
  };

  const handleDeleteNote = async (vulnId: number, noteId: number) => {
    try {
      await api.deleteNote(vulnId, noteId);
      await loadNotesFor(vulnId);
      notify('Usunięto notatkę');
    } catch (err: any) {
      notify(err.message || 'Wymagane zalogowanie', true);
    }
  };

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res =
        authMode === 'login'
          ? await api.login(authEmail, authPassword)
          : await api.register(authName, authEmail, authPassword);
      saveAuth(res);
      setUser(res.user);
      setShowAuthModal(false);
      setAuthPassword('');
      notify(`Zalogowano jako ${res.user.name}`);
    } catch (err: any) {
      notify(err.message || 'Nieprawidłowe dane logowania', true);
    }
  };

  const handleLogout = () => {
    clearAuth();
    setUser(null);
    setWatchlists([]);
    setAlerts([]);
    notify('Wylogowano z konta');
  };

  const handleSync = async (sourceId?: string) => {
    setBusy(true);
    try {
      const res = await api.syncCollector(sourceId);
      notify(`Pobrano ${res.totalPublished} wpisów (Circuit Breaker: ${res.circuitBreakerState})`);
      setTimeout(() => {
        loadFeed();
        loadCollector();
        loadProtected();
      }, 1000);
    } catch (err: any) {
      notify(err.message || 'Wymagane zalogowanie', true);
    } finally {
      setBusy(false);
    }
  };

  const handleAddSource = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.addSource({
        id: srcId,
        name: srcName,
        url: srcUrl,
        format: srcFormat,
      });
      setSrcId('');
      setSrcName('');
      setSrcUrl('');
      notify('Dodano nowe źródło RSS');
      loadCollector();
    } catch (err: any) {
      notify(err.message || 'Wymagane zalogowanie', true);
    }
  };

  const handleToggleSource = async (id: string) => {
    try {
      await api.toggleSource(id);
      loadCollector();
    } catch (err: any) {
      notify(err.message || 'Wymagane zalogowanie', true);
    }
  };

  const handleDeleteSource = async (id: string) => {
    try {
      await api.deleteSource(id);
      notify(`Usunięto źródło ${id}`);
      loadCollector();
    } catch (err: any) {
      notify(err.message || 'Wymagane zalogowanie', true);
    }
  };

  const handleSimulate = async () => {
    setBusy(true);
    try {
      const ev = await api.simulateDiscovery();
      notify(`Dodano testowy wpis ${ev.cveId}`);
      setTimeout(() => {
        loadFeed();
        loadProtected();
      }, 900);
    } catch (err: any) {
      notify(err.message || 'Wymagane zalogowanie', true);
    } finally {
      setBusy(false);
    }
  };

  const handleTestFailure = async () => {
    setBusy(true);
    try {
      const st = await api.testCircuitBreaker();
      setCollectorStatus(st);
      notify(`Sprawdzono niedostępne źródło — Circuit Breaker: ${st.state} (błędy: ${st.numberOfFailedCalls})`);
    } catch (err: any) {
      notify(err.message || 'Wymagane zalogowanie', true);
    } finally {
      setBusy(false);
    }
  };

  const handleStatusChange = async (id: number, status: string) => {
    try {
      await api.updateVulnStatus(id, status);
      notify(`Zaktualizowano status na: ${STATUS_LABELS[status] || status}`);
      loadFeed();
    } catch (err: any) {
      notify(err.message || 'Wymagane zalogowanie', true);
    }
  };

  const handleDeleteVuln = async (id: number) => {
    try {
      await api.deleteVulnerability(id);
      setExpandedId(null);
      notify('Usunięto wpis');
      loadFeed();
    } catch (err: any) {
      notify(err.message || 'Wymagane zalogowanie', true);
    }
  };

  const handleCreateVuln = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.createVulnerability({
        title: vTitle,
        cveId: vCve || null,
        vendor: vVendor || 'Inny',
        severity: vSeverity,
        description: vDesc,
        source: 'MANUAL',
        tags: vVendor ? vVendor.toLowerCase() : 'manual',
      });
      setShowAddVuln(false);
      setVTitle('');
      setVCve('');
      setVVendor('');
      setVDesc('');
      notify('Zapisano nową podatność');
      setTimeout(() => {
        loadFeed();
        loadProtected();
      }, 600);
    } catch (err: any) {
      notify(err.message, true);
    }
  };

  const handleAddWatchlist = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.createWatchlist({
        name: newRuleName,
        keyword: newRuleKeyword,
        minSeverity: newRuleSeverity,
        sourceFilter: newRuleSource || null,
        webhookUrl: newRuleWebhook || null,
      });
      setNewRuleName('');
      setNewRuleKeyword('');
      setNewRuleSource('');
      setNewRuleWebhook('');
      notify('Dodano regułę obserwowania');
      loadProtected();
    } catch (err: any) {
      notify(err.message, true);
    }
  };

  const handleDeleteWatchlist = async (id: number) => {
    try {
      await api.deleteWatchlist(id);
      notify('Usunięto regułę');
      loadProtected();
    } catch (err: any) {
      notify(err.message, true);
    }
  };

  const handleExport = (format: 'csv' | 'json') => {
    const url = buildExportUrl(format, {
      query,
      severity: severityFilter,
      source: sourceFilter,
      status: statusFilter,
    });
    window.open(url, '_blank');
  };

  const formatShortDate = (iso: string) => {
    const d = new Date(iso);
    return d.toLocaleDateString('pl-PL', { day: '2-digit', month: '2-digit', year: '2-digit' });
  };

  const unreadCount = alerts.filter((a) => !a.readFlag).length;
  const knownSources = Array.from(
    new Set([
      ...(collectorStatus ? Object.keys(collectorStatus.sources).filter((k) => k !== 'BROKEN_VENDOR_FEED') : []),
      ...(stats ? Object.keys(stats.bySource || {}) : []),
    ])
  ).sort();

  return (
    <div className="layout">
      <aside className="sidebar">
        <div>
          <div className="brand">
            <div className="brand-mark">SF</div>
            <div>
              <div className="brand-name">SecFeed</div>
              <span className="brand-sub">Monitor podatności</span>
            </div>
          </div>

          <nav className="nav">
            <button className={`nav-item ${tab === 'feed' ? 'active' : ''}`} onClick={() => setTab('feed')}>
              <span>Podatności</span>
              {stats && <span style={{ fontFamily: 'var(--mono)', fontSize: 11, color: 'var(--text-muted)' }}>{stats.total}</span>}
            </button>
            <button className={`nav-item ${tab === 'sources' ? 'active' : ''}`} onClick={() => setTab('sources')}>
              <span>Źródła</span>
            </button>
            <button className={`nav-item ${tab === 'watchlists' ? 'active' : ''}`} onClick={() => setTab('watchlists')}>
              <span>Watchlisty</span>
              {user && <span style={{ fontFamily: 'var(--mono)', fontSize: 11, color: 'var(--text-muted)' }}>{watchlists.length}</span>}
            </button>
            <button className={`nav-item ${tab === 'alerts' ? 'active' : ''}`} onClick={() => setTab('alerts')}>
              <span>Alerty</span>
              {unreadCount > 0 && <span className="nav-badge">{unreadCount}</span>}
            </button>
          </nav>
        </div>

        <div className="sidebar-footer">
          {user ? (
            <>
              <div className="user-box">
                <div className="user-box-name">{user.name}</div>
                <div className="user-box-email">{user.email}</div>
              </div>
              <button className="btn btn-ghost" onClick={handleLogout}>
                Wyloguj
              </button>
            </>
          ) : (
            <button className="btn" onClick={() => setShowAuthModal(true)}>
              Zaloguj się
            </button>
          )}
        </div>
      </aside>

      <div className="content">
        {notice && (
          <div className={`notice ${notice.error ? 'error' : ''}`}>
            <span>{notice.msg}</span>
            <button className="btn btn-ghost btn-sm" onClick={() => setNotice(null)}>
              Zamknij
            </button>
          </div>
        )}

        {tab === 'feed' && (
          <>
            <div className="page-header">
              <h1 className="page-title">Katalog podatności</h1>
              <div className="page-actions">
                <button className="btn btn-ghost" onClick={() => handleExport('csv')}>
                  Eksport CSV
                </button>
                <button className="btn btn-ghost" onClick={() => handleExport('json')}>
                  Eksport JSON
                </button>
                <button className="btn btn-ghost" disabled={busy} onClick={() => handleSync()}>
                  Odśwież źródła
                </button>
                <button
                  className="btn"
                  onClick={() => (user ? setShowAddVuln(true) : setShowAuthModal(true))}
                >
                  + Dodaj wpis
                </button>
              </div>
            </div>

            {stats && (
              <div className="metrics-strip">
                <div className="metric-cell">
                  <div className="metric-label">Wszystkie wpisy</div>
                  <div className="metric-val">{stats.total}</div>
                </div>
                <div className="metric-cell">
                  <div className="metric-label">Krytyczne</div>
                  <div className="metric-val" style={{ color: '#f87171' }}>
                    {stats.bySeverity?.CRITICAL || 0}
                  </div>
                </div>
                <div className="metric-cell">
                  <div className="metric-label">Wysokie</div>
                  <div className="metric-val" style={{ color: '#fb923c' }}>
                    {stats.bySeverity?.HIGH || 0}
                  </div>
                </div>
                <div className="metric-cell">
                  <div className="metric-label">Nowe</div>
                  <div className="metric-val">{stats.byStatus?.NEW || 0}</div>
                </div>
                <div className="metric-cell">
                  <div className="metric-label">Załatane</div>
                  <div className="metric-val" style={{ color: '#4ade80' }}>
                    {stats.byStatus?.MITIGATED || 0}
                  </div>
                </div>
              </div>
            )}

            <div className="toolbar">
              <input
                className="input input-grow"
                placeholder="Filtruj po CVE, tytule, producencie lub tagu..."
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
              <select className="select" value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
                <option value="ALL">Poziom: wszystkie</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>
              <select className="select" value={sourceFilter} onChange={(e) => setSourceFilter(e.target.value)}>
                <option value="ALL">Źródło: wszystkie</option>
                {knownSources.map((src) => (
                  <option key={src} value={src}>
                    {src}
                  </option>
                ))}
              </select>
              <select className="select" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
                <option value="ALL">Status: wszystkie</option>
                <option value="NEW">Nowe</option>
                <option value="INVESTIGATING">W analizie</option>
                <option value="MITIGATED">Załatane</option>
                <option value="IGNORED">Zignorowane</option>
              </select>
            </div>

            {vulns.length === 0 ? (
              <div className="empty-box">Brak wpisów spełniających wybrane filtry.</div>
            ) : (
              <div className="table-box">
                <div className="table-head">
                  <div>Poziom</div>
                  <div>CVE / ID</div>
                  <div>Tytuł</div>
                  <div>Źródło</div>
                  <div>CVSS</div>
                  <div>Status</div>
                  <div style={{ textAlign: 'right' }}>Data</div>
                </div>
                {vulns.map((v) => {
                  const isExpanded = expandedId === v.id;
                  const notes = notesByVuln[v.id] || [];
                  return (
                    <div className="vuln-row-wrap" key={v.id}>
                      <div
                        className={`vuln-row ${isExpanded ? 'expanded' : ''}`}
                        onClick={() => handleToggleRow(v.id)}
                      >
                        <div>
                          <span className={`sev-tag sev-${v.severity}`}>
                            <span className="sev-dot" />
                            {v.severity}
                          </span>
                        </div>
                        <div className="mono-id" title={v.cveId || v.externalId}>
                          {v.cveId || v.externalId}
                        </div>
                        <div style={{ minWidth: 0 }}>
                          <div className="row-title" title={v.title}>{v.title}</div>
                          {v.vendor && <div className="row-sub">{v.vendor}</div>}
                        </div>
                        <div>
                          <span className="source-chip">{v.source}</span>
                        </div>
                        <div className="cvss-val">{v.cvssScore ? v.cvssScore.toFixed(1) : '—'}</div>
                        <div onClick={(e) => e.stopPropagation()}>
                          <select
                            className="select"
                            style={{ padding: '3px 6px', fontSize: 12, width: '100%' }}
                            value={v.status}
                            onChange={(e) => handleStatusChange(v.id, e.target.value)}
                          >
                            <option value="NEW">Nowe</option>
                            <option value="INVESTIGATING">W analizie</option>
                            <option value="MITIGATED">Załatane</option>
                            <option value="IGNORED">Zignorowane</option>
                          </select>
                        </div>
                        <div className="date-val">{formatShortDate(v.publishedAt)}</div>
                      </div>

                      {isExpanded && (
                        <div className="row-detail">
                          <p className="detail-desc">{v.description || 'Brak szczegółowego opisu.'}</p>
                          <div className="detail-meta">
                            <div className="detail-tags">
                              {(v.tags || '')
                                .split(',')
                                .filter(Boolean)
                                .map((t) => (
                                  <span className="tag" key={t}>
                                    #{t.trim()}
                                  </span>
                                ))}
                            </div>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                              <span>Opublikowano: {new Date(v.publishedAt).toLocaleString('pl-PL')}</span>
                              {v.url && (
                                <a href={v.url} target="_blank" rel="noreferrer">
                                  Przejdź do artykułu
                                </a>
                              )}
                              {user && (
                                <button
                                  className="btn btn-danger btn-sm"
                                  onClick={() => handleDeleteVuln(v.id)}
                                >
                                  Usuń
                                </button>
                              )}
                            </div>
                          </div>

                          <div className="notes-box">
                            <div className="notes-title">Notatki analityka ({notes.length})</div>
                            {notes.map((n) => (
                              <div className="note-item" key={n.id}>
                                <div>
                                  <div className="note-meta">
                                    {n.authorEmail} · {new Date(n.createdAt).toLocaleString('pl-PL')}
                                  </div>
                                  <div style={{ fontSize: 13 }}>{n.content}</div>
                                </div>
                                {user && (
                                  <button
                                    className="btn btn-ghost btn-sm"
                                    onClick={() => handleDeleteNote(v.id, n.id)}
                                  >
                                    Usuń
                                  </button>
                                )}
                              </div>
                            ))}
                            {user ? (
                              <form className="note-form" onSubmit={(e) => handleAddNote(e, v.id)}>
                                <input
                                  className="input input-grow"
                                  placeholder="Dodaj notatkę z analizy (np. nie dotyczy naszych serwerów)..."
                                  value={noteDraft}
                                  onChange={(e) => setNoteDraft(e.target.value)}
                                />
                                <button className="btn btn-ghost btn-sm" type="submit">
                                  Zapisz notatkę
                                </button>
                              </form>
                            ) : (
                              <div className="row-sub">Zaloguj się, aby dodawać notatki.</div>
                            )}
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </>
        )}

        {tab === 'sources' && (
          <>
            <div className="page-header">
              <h1 className="page-title">Źródła danych</h1>
              <div className="page-actions">
                <button className="btn" disabled={busy} onClick={() => handleSync()}>
                  Synchronizuj wszystkie
                </button>
                <button className="btn btn-ghost" disabled={busy} onClick={handleSimulate}>
                  Wyślij testowe CVE
                </button>
                <button className="btn btn-danger" disabled={busy} onClick={handleTestFailure}>
                  Test awarii źródła
                </button>
              </div>
            </div>

            {user && (
              <div className="section-card">
                <h3>Dodaj własne źródło RSS / JSON</h3>
                <form onSubmit={handleAddSource} className="toolbar" style={{ marginBottom: 0 }}>
                  <input
                    className="input"
                    style={{ width: 150 }}
                    required
                    placeholder="Kod (np. Z3S)"
                    value={srcId}
                    onChange={(e) => setSrcId(e.target.value)}
                  />
                  <input
                    className="input"
                    style={{ minWidth: 180 }}
                    required
                    placeholder="Nazwa (np. Zaufana Trzecia Strona)"
                    value={srcName}
                    onChange={(e) => setSrcName(e.target.value)}
                  />
                  <input
                    className="input input-grow"
                    required
                    placeholder="https://example.com/feed.xml"
                    value={srcUrl}
                    onChange={(e) => setSrcUrl(e.target.value)}
                  />
                  <select className="select" value={srcFormat} onChange={(e) => setSrcFormat(e.target.value)}>
                    <option value="RSS">RSS / Atom</option>
                    <option value="CISA_KEV_JSON">CISA KEV JSON</option>
                  </select>
                  <button className="btn" type="submit">
                    Dodaj źródło
                  </button>
                </form>
              </div>
            )}

            <div className="table-box" style={{ marginBottom: 16 }}>
              <table className="simple-table">
                <thead>
                  <tr>
                    <th>Kod</th>
                    <th>Nazwa i adres</th>
                    <th>Format</th>
                    <th>Status</th>
                    <th>Pobrano</th>
                    <th style={{ textAlign: 'right' }}>Akcje</th>
                  </tr>
                </thead>
                <tbody>
                  {collectorStatus &&
                    Object.values(collectorStatus.sources).map((s) => (
                      <tr key={s.id} style={{ opacity: s.enabled ? 1 : 0.5 }}>
                        <td style={{ fontFamily: 'var(--mono)', fontSize: 12 }}>{s.id}</td>
                        <td>
                          <div style={{ fontWeight: 500 }}>{s.name}</div>
                          <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>{s.url}</div>
                          {s.lastError && (
                            <div style={{ fontSize: 11.5, color: '#f87171', marginTop: 2 }}>{s.lastError}</div>
                          )}
                        </td>
                        <td style={{ fontFamily: 'var(--mono)', fontSize: 12, color: 'var(--text-secondary)' }}>
                          {s.format}
                        </td>
                        <td>
                          <span
                            className={
                              !s.enabled
                                ? 'status-idle'
                                : s.lastStatus === 'OK'
                                ? 'status-ok'
                                : s.lastStatus === 'ERROR' || s.lastStatus === 'FALLBACK'
                                ? 'status-err'
                                : 'status-idle'
                            }
                          >
                            {s.enabled ? s.lastStatus : 'DISABLED'}
                          </span>
                        </td>
                        <td style={{ fontFamily: 'var(--mono)' }}>{s.lastFetchedCount}</td>
                        <td style={{ textAlign: 'right' }}>
                          {s.id !== 'BROKEN_VENDOR_FEED' && (
                            <div style={{ display: 'inline-flex', gap: 6 }}>
                              <button
                                className="btn btn-ghost btn-sm"
                                disabled={busy || !s.enabled}
                                onClick={() => handleSync(s.id)}
                              >
                                Pobierz
                              </button>
                              {user && (
                                <button
                                  className="btn btn-ghost btn-sm"
                                  onClick={() => handleToggleSource(s.id)}
                                >
                                  {s.enabled ? 'Wyłącz' : 'Włącz'}
                                </button>
                              )}
                              {user && !s.builtIn && (
                                <button
                                  className="btn btn-danger btn-sm"
                                  onClick={() => handleDeleteSource(s.id)}
                                >
                                  Usuń
                                </button>
                              )}
                            </div>
                          )}
                        </td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </div>

            <div className="grid-2">
              <div className="section-card">
                <h3>Stan Circuit Breakera</h3>
                {collectorStatus ? (
                  <div className="kv-list">
                    <div className="kv-row">
                      <span className="kv-key">Stan</span>
                      <span className="kv-val" style={{ color: collectorStatus.state === 'OPEN' ? '#f87171' : '#4ade80' }}>
                        {collectorStatus.state}
                      </span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-key">Wskaźnik błędów</span>
                      <span className="kv-val">{collectorStatus.failureRate}%</span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-key">Poprawne wywołania</span>
                      <span className="kv-val">{collectorStatus.numberOfSuccessfulCalls}</span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-key">Nieudane wywołania</span>
                      <span className="kv-val">{collectorStatus.numberOfFailedCalls}</span>
                    </div>
                  </div>
                ) : (
                  <div className="row-sub">Ładowanie...</div>
                )}
              </div>

              <div className="section-card">
                <h3>Statystyki pamięci podręcznej (Cache)</h3>
                {cacheStats ? (
                  <div className="kv-list">
                    {Object.entries(cacheStats).map(([name, s]) => (
                      <div className="kv-row" key={name}>
                        <span className="kv-key">{name}</span>
                        <span className="kv-val">
                          hit: {s.hitCount} / miss: {s.missCount} ({s.hitRate}%)
                        </span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="row-sub">Ładowanie...</div>
                )}
              </div>
            </div>
          </>
        )}

        {tab === 'watchlists' && (
          <>
            <div className="page-header">
              <h1 className="page-title">Reguły obserwowania (Watchlisty)</h1>
            </div>

            {!user ? (
              <div className="empty-box">
                <p style={{ marginBottom: 12 }}>Zaloguj się, aby zarządzać swoimi regułami alertów.</p>
                <button className="btn" onClick={() => setShowAuthModal(true)}>
                  Zaloguj się
                </button>
              </div>
            ) : (
              <>
                <div className="section-card">
                  <h3>Dodaj regułę</h3>
                  <form onSubmit={handleAddWatchlist} className="toolbar" style={{ marginBottom: 0 }}>
                    <input
                      className="input"
                      style={{ minWidth: 180 }}
                      required
                      placeholder="Nazwa reguły (np. Fortinet)"
                      value={newRuleName}
                      onChange={(e) => setNewRuleName(e.target.value)}
                    />
                    <input
                      className="input"
                      style={{ width: 160 }}
                      placeholder="Słowo kluczowe"
                      value={newRuleKeyword}
                      onChange={(e) => setNewRuleKeyword(e.target.value)}
                    />
                    <select
                      className="select"
                      value={newRuleSeverity}
                      onChange={(e) => setNewRuleSeverity(e.target.value)}
                    >
                      <option value="LOW">Min: LOW</option>
                      <option value="MEDIUM">Min: MEDIUM</option>
                      <option value="HIGH">Min: HIGH</option>
                      <option value="CRITICAL">Min: CRITICAL</option>
                    </select>
                    <select
                      className="select"
                      value={newRuleSource}
                      onChange={(e) => setNewRuleSource(e.target.value)}
                    >
                      <option value="">Dowolne źródło</option>
                      {knownSources.map((src) => (
                        <option key={src} value={src}>
                          {src}
                        </option>
                      ))}
                    </select>
                    <input
                      className="input input-grow"
                      placeholder="Webhook URL Discord / Slack (opcjonalnie)"
                      value={newRuleWebhook}
                      onChange={(e) => setNewRuleWebhook(e.target.value)}
                    />
                    <button className="btn" type="submit">
                      Dodaj
                    </button>
                  </form>
                </div>

                <div className="table-box">
                  <table className="simple-table">
                    <thead>
                      <tr>
                        <th>Nazwa</th>
                        <th>Słowo kluczowe</th>
                        <th>Minimalny poziom</th>
                        <th>Źródło</th>
                        <th>Webhook</th>
                        <th style={{ textAlign: 'right' }}>Akcja</th>
                      </tr>
                    </thead>
                    <tbody>
                      {watchlists.map((w) => (
                        <tr key={w.id}>
                          <td style={{ fontWeight: 500 }}>{w.name}</td>
                          <td style={{ fontFamily: 'var(--mono)', fontSize: 12 }}>{w.keyword || '*'}</td>
                          <td>
                            <span className={`sev-tag sev-${w.minSeverity}`}>
                              <span className="sev-dot" />
                              {w.minSeverity}
                            </span>
                          </td>
                          <td style={{ fontFamily: 'var(--mono)', fontSize: 12, color: 'var(--text-secondary)' }}>
                            {w.sourceFilter || 'Dowolne'}
                          </td>
                          <td style={{ fontFamily: 'var(--mono)', fontSize: 11.5, color: 'var(--text-muted)' }}>
                            {w.webhookUrl ? 'Skonfigurowany' : '—'}
                          </td>
                          <td style={{ textAlign: 'right' }}>
                            <button
                              className="btn btn-danger btn-sm"
                              onClick={() => handleDeleteWatchlist(w.id)}
                            >
                              Usuń
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </>
        )}

        {tab === 'alerts' && (
          <>
            <div className="page-header">
              <h1 className="page-title">Alerty</h1>
              {user && (
                <div className="page-actions">
                  <button className="btn btn-ghost" onClick={loadProtected}>
                    Odśwież
                  </button>
                  <button
                    className="btn"
                    onClick={async () => {
                      await api.markAllNotificationsRead();
                      loadProtected();
                    }}
                  >
                    Oznacz wszystkie jako przeczytane
                  </button>
                </div>
              )}
            </div>

            {!user ? (
              <div className="empty-box">
                <p style={{ marginBottom: 12 }}>Zaloguj się, aby wyświetlić wygenerowane alerty.</p>
                <button className="btn" onClick={() => setShowAuthModal(true)}>
                  Zaloguj się
                </button>
              </div>
            ) : alerts.length === 0 ? (
              <div className="empty-box">Brak alertów pasujących do Twoich reguł.</div>
            ) : (
              <div className="alert-list">
                {alerts.map((a) => (
                  <div className={`alert-item ${!a.readFlag ? 'unread' : ''}`} key={a.id}>
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 4 }}>
                        <span className={`sev-tag sev-${a.severity || 'INFO'}`}>
                          <span className="sev-dot" />
                          {a.severity || 'INFO'}
                        </span>
                        <span className="source-chip">{a.source}</span>
                        <span className="row-sub">Reguła: {a.matchedRule}</span>
                        {a.webhookStatus && a.webhookStatus !== 'NONE' && (
                          <span className={a.webhookSent ? 'status-ok' : 'status-err'}>
                            Webhook: {a.webhookStatus}
                          </span>
                        )}
                      </div>
                      <div style={{ fontWeight: 500, marginBottom: 2 }}>{a.title}</div>
                      <div className="row-sub">
                        {a.message} · {a.recipientEmail} · {new Date(a.createdAt).toLocaleString('pl-PL')}
                      </div>
                    </div>
                    {!a.readFlag && (
                      <button
                        className="btn btn-ghost btn-sm"
                        onClick={async () => {
                          await api.markNotificationRead(a.id);
                          loadProtected();
                        }}
                      >
                        Przeczytane
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </>
        )}
      </div>

      {showAuthModal && (
        <div className="modal-backdrop" onClick={() => setShowAuthModal(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h2>{authMode === 'login' ? 'Logowanie' : 'Rejestracja'}</h2>
            <form onSubmit={handleAuthSubmit}>
              {authMode === 'register' && (
                <div className="field">
                  <label>Imię i nazwisko</label>
                  <input
                    className="input"
                    required
                    placeholder="Jan Kowalski"
                    value={authName}
                    onChange={(e) => setAuthName(e.target.value)}
                  />
                </div>
              )}
              <div className="field">
                <label>Adres e-mail</label>
                <input
                  className="input"
                  type="email"
                  required
                  placeholder="nazwa@domena.pl"
                  value={authEmail}
                  onChange={(e) => setAuthEmail(e.target.value)}
                />
              </div>
              <div className="field">
                <label>Hasło</label>
                <input
                  className="input"
                  type="password"
                  required
                  placeholder="••••••••"
                  value={authPassword}
                  onChange={(e) => setAuthPassword(e.target.value)}
                />
              </div>
              <div style={{ display: 'flex', gap: 8, marginTop: 16 }}>
                <button className="btn" type="submit" style={{ flex: 1 }}>
                  {authMode === 'login' ? 'Zaloguj się' : 'Utwórz konto'}
                </button>
                <button
                  className="btn btn-ghost"
                  type="button"
                  onClick={() => setAuthMode(authMode === 'login' ? 'register' : 'login')}
                >
                  {authMode === 'login' ? 'Rejestracja' : 'Logowanie'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {showAddVuln && (
        <div className="modal-backdrop" onClick={() => setShowAddVuln(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h2>Nowa podatność</h2>
            <form onSubmit={handleCreateVuln}>
              <div className="field">
                <label>Tytuł</label>
                <input className="input" required value={vTitle} onChange={(e) => setVTitle(e.target.value)} />
              </div>
              <div className="field">
                <label>Identyfikator CVE (opcjonalnie)</label>
                <input className="input" placeholder="CVE-2026-1234" value={vCve} onChange={(e) => setVCve(e.target.value)} />
              </div>
              <div className="field">
                <label>Producent / technologia</label>
                <input className="input" placeholder="np. Apache, Linux, Cisco" value={vVendor} onChange={(e) => setVVendor(e.target.value)} />
              </div>
              <div className="field">
                <label>Poziom krytyczności</label>
                <select className="select" value={vSeverity} onChange={(e) => setVSeverity(e.target.value)}>
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="LOW">LOW</option>
                </select>
              </div>
              <div className="field">
                <label>Opis</label>
                <input className="input" value={vDesc} onChange={(e) => setVDesc(e.target.value)} />
              </div>
              <div style={{ display: 'flex', gap: 8, marginTop: 16 }}>
                <button className="btn" type="submit" style={{ flex: 1 }}>
                  Zapisz
                </button>
                <button className="btn btn-ghost" type="button" onClick={() => setShowAddVuln(false)}>
                  Anuluj
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
