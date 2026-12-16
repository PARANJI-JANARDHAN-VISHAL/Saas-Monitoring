import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Cpu,
  Database,
  Download,
  FileSearch,
  FileText,
  FileUp,
  Layers,
  Loader2,
  RefreshCw,
  ScanText,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Users,
} from 'lucide-react';
import {
  analyzeText,
  downloadDriveFile,
  errorMessage,
  getFileAnalysisSummary,
  getFilePiiFindings,
  getFileUserRelationships,
  getFiles,
  getOcrStatus,
  getOfflineAnalysisJob,
  getOneDriveStatus,
  getPrivacyFindings,
  getRelationshipSummary,
  getSimilarFiles,
  getUserFileRelationships,
  getUsers,
  runOfflineAnalysis,
  retryFailedOfflineAnalysis,
  scanOcrDocument,
  startOneDriveOAuth,
  syncDriveFiles,
  syncOneDriveFiles,
} from '../api';
import RelationshipTree from '../components/RelationshipTree';
import { useAuth } from '../context/AuthContext';
import {
  Badge,
  btnPrimary,
  btnSecondary,
  Drawer,
  EmptyState,
  ErrorState,
  formatDateTime,
  formatNumber,
  formatScore,
  InlineNotice,
  KeyValue,
  labelClass,
  LoadingState,
  PageHeader,
  Panel,
  SearchInput,
  selectClass,
  StatCard,
  timeAgo,
} from '../components/ui';

const CATEGORY_TONE = { SAFE: 'green', SENSITIVE: 'amber', HIGH_RISK: 'red' };

export default function SensitiveFiles() {
  const { user } = useAuth();
  const [tab, setTab] = useState('files');
  const [files, setFiles] = useState([]);
  const [findings, setFindings] = useState([]);
  const [analysisSummary, setAnalysisSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [fileQuery, setFileQuery] = useState('');
  const [findingCategory, setFindingCategory] = useState('');
  const [syncing, setSyncing] = useState(false);
  const [oneDriveSyncing, setOneDriveSyncing] = useState(false);
  const [oneDriveStatus, setOneDriveStatus] = useState(null);
  const [downloadError, setDownloadError] = useState('');
  const [offlineBusy, setOfflineBusy] = useState(false);
  const [offlineNotice, setOfflineNotice] = useState('');
  const pollTimer = useRef(null);
  const pollGeneration = useRef(0);

  useEffect(() => () => {
    pollGeneration.current += 1;
    clearTimeout(pollTimer.current);
  }, []);

  const [selectedFile, setSelectedFile] = useState(null);
  const [fileFindings, setFileFindings] = useState([]);
  const [similarFiles, setSimilarFiles] = useState([]);
  const [fileRelationships, setFileRelationships] = useState(null);
  const [relSummary, setRelSummary] = useState(null);
  const [treeMode, setTreeMode] = useState('file-to-user');
  const [treeFileId, setTreeFileId] = useState('');
  const [treeUserId, setTreeUserId] = useState('');
  const [treeData, setTreeData] = useState(null);
  const [treeLoading, setTreeLoading] = useState(false);
  const [treeError, setTreeError] = useState('');
  const [directoryUsers, setDirectoryUsers] = useState([]);
  const [fileLoading, setFileLoading] = useState(false);
  const [similarLoading, setSimilarLoading] = useState(false);
  const [fileError, setFileError] = useState('');

  const [analyzeOpen, setAnalyzeOpen] = useState(false);
  const [analyzeValue, setAnalyzeValue] = useState('');
  const [analyzeBusy, setAnalyzeBusy] = useState(false);
  const [analyzeError, setAnalyzeError] = useState('');
  const [analyzeResult, setAnalyzeResult] = useState(null);
  const [scanMode, setScanMode] = useState('text');
  const [ocrFile, setOcrFile] = useState(null);
  const [ocrBusy, setOcrBusy] = useState(false);
  const [ocrResult, setOcrResult] = useState(null);
  const [ocrStatus, setOcrStatus] = useState(null);
  const [ocrStatusLoading, setOcrStatusLoading] = useState(true);
  const ocrEntities = ocrResult?.entities || [];
  const ocrHasDetectedEntities = ocrEntities.length > 0;
  const ocrHasLowScoreFinding = ocrResult?.category === 'SAFE' && ocrHasDetectedEntities;

  const load = useCallback(
    async ({ silent = false } = {}) => {
      if (silent) setRefreshing(true);
      else setLoading(true);
      setError('');
      try {
        const [fileResult, findingResult, summaryResult, relsResult, odStatusResult] = await Promise.all([
          getFiles({ limit: 100 }),
          getPrivacyFindings({ limit: 200, category: findingCategory || undefined }),
          getFileAnalysisSummary().catch(() => null),
          getRelationshipSummary().catch(() => null),
          getOneDriveStatus().catch(() => null),
        ]);
        setFiles(Array.isArray(fileResult) ? fileResult : []);
        setFindings(Array.isArray(findingResult) ? findingResult : []);
        if (summaryResult) setAnalysisSummary(summaryResult);
        if (relsResult) setRelSummary(relsResult);
        if (odStatusResult) setOneDriveStatus(odStatusResult);
      } catch (err) {
        setError(errorMessage(err, 'Could not load file metadata or PII findings.'));
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [findingCategory],
  );

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    if (tab !== 'relationships') return;
    if (user?.role === 'ADMIN') {
      getUsers({ limit: 100 })
        .then((res) => setDirectoryUsers(Array.isArray(res) ? res : []))
        .catch(() => setDirectoryUsers([]));
    } else if (user?.user_id) {
      setDirectoryUsers([{ user_id: user.user_id, display_name: user.display_name || user.user_id, email: user.email }]);
    }
  }, [tab, user]);

  const loadRelationshipTree = useCallback(async (mode, targetId) => {
    if (!targetId) {
      setTreeData(null);
      setTreeError('');
      return;
    }
    setTreeLoading(true);
    setTreeError('');
    try {
      const res =
        mode === 'user-to-file'
          ? await getUserFileRelationships(targetId)
          : await getFileUserRelationships(targetId);
      setTreeData(res || null);
    } catch (err) {
      setTreeData(null);
      setTreeError(errorMessage(err, 'Could not load relationship tree data.'));
    } finally {
      setTreeLoading(false);
    }
  }, []);

  useEffect(() => {
    if (tab !== 'relationships') return;
    if (treeMode === 'file-to-user') {
      const target = treeFileId || files[0]?.file_id || '';
      if (target && target !== treeFileId) setTreeFileId(target);
      loadRelationshipTree('file-to-user', target);
    } else {
      const defaultUser =
        treeUserId ||
        relSummary?.top_active_users?.[0]?.user_id ||
        directoryUsers[0]?.user_id ||
        user?.user_id ||
        '';
      if (defaultUser && defaultUser !== treeUserId) setTreeUserId(defaultUser);
      loadRelationshipTree('user-to-file', defaultUser);
    }
  }, [tab, treeMode, treeFileId, treeUserId, files, relSummary, directoryUsers, user, loadRelationshipTree]);

  useEffect(() => {
    getOcrStatus()
      .then(setOcrStatus)
      .catch(() => setOcrStatus({ available: false }))
      .finally(() => setOcrStatusLoading(false));
  }, []);

  const metrics = useMemo(() => {
    const high = findings.filter((item) => item.category === 'HIGH_RISK').length;
    const sensitive = findings.filter((item) => item.category === 'SENSITIVE').length;
    const engines = [...new Set(findings.map((item) => item.engine).filter(Boolean))];
    return { high, sensitive, engines };
  }, [findings]);

  const visibleFiles = useMemo(() => {
    const needle = fileQuery.trim().toLowerCase();
    if (!needle) return files;
    return files.filter((file) =>
      [file.name, file.owner_email, file.mime_type, file.source]
        .filter(Boolean)
        .some((value) => String(value).toLowerCase().includes(needle)),
    );
  }, [files, fileQuery]);

  const openFile = async (file) => {
    setSelectedFile(file);
    setFileFindings([]);
    setSimilarFiles([]);
    setFileRelationships(null);
    setFileError('');
    setFileLoading(true);
    setSimilarLoading(true);
    try {
      const [fFindings, simFiles, relData] = await Promise.all([
        getFilePiiFindings(file.file_id).catch(() => []),
        getSimilarFiles(file.file_id).catch(() => []),
        getFileUserRelationships(file.file_id).catch(() => null),
      ]);
      setFileFindings(Array.isArray(fFindings) ? fFindings : []);
      setSimilarFiles(Array.isArray(simFiles) ? simFiles : []);
      setFileRelationships(relData);
    } catch (err) {
      setFileError(errorMessage(err, 'Could not load findings or access history for this file.'));
    } finally {
      setFileLoading(false);
      setSimilarLoading(false);
    }
  };

  const syncFiles = async () => {
    setSyncing(true);
    setError('');
    setOfflineNotice('Refreshing Google Drive metadata…');
    try {
      const result = await syncDriveFiles();
      await load({ silent: true });
      setOfflineNotice(`Google Drive refreshed ${result?.synchronized ?? 0} file records. Starting content analysis…`);
      await triggerOfflineAnalysis(false);
    } catch (err) {
      setError(errorMessage(err, 'Could not synchronize Google Drive metadata.'));
    } finally {
      setSyncing(false);
    }
  };

  const syncOneDrive = async () => {
    setOneDriveSyncing(true);
    setError('');
    setOfflineNotice('Syncing OneDrive file metadata…');
    try {
      const result = await syncOneDriveFiles();
      await load({ silent: true });
      setOfflineNotice(`OneDrive refreshed ${result?.synchronized ?? 0} file records. Starting content analysis…`);
      await triggerOfflineAnalysis(false);
    } catch (err) {
      setError(errorMessage(err, 'Could not synchronize Microsoft OneDrive metadata.'));
    } finally {
      setOneDriveSyncing(false);
    }
  };

  const connectOneDrive = async () => {
    setOneDriveSyncing(true);
    setError('');
    try {
      const res = await startOneDriveOAuth();
      if (res?.authorization_url) {
        window.location.assign(res.authorization_url);
      }
    } catch (err) {
      setError(errorMessage(err, 'Could not initiate OneDrive authorization.'));
    } finally {
      setOneDriveSyncing(false);
    }
  };

  const triggerOfflineAnalysis = async (force = false, retryOnly = false) => {
    setOfflineBusy(true);
    setOfflineNotice('');
    setError('');
    try {
      const res = retryOnly
        ? await retryFailedOfflineAnalysis(true)
        : await runOfflineAnalysis({ force, background: true });
      if (res?.job_id && res?.status === 'RUNNING') {
        setOfflineNotice(res.message || 'Offline content analysis initiated in background. Tracking progress…');
        clearTimeout(pollTimer.current);
        const generation = ++pollGeneration.current;
        let attempts = 0;
        let consecutiveErrors = 0;
        const poll = async () => {
          if (generation !== pollGeneration.current) return;
          attempts += 1;
          try {
            const job = await getOfflineAnalysisJob(res.job_id);
            if (generation !== pollGeneration.current) return;
            consecutiveErrors = 0;
            if (job?.status === 'COMPLETED') {
              setOfflineNotice(
                `Offline analysis finished: ${job.processed || 0} analyzed, ${job.skipped || 0} unchanged, ${job.failed || 0} failed. ${job.failed ? 'Open failed files to see the error, then retry failed files.' : ''} Sensitive files: ${job.sensitive_count || 0}.`
              );
              setOfflineBusy(false);
              await load({ silent: true });
              return;
            } else if (job?.status === 'FAILED') {
              setError(`Offline analysis job failed: ${job.error || 'Execution failure'}`);
              setOfflineBusy(false);
              await load({ silent: true });
              return;
            } else if (attempts >= 600) {
              setOfflineNotice(`Analysis job ${res.job_id} is still running. Refresh the page to check its results.`);
              setOfflineBusy(false);
              await load({ silent: true });
              return;
            } else {
              const completed = (job?.processed || 0) + (job?.skipped || 0) + (job?.failed || 0);
              const total = job?.total || 0;
              if (total > 0) {
                setAnalysisSummary((previous) => ({
                  ...(previous || {}),
                  total,
                  completed: (job?.processed || 0) + (job?.skipped || 0),
                  failed: job?.failed || 0,
                  pending: Math.max(0, total - completed),
                }));
              }
              setOfflineNotice(
                `Analyzing cloud content… ${completed}/${total} files checked (${job?.processed || 0} scanned, ${job?.skipped || 0} unchanged, ${job?.failed || 0} failed)`
              );
            }
          } catch {
            consecutiveErrors += 1;
            if (consecutiveErrors >= 3) {
              setError(`Could not refresh progress for job ${res.job_id}. The job may still be running. Refresh the page to check.`);
              setOfflineBusy(false);
              return;
            }
          }
          if (generation === pollGeneration.current) {
            pollTimer.current = setTimeout(poll, Math.min(15000, 2500 * (consecutiveErrors + 1)));
          }
        };
        pollTimer.current = setTimeout(poll, 2500);
      } else {
        setOfflineNotice(
          `Offline analysis finished: ${res.processed || 0} analyzed, ${res.skipped || 0} unchanged, ${res.failed || 0} failed. ${res.failed ? 'Open failed files to see the error, then retry failed files.' : ''} Sensitive files: ${res.sensitive_count || 0}.`
        );
        setOfflineBusy(false);
        await load({ silent: true });
      }
    } catch (err) {
      setError(errorMessage(err, 'Offline cloud analysis failed.'));
      setOfflineBusy(false);
    }
  };

  const runAnalysis = async (event) => {
    event.preventDefault();
    setAnalyzeError('');
    setAnalyzeResult(null);
    setOcrResult(null);
    if (!analyzeValue.trim()) {
      setAnalyzeError('Enter text to analyse.');
      return;
    }
    setAnalyzeBusy(true);
    try {
      const result = await analyzeText(analyzeValue);
      setAnalyzeResult(result);
      setAnalyzeValue('');
      load({ silent: true });
    } catch (err) {
      setAnalyzeError(errorMessage(err, 'Privacy analysis failed.'));
    } finally {
      setAnalyzeBusy(false);
    }
  };

  const runOcrScan = async (event) => {
    event.preventDefault();
    setAnalyzeError('');
    setAnalyzeResult(null);
    setOcrResult(null);
    if (!ocrFile) {
      setAnalyzeError('Choose an image or PDF to scan.');
      return;
    }
    setOcrBusy(true);
    try {
      const result = await scanOcrDocument(ocrFile);
      // The OCR endpoint wraps the actual privacy finding in `finding`, with
      // engine, page count and risk assessment alongside it. Normalize that
      // response for the result card instead of reading score/category from
      // the wrapper (which left the UI showing only "/100").
      const finding = result?.finding || result;
      const rawScore = finding?.sensitivity_score;
      const scoreValue = rawScore == null || rawScore === '' ? Number.NaN : Number(rawScore);
      const sensitivityScore = Number.isFinite(scoreValue) ? scoreValue : null;
      const category = finding?.category || (
        sensitivityScore == null ? 'UNKNOWN' : sensitivityScore >= 60 ? 'HIGH_RISK' : sensitivityScore >= 20 ? 'SENSITIVE' : 'SAFE'
      );
      setOcrResult({
        ...finding,
        category,
        critical_credentials_detected: Boolean(finding?.critical_credentials_detected),
        sensitivity_score: sensitivityScore,
        ocr_engine: result?.ocr_engine || finding?.ocr_engine,
        page_count: result?.page_count ?? finding?.page_count ?? 1,
        risk_assessment: result?.risk_assessment ?? null,
        scanned_file_name: ocrFile.name,
      });
      setOcrFile(null);
      load({ silent: true });
    } catch (err) {
      setAnalyzeError(errorMessage(err, 'OCR scan failed.'));
    } finally {
      setOcrBusy(false);
    }
  };

  const closeAnalyze = () => {
    setAnalyzeOpen(false);
    setAnalyzeValue('');
    setOcrFile(null);
    setAnalyzeError('');
    setAnalyzeResult(null);
    setOcrResult(null);
    setScanMode('text');
  };

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Data protection"
        title="Sensitive files & PII findings"
        subtitle="Review cloud file metadata, run controlled text checks, or OCR a user-selected image/PDF. The app stores derived findings and risk results, not source content."
        actions={
          <>
            <button type="button" className={btnSecondary} onClick={() => load({ silent: true })} disabled={refreshing}>
              <RefreshCw size={14} className={refreshing ? 'animate-spin' : ''} />
              Refresh
            </button>
            <button type="button" className={btnSecondary} onClick={() => { setScanMode('text'); setAnalyzeOpen(true); setAnalyzeError(''); setAnalyzeResult(null); setOcrResult(null); }}>
              <ScanText size={15} />
              Analyse text
            </button>
            <button type="button" className={btnPrimary} onClick={() => { setScanMode('ocr'); setAnalyzeOpen(true); setAnalyzeError(''); setAnalyzeResult(null); setOcrResult(null); }}>
              <FileUp size={15} />
              Scan image/PDF
            </button>
          </>
        }
      />

      {error ? <ErrorState message={error} onRetry={() => load()} /> : null}

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Cloud files loaded" value={formatNumber(files.length)} hint="Newest 100 metadata records" icon={FileText} tone="blue" loading={loading} />
        <StatCard label="High-risk findings" value={formatNumber(metrics.high)} hint="Score ≥ 60 in loaded findings" icon={ShieldAlert} tone="red" loading={loading} />
        <StatCard label="Sensitive findings" value={formatNumber(metrics.sensitive)} hint="Score 20–59 in loaded findings" icon={FileSearch} tone="amber" loading={loading} />
        <StatCard label="Detection engines" value={metrics.engines.length ? metrics.engines.join(', ') : '—'} hint="Engine recorded per finding" icon={ShieldCheck} tone="green" loading={loading} />
      </div>

      <div className="flex gap-1 border-b border-slate-800">
        {[
          ['files', `Cloud files (${files.length})`],
          ['relationships', `Access relationships (${relSummary?.total_relationships || 0})`],
          ['findings', `PII findings (${findings.length})`],
        ].map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setTab(key)}
            className={`border-b-2 px-4 py-2.5 text-xs font-semibold transition ${
              tab === key ? 'border-blue-500 text-blue-300' : 'border-transparent text-slate-500 hover:text-slate-300'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'files' ? (
        <div className="space-y-4">
          {/* Offline Cloud Content Analysis & Vector Index Panel */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white/80 dark:bg-slate-900/60 p-4 shadow-sm backdrop-blur">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3">
              <div className="flex items-center gap-2.5">
                <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-blue-500/10 text-blue-600 dark:text-blue-400">
                  <Database size={16} />
                </div>
                <div>
                  <h3 className="text-xs font-bold uppercase tracking-wider text-slate-900 dark:text-slate-100">
                    Offline Cloud Content Analysis & Vector Index
                  </h3>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">
                    Phase 1 Pipeline: Deep PII extraction (.txt, .docx, .xlsx, .pdf, OCR), incremental caching, and safe vector representation.
                  </p>
                </div>
              </div>
              {['ADMIN', 'USER'].includes(user?.role) ? (
                <div className="flex items-center gap-2">
                  {(analysisSummary?.failed || 0) > 0 ? (
                    <button
                      type="button"
                      className={btnSecondary}
                      onClick={() => triggerOfflineAnalysis(false, true)}
                      disabled={offlineBusy}
                      title="Retry only files whose last content analysis failed"
                    >
                      <RefreshCw size={13} className={offlineBusy ? 'animate-spin' : ''} />
                      Retry Failed ({analysisSummary.failed})
                    </button>
                  ) : null}
                  <button
                    type="button"
                    className={btnSecondary}
                    onClick={() => triggerOfflineAnalysis(true)}
                    disabled={offlineBusy}
                    title="Re-run deep content inspection across all cloud documents"
                  >
                    <RefreshCw size={13} className={offlineBusy ? 'animate-spin' : ''} />
                    Force Re-analyze All
                  </button>
                  <button
                    type="button"
                    className={btnPrimary}
                    onClick={() => triggerOfflineAnalysis(false)}
                    disabled={offlineBusy}
                  >
                    {offlineBusy ? <Loader2 size={13} className="animate-spin" /> : <Sparkles size={13} />}
                    {offlineBusy ? 'Analyzing Cloud Content…' : 'Run Offline Analysis'}
                  </button>
                </div>
              ) : null}
            </div>

            <div className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5 text-xs">
              <div className="rounded-lg bg-slate-50 dark:bg-slate-800/40 p-2.5 border border-slate-200/60 dark:border-slate-800">
                <p className="text-[11px] text-slate-500 dark:text-slate-400 font-medium">Content Analyzed</p>
                <p className="mt-0.5 text-base font-bold text-slate-900 dark:text-slate-100">
                  {analysisSummary ? `${analysisSummary.completed} / ${analysisSummary.total}` : `${files.filter((f) => f.analysis_status === 'COMPLETED').length} / ${files.length}`}
                </p>
                <p className="text-[10px] text-emerald-600 dark:text-emerald-400 font-medium">
                  {analysisSummary?.pending ?? files.filter((f) => !f.analysis_status || f.analysis_status === 'PENDING').length} pending
                </p>
              </div>

              <div className="rounded-lg bg-slate-50 dark:bg-slate-800/40 p-2.5 border border-slate-200/60 dark:border-slate-800">
                <p className="text-[11px] text-slate-500 dark:text-slate-400 font-medium">Sensitive Files</p>
                <p className="mt-0.5 text-base font-bold text-amber-600 dark:text-amber-400">
                  {analysisSummary?.sensitive_count ?? files.filter((f) => (f.sensitivity_score || 0) >= 20).length}
                </p>
                <p className="text-[10px] text-red-500 dark:text-red-400 font-medium">
                  {analysisSummary?.high_risk_count ?? files.filter((f) => (f.sensitivity_score || 0) >= 60).length} high risk
                </p>
              </div>

              <div className="rounded-lg bg-slate-50 dark:bg-slate-800/40 p-2.5 border border-slate-200/60 dark:border-slate-800">
                <p className="text-[11px] text-slate-500 dark:text-slate-400 font-medium">Analysis Failures</p>
                <p className="mt-0.5 text-base font-bold text-slate-900 dark:text-slate-100">
                  {analysisSummary?.failed ?? files.filter((f) => f.analysis_status === 'FAILED').length}
                </p>
                <p className="text-[10px] text-slate-400">{analysisSummary?.unsupported ?? 0} unsupported</p>
              </div>

              <div className="rounded-lg bg-slate-50 dark:bg-slate-800/40 p-2.5 border border-slate-200/60 dark:border-slate-800">
                <p className="text-[11px] text-slate-500 dark:text-slate-400 font-medium">Vector Store</p>
                <div className="mt-0.5 flex items-center gap-1.5">
                  <Badge tone="purple">
                    {analysisSummary?.vector_status?.provider === 'pinecone' ? 'Pinecone' : 'Local Vector Store'}
                  </Badge>
                </div>
                <p className="text-[10px] text-slate-500 dark:text-slate-400 mt-1">
                  {analysisSummary?.vector_status?.total_indexed ?? 0} metadata vectors
                </p>
              </div>

              <div className="rounded-lg bg-slate-50 dark:bg-slate-800/40 p-2.5 border border-slate-200/60 dark:border-slate-800">
                <p className="text-[11px] text-slate-500 dark:text-slate-400 font-medium">Last Cloud Analysis</p>
                <p className="mt-0.5 truncate text-xs font-semibold text-slate-900 dark:text-slate-100" title={analysisSummary?.last_analysis_time ? formatDateTime(analysisSummary.last_analysis_time) : 'Never'}>
                  {analysisSummary?.last_analysis_time ? timeAgo(analysisSummary.last_analysis_time) : 'Never'}
                </p>
                <p className="text-[10px] text-slate-400">incremental delta</p>
              </div>
            </div>

            {offlineNotice ? (
              <div className="mt-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-2.5 text-xs text-emerald-700 dark:text-emerald-300">
                {offlineNotice}
              </div>
            ) : null}
          </div>

          <Panel
            title="Cloud file metadata & content analysis"
            subtitle="Shared Google Drive folder and connected Microsoft OneDrive. Downloads are mediated and authorized by the backend."
            actions={
              <div className="flex flex-wrap gap-2">
                {user?.role === 'ADMIN' ? (
                  <>
                    <button className={btnSecondary} onClick={syncFiles} disabled={syncing || offlineBusy}>
                      <RefreshCw size={14} className={syncing || offlineBusy ? 'animate-spin' : ''} /> {syncing ? 'Syncing Drive…' : offlineBusy ? 'Analyzing…' : 'Sync Drive'}
                    </button>
                    {oneDriveStatus?.oauth_app_configured &&
                    !oneDriveStatus?.oauth_connected &&
                    oneDriveStatus?.auth_mode !== 'app_only' ? (
                      <button className={btnSecondary} onClick={connectOneDrive} disabled={oneDriveSyncing}>
                        Connect OneDrive
                      </button>
                    ) : (
                      <button className={btnSecondary} onClick={syncOneDrive} disabled={oneDriveSyncing}>
                        <RefreshCw size={14} className={oneDriveSyncing ? 'animate-spin' : ''} /> {oneDriveSyncing ? 'Syncing OneDrive…' : 'Sync OneDrive'}
                      </button>
                    )}
                  </>
                ) : null}
                <SearchInput value={fileQuery} onChange={setFileQuery} placeholder="Filter by file, owner or type" className="w-72" />
              </div>
            }
            bodyClassName="p-0"
          >
            {loading ? (
              <LoadingState />
            ) : visibleFiles.length === 0 ? (
              <EmptyState
                icon={FileText}
                title={files.length === 0 ? 'No cloud file metadata' : 'No files match the filter'}
                message={
                  files.length === 0
                    ? 'No synchronized Google Drive files are available. An administrator can synchronize the configured shared folder.'
                    : 'Adjust the text filter to see more records.'
                }
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="soc-table">
                  <thead>
                    <tr>
                      <th>File</th>
                      <th>Owner</th>
                      <th>Type</th>
                      <th>Content Analysis</th>
                      <th>Source</th>
                      <th>Modified</th>
                      <th>Size</th>
                      <th className="text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleFiles.map((file) => {
                      const status = file.analysis_status || 'PENDING';
                      const score = file.sensitivity_score;
                      const tier = file.sensitivity_tier;

                      return (
                        <tr key={file.file_id}>
                          <td>
                            <p className="font-semibold text-slate-900 dark:text-slate-100">{file.name}</p>
                            <p className="truncate text-[10px] text-slate-500 dark:text-slate-400">{file.file_id}</p>
                          </td>
                          <td className="text-slate-600 dark:text-slate-400">{file.owner_email || '—'}</td>
                          <td className="text-slate-600 dark:text-slate-400">{file.mime_type || '—'}</td>
                          <td>
                            {status === 'COMPLETED' ? (
                              <div className="flex items-center gap-1.5">
                                <Badge tone={score >= 60 ? 'red' : score >= 20 ? 'amber' : 'green'}>
                                  {tier || (score >= 60 ? 'HIGH_RISK' : score >= 20 ? 'SENSITIVE' : 'SAFE')} ({score ?? 0})
                                </Badge>
                              </div>
                            ) : status === 'FAILED' ? (
                              <Badge tone="red">FAILED</Badge>
                            ) : status === 'UNSUPPORTED' ? (
                              <Badge tone="neutral">UNSUPPORTED</Badge>
                            ) : (
                              <Badge tone="neutral">PENDING</Badge>
                            )}
                          </td>
                          <td>
                            <Badge tone="purple">{file.source || 'google_drive'}</Badge>
                          </td>
                          <td className="whitespace-nowrap text-slate-600 dark:text-slate-400">
                            {file.modified_time ? formatDateTime(file.modified_time) : '—'}
                          </td>
                          <td className="text-slate-600 dark:text-slate-400">
                            {file.size == null ? '—' : `${(file.size / 1024).toFixed(1)} KB`}
                          </td>
                          <td className="text-right">
                            <div className="flex justify-end gap-2">
                              <button type="button" className={btnSecondary} onClick={() => openFile(file)}>
                                Details
                              </button>
                              {['ADMIN', 'USER'].includes(user?.role) ? (
                                <button
                                  type="button"
                                  className={btnSecondary}
                                  onClick={async () => {
                                    setDownloadError('');
                                    try {
                                      await downloadDriveFile(file.file_id);
                                    } catch (err) {
                                      setDownloadError(errorMessage(err, 'Download failed.'));
                                    }
                                  }}
                                  title="Download"
                                >
                                  <Download size={14} />
                                </button>
                              ) : null}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
            {user?.role === 'VISITOR' ? (
              <p className="border-t border-slate-800 p-3 text-xs text-slate-400">
                Visitor access is read-only. File downloads are disabled for your role.
              </p>
            ) : null}
            {downloadError ? (
              <p role="alert" className="border-t border-red-900/50 p-3 text-xs text-red-300">
                {downloadError}
              </p>
            ) : null}
          </Panel>
        </div>
      ) : tab === 'relationships' ? (
        <Panel
          title="File-to-User & User-to-File Relationship Mapping"
          subtitle="Monitored access, download, and modification interactions derived from real event logs"
          bodyClassName="p-4 space-y-4"
        >
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/40 p-3">
              <p className="text-[10px] font-bold uppercase tracking-wider text-slate-500">Total Interactions</p>
              <p className="mt-1 text-xl font-bold text-slate-900 dark:text-white">{relSummary?.total_relationships || 0}</p>
            </div>
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/40 p-3">
              <p className="text-[10px] font-bold uppercase tracking-wider text-slate-500">Active Files</p>
              <p className="mt-1 text-xl font-bold text-blue-500">{relSummary?.unique_files_count || 0}</p>
            </div>
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/40 p-3">
              <p className="text-[10px] font-bold uppercase tracking-wider text-slate-500">Interacting Users</p>
              <p className="mt-1 text-xl font-bold text-emerald-500">{relSummary?.unique_users_count || 0}</p>
            </div>
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/40 p-3">
              <p className="text-[10px] font-bold uppercase tracking-wider text-slate-500">Action Types</p>
              <p className="mt-1 text-xs font-mono text-slate-700 dark:text-slate-300">
                {Object.entries(relSummary?.action_breakdown || {}).map(([a, c]) => `${a}:${c}`).join('  ') || '—'}
              </p>
            </div>
          </div>

          {/* Interactive Figures 3 & 4 Relationship Tree Controls */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/40 p-3">
            <div className="flex items-center gap-2">
              <button
                type="button"
                className={treeMode === 'file-to-user' ? btnPrimary : btnSecondary}
                onClick={() => setTreeMode('file-to-user')}
              >
                File-to-User Tree (Fig. 3)
              </button>
              <button
                type="button"
                className={treeMode === 'user-to-file' ? btnPrimary : btnSecondary}
                onClick={() => setTreeMode('user-to-file')}
              >
                User-to-File Tree (Fig. 4)
              </button>
            </div>

            <div className="flex items-center gap-2 min-w-[240px]">
              {treeMode === 'file-to-user' ? (
                <select
                  aria-label="Select file for File-to-User tree"
                  value={treeFileId}
                  onChange={(e) => setTreeFileId(e.target.value)}
                  className={`${selectClass} w-64`}
                >
                  <option value="">Select cloud file…</option>
                  {files.map((f) => (
                    <option key={f.file_id} value={f.file_id}>
                      {f.name} ({f.sensitivity_tier || 'SAFE'})
                    </option>
                  ))}
                </select>
              ) : (
                <select
                  aria-label="Select user for User-to-File tree"
                  value={treeUserId}
                  onChange={(e) => setTreeUserId(e.target.value)}
                  className={`${selectClass} w-64`}
                >
                  <option value="">Select user…</option>
                  {directoryUsers.map((u) => (
                    <option key={u.user_id} value={u.user_id}>
                      {u.email || u.display_name || u.user_id}
                    </option>
                  ))}
                </select>
              )}
            </div>
          </div>

          <RelationshipTree
            mode={treeMode}
            data={treeData}
            loading={treeLoading}
            error={treeError}
            onSelectUser={(uid) => {
              setTreeUserId(uid);
              setTreeMode('user-to-file');
            }}
            onSelectFile={(fid) => {
              setTreeFileId(fid);
              setTreeMode('file-to-user');
            }}
          />

          <div className="overflow-x-auto">
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Cloud File</th>
                  <th>Sensitivity</th>
                  <th>Owner</th>
                  <th>Mapped Users</th>
                  <th className="text-right">Inspect Relationship</th>
                </tr>
              </thead>
              <tbody>
                {files.map((file) => (
                  <tr key={file.file_id}>
                    <td>
                      <p className="font-semibold text-slate-900 dark:text-slate-100">{file.name}</p>
                      <p className="text-[10px] text-slate-500">{file.file_id} · {file.mime_type}</p>
                    </td>
                    <td>
                      <Badge tone={CATEGORY_TONE[file.sensitivity_tier] || 'neutral'}>
                        {file.sensitivity_tier || 'SAFE'}
                      </Badge>
                    </td>
                    <td className="text-xs text-slate-600 dark:text-slate-400">
                      {file.owner_email || '—'}
                    </td>
                    <td>
                      <span className="text-xs text-slate-500 dark:text-slate-400">
                        Select file to map user access interactions
                      </span>
                    </td>
                    <td className="text-right space-x-2">
                      <button
                        type="button"
                        className={btnSecondary}
                        onClick={() => {
                          setTreeFileId(file.file_id);
                          setTreeMode('file-to-user');
                        }}
                      >
                        Show Tree
                      </button>
                      <button
                        type="button"
                        className={btnSecondary}
                        onClick={() => openFile(file)}
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      ) : (
        <Panel
          title="PII findings"
          subtitle="Derived metadata only. Raw text and matched values are not stored."
          actions={
            <select
              value={findingCategory}
              onChange={(event) => setFindingCategory(event.target.value)}
              className={`${selectClass} w-44`}
            >
              <option value="">All categories</option>
              <option value="SAFE">SAFE</option>
              <option value="SENSITIVE">SENSITIVE</option>
              <option value="HIGH_RISK">HIGH_RISK</option>
            </select>
          }
          bodyClassName="p-0"
        >
          {loading ? (
            <LoadingState />
          ) : findings.length === 0 ? (
            <EmptyState
              icon={ShieldCheck}
              title="No PII findings"
              message="Findings appear after cloud content or a user-selected image/PDF is scanned. No synthetic findings are displayed."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Category</th>
                    <th>Score</th>
                    <th>Entities</th>
                    <th>Owner</th>
                    <th>File / event</th>
                    <th>Source</th>
                    <th>PII engine</th>
                    <th>OCR engine</th>
                  </tr>
                </thead>
                <tbody>
                  {findings.map((finding) => (
                    <tr key={finding.finding_id}>
                      <td className="whitespace-nowrap text-slate-400" title={formatDateTime(finding.timestamp)}>
                        {timeAgo(finding.timestamp)}
                      </td>
                      <td>
                        <Badge tone={CATEGORY_TONE[finding.category] || 'neutral'}>{finding.category}</Badge>
                      </td>
                      <td>
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs text-slate-200">
                            {formatScore(finding.sensitivity_score, 0)}
                          </span>
                          <div className="h-1.5 w-16 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                            <div
                              className={`h-full ${
                                finding.sensitivity_score >= 60
                                  ? 'bg-red-500'
                                  : finding.sensitivity_score >= 20
                                  ? 'bg-amber-500'
                                  : 'bg-emerald-500'
                              }`}
                              style={{ width: `${Math.min(100, Number(finding.sensitivity_score) || 0)}%` }}
                            />
                          </div>
                        </div>
                      </td>
                      <td className="max-w-[18rem] text-[11px] text-slate-400">
                        {(finding.entities || []).length === 0
                          ? 'None retained'
                          : finding.entities.map((entity) => `${entity.entity_type} ×${entity.count}`).join(', ')}
                      </td>
                      <td className="text-slate-400">{finding.user_id}</td>
                      <td className="max-w-[12rem] truncate text-[11px] text-slate-500" title={finding.file_id || finding.event_id || ''}>
                        {finding.file_id || finding.event_id || '—'}
                      </td>
                      <td>
                        <Badge
                          tone={
                            finding.source === 'offline_cloud_analysis'
                              ? 'purple'
                              : finding.source === 'ocr_upload'
                              ? 'purple'
                              : 'blue'
                          }
                        >
                          {finding.source === 'offline_cloud_analysis'
                            ? 'Offline cloud'
                            : finding.source === 'ocr_upload'
                            ? 'OCR upload'
                            : 'Text sample'}
                        </Badge>
                      </td>
                      <td>
                        <Badge tone={finding.engine === 'presidio' ? 'green' : 'amber'}>{finding.engine}</Badge>
                      </td>
                      <td className="text-[11px] text-slate-400">{finding.ocr_engine || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      <InlineNotice tone={ocrStatusLoading || ocrStatus?.available ? 'info' : 'warning'}>
        <strong>{ocrStatusLoading ? 'Checking OCR readiness:' : ocrStatus?.available ? 'Content scan scope:' : 'OCR is not configured:'}</strong>{' '}
        {ocrStatusLoading
          ? 'Checking whether the local OCR engine is available.'
          : ocrStatus?.available
          ? 'Offline analysis inspects cloud document files in memory (.txt, .docx, .xlsx, .pdf, OCR images). The original content and raw extracted text are immediately discarded after Presidio scoring.'
          : 'Install the optional OCR Python packages and Tesseract executable to enable image and scanned-PDF scans. Existing metadata and text analysis remain available.'}
      </InlineNotice>

      {/* File Detail Drawer with Similar Files */}
      <Drawer
        open={Boolean(selectedFile)}
        onClose={() => setSelectedFile(null)}
        title={selectedFile?.name || 'File details'}
        subtitle={selectedFile?.file_id}
      >
        {selectedFile ? (
          <div className="space-y-5">
            <section className="grid grid-cols-2 gap-3">
              <KeyValue label="Owner">{selectedFile.owner_email || '—'}</KeyValue>
              <KeyValue label="MIME type">{selectedFile.mime_type || '—'}</KeyValue>
              <KeyValue label="Source">{selectedFile.source || 'google_drive'}</KeyValue>
              <KeyValue label="Created">{selectedFile.created_time ? formatDateTime(selectedFile.created_time) : '—'}</KeyValue>
              <KeyValue label="Modified">{selectedFile.modified_time ? formatDateTime(selectedFile.modified_time) : '—'}</KeyValue>
              <KeyValue label="Analysis status">
                <Badge tone={selectedFile.analysis_status === 'COMPLETED' ? 'green' : selectedFile.analysis_status === 'FAILED' ? 'red' : 'neutral'}>
                  {selectedFile.analysis_status || 'PENDING'}
                </Badge>
              </KeyValue>
              <KeyValue label="Sensitivity">
                {selectedFile.sensitivity_score != null
                  ? `${selectedFile.sensitivity_score}/100 (${selectedFile.sensitivity_tier || 'SAFE'})`
                  : 'Not analyzed'}
              </KeyValue>
              <KeyValue label="Sharing scope">{selectedFile.sharing_scope || 'private'}</KeyValue>
              <KeyValue label="Last analyzed">
                {selectedFile.last_analyzed_at ? formatDateTime(selectedFile.last_analyzed_at) : 'Never'}
              </KeyValue>
            </section>

            {selectedFile.analysis_error ? (
              <InlineNotice tone="error">
                <strong>Analysis error:</strong> {selectedFile.analysis_error}
              </InlineNotice>
            ) : null}

            {/* Vector Similarity Matching (Base Paper Phase 1) */}
            <section className="border-t border-slate-200 dark:border-slate-800 pt-4">
              <div className="mb-2 flex items-center justify-between">
                <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                  <Sparkles size={14} className="text-blue-500" />
                  Similar cloud files (Vector Index)
                </h3>
                <span className="text-[10px] text-slate-500">Cosine similarity on safe metadata</span>
              </div>
              {similarLoading ? (
                <LoadingState label="Computing vector similarities…" />
              ) : similarFiles.length === 0 ? (
                <p className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/40 p-3 text-xs text-slate-500">
                  No similar files indexed in the vector store yet. Run offline analysis to index cloud documents.
                </p>
              ) : (
                <div className="space-y-2">
                  {similarFiles.map((sim) => (
                    <div
                      key={sim.file_id}
                      className="flex items-center justify-between rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/40 p-2.5 transition hover:bg-slate-100 dark:hover:bg-slate-800/40"
                    >
                      <div className="min-w-0 pr-2">
                        <p className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">{sim.name}</p>
                        <div className="flex items-center gap-1.5 mt-0.5">
                          <Badge tone={CATEGORY_TONE[sim.sensitivity_tier] || 'neutral'}>{sim.sensitivity_tier || 'SAFE'}</Badge>
                          <span className="text-[10px] text-slate-500">{Math.round((sim.similarity || 0) * 100)}% similarity</span>
                        </div>
                      </div>
                      <button
                        type="button"
                        className={btnSecondary}
                        onClick={() => {
                          const matched = files.find((f) => f.file_id === sim.file_id);
                          if (matched) openFile(matched);
                        }}
                      >
                        View
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* Associated Users & Access Activity (File-to-User Mapping) */}
            <section className="border-t border-slate-200 dark:border-slate-800 pt-4">
              <div className="flex items-center justify-between mb-2">
                <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                  Associated Users & Activity ({fileRelationships?.users?.length || 0})
                </h3>
                {fileRelationships?.total_events > 0 && (
                  <span className="text-[10px] text-slate-500">
                    {fileRelationships.total_events} recorded interaction{fileRelationships.total_events === 1 ? '' : 's'}
                  </span>
                )}
              </div>
              {fileLoading ? (
                <LoadingState label="Mapping user relationships…" />
              ) : !fileRelationships || (fileRelationships.users || []).length === 0 ? (
                <p className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/40 p-3 text-xs text-slate-500">
                  No monitored user interactions recorded yet for this file. Real downloads and proxy accesses are mapped dynamically.
                </p>
              ) : (
                <div className="space-y-3">
                  {/* Lineage summary: created_by, owned_by, sharing_scope, external_recipients */}
                  <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/40 p-3 text-[11px] space-y-1.5">
                    <div className="flex flex-wrap gap-2 items-center">
                      {fileRelationships.created_by && (
                        <span className="text-slate-600 dark:text-slate-300">
                          Created by <span className="font-semibold text-slate-900 dark:text-white">{fileRelationships.created_by}</span>
                        </span>
                      )}
                      {fileRelationships.sharing_scope && (
                        <Badge tone={fileRelationships.sharing_scope === 'external' || fileRelationships.sharing_scope === 'public' ? 'red' : 'blue'}>
                          Scope: {fileRelationships.sharing_scope}
                        </Badge>
                      )}
                    </div>
                    {(fileRelationships.external_recipients || []).length > 0 && (
                      <div className="flex flex-wrap gap-1 pt-1">
                        <span className="text-[10px] font-semibold text-red-500">External recipients:</span>
                        {fileRelationships.external_recipients.map((rec) => (
                          <span key={rec} className="rounded bg-red-500/10 px-1.5 py-0.5 font-mono text-[10px] text-red-500">
                            {rec}
                          </span>
                        ))}
                      </div>
                    )}
                    {(fileRelationships.sharing_chain || []).length > 0 && (
                      <div className="pt-1.5 border-t border-slate-200 dark:border-slate-800 space-y-1">
                        <p className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">Sharing & Lineage Chain</p>
                        {fileRelationships.sharing_chain.map((edge, idx) => (
                          <div key={`${edge.from}-${edge.to}-${idx}`} className="flex items-center gap-1.5 font-mono text-[10px] text-slate-700 dark:text-slate-300">
                            <span className="rounded bg-slate-200 dark:bg-slate-800 px-1">H{edge.hop}</span>
                            <span>{edge.from}</span>
                            <span>→</span>
                            <span className="font-semibold text-blue-600 dark:text-blue-400">{edge.to}</span>
                            <span className="text-slate-500">({edge.scope})</span>
                          </div>
                        ))}
                      </div>
                    )}
                    {(fileRelationships.permission_history || []).length > 0 && (
                      <div className="pt-1.5 border-t border-slate-200 dark:border-slate-800 space-y-1">
                        <p className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">Permission History</p>
                        {fileRelationships.permission_history.slice(-5).map((perm, idx) => (
                          <div key={perm.event_id || idx} className="flex items-center justify-between text-[10px] text-slate-600 dark:text-slate-400">
                            <span>
                              {perm.actor} · {perm.action} ({perm.previous_scope} → {perm.new_scope})
                            </span>
                            {perm.escalation && <Badge tone="red">Escalation</Badge>}
                            {perm.revoked && <Badge tone="green">Revoked</Badge>}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {fileRelationships.users.map((u) => (
                    <div key={u.user_id} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/40 p-3">
                      <div className="flex items-center justify-between">
                        <div>
                          <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">{u.display_name}</span>
                          {u.is_owner && (
                            <span className="ml-1.5 rounded bg-blue-500/10 px-1.5 py-0.5 text-[9px] font-semibold text-blue-500">
                              Owner
                            </span>
                          )}
                          <p className="text-[10px] text-slate-500">{u.user_id} · {u.business_role}</p>
                        </div>
                        <Badge tone="blue">{u.total_interactions} interaction{u.total_interactions === 1 ? '' : 's'}</Badge>
                      </div>
                      <div className="mt-2 flex flex-wrap gap-1 text-[10px]">
                        {Object.entries(u.actions || {}).map(([act, count]) => (
                          <span key={act} className="rounded bg-slate-200 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-slate-700 dark:text-slate-300">
                            {act}: {count}
                          </span>
                        ))}
                      </div>
                      {u.last_activity && (
                        <p className="mt-1 text-[10px] text-slate-500">Last activity: {formatDateTime(u.last_activity)}</p>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* Derived findings */}
            <section className="border-t border-slate-200 dark:border-slate-800 pt-4">
              <h3 className="mb-2 text-sm font-bold text-slate-900 dark:text-slate-100">Derived findings ({fileFindings.length})</h3>
              {fileLoading ? (
                <LoadingState label="Loading file findings…" />
              ) : fileError ? (
                <ErrorState message={fileError} onRetry={() => openFile(selectedFile)} />
              ) : fileFindings.length === 0 ? (
                <p className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/40 p-3 text-xs text-slate-500">
                  No PII findings are linked to this file. That does not mean the file is safe; content may not have been analysed yet.
                </p>
              ) : (
                <div className="space-y-2">
                  {fileFindings.map((finding) => (
                    <div key={finding.finding_id} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/40 p-3">
                      <div className="flex items-center justify-between">
                        <Badge tone={CATEGORY_TONE[finding.category] || 'neutral'}>{finding.category}</Badge>
                        <span className="font-mono text-xs text-slate-900 dark:text-slate-200">{finding.sensitivity_score}/100</span>
                      </div>
                      <p className="mt-1.5 text-[11px] text-slate-600 dark:text-slate-400">
                        {(finding.entities || []).map((entity) => `${entity.entity_type} ×${entity.count} (${entity.sensitivity})`).join(', ') || 'No entities retained'}
                      </p>
                      <p className="mt-1 text-[10px] text-slate-500">{formatDateTime(finding.timestamp)} · engine {finding.engine}</p>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </div>
        ) : null}
      </Drawer>

      <Drawer
        open={analyzeOpen}
        onClose={closeAnalyze}
        title={scanMode === 'ocr' ? 'Scan an image or PDF' : 'Analyse controlled text'}
        subtitle="The scan is performed by the local API. Raw content and matched values are discarded; derived findings are retained."
      >
        <form onSubmit={scanMode === 'ocr' ? runOcrScan : runAnalysis} className="space-y-4">
          <div className="flex rounded-lg border border-slate-800 bg-slate-950/50 p-1">
            {[
              ['text', 'Text sample'],
              ['ocr', 'Image / PDF OCR'],
            ].map(([mode, label]) => (
              <button
                key={mode}
                type="button"
                onClick={() => {
                  setScanMode(mode);
                  setAnalyzeError('');
                  setOcrResult(null);
                  setAnalyzeResult(null);
                }}
                className={`flex-1 rounded-md px-3 py-2 text-xs font-semibold transition ${
                  scanMode === mode ? 'bg-blue-500/15 text-blue-200' : 'text-slate-500 hover:text-slate-200'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {scanMode === 'text' ? (
            <div>
              <label htmlFor="analyze-text" className={labelClass}>
                Sample text to check for PII
              </label>
              <textarea
                id="analyze-text"
                rows={6}
                value={analyzeValue}
                onChange={(event) => setAnalyzeValue(event.target.value)}
                placeholder="Paste a non-sensitive snippet to test the PII classifier..."
                className="w-full rounded-lg border border-slate-800 bg-slate-900/60 p-3 text-xs text-slate-200 placeholder-slate-600 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
              />
            </div>
          ) : (
            <div>
              <label htmlFor="ocr-upload" className={labelClass}>
                Select an image or scanned PDF
              </label>
              <input
                id="ocr-upload"
                type="file"
                accept=".pdf,.png,.jpg,.jpeg,.tif,.tiff,.bmp,.webp"
                onChange={(event) => setOcrFile(event.target.files?.[0] || null)}
                className="w-full rounded-lg border border-slate-800 bg-slate-900/60 p-2 text-xs text-slate-200 file:mr-3 file:rounded-md file:border-0 file:bg-blue-500/15 file:px-3 file:py-1 file:text-xs file:font-semibold file:text-blue-200 hover:file:bg-blue-500/25"
              />
              <p className="mt-1 text-[11px] text-slate-500">
                Supported: PDF (up to 10 pages), PNG, JPEG, TIFF, BMP, WebP up to 10 MB.
              </p>
            </div>
          )}

          {analyzeError ? <p className="text-xs text-red-400">{analyzeError}</p> : null}

          <div className="flex justify-end gap-2">
            <button type="button" className={btnSecondary} onClick={closeAnalyze}>
              Cancel
            </button>
            <button
              type="submit"
              className={btnPrimary}
              disabled={scanMode === 'ocr' ? ocrBusy || !ocrFile : analyzeBusy || !analyzeValue.trim()}
            >
              {(scanMode === 'ocr' ? ocrBusy : analyzeBusy) ? (
                <>
                  <Loader2 size={13} className="animate-spin" />
                  Scanning…
                </>
              ) : (
                'Run check'
              )}
            </button>
          </div>
        </form>

        {analyzeResult ? (
          <div className="mt-5 rounded-lg border border-slate-800 bg-slate-900/40 p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-300">Scan result</span>
              <Badge tone={CATEGORY_TONE[analyzeResult.category] || 'neutral'}>{analyzeResult.category}</Badge>
            </div>
            <p className="mt-2 text-xs text-slate-400">
              Sensitivity score: <span className="font-mono text-slate-200">{analyzeResult.sensitivity_score}/100</span>
            </p>
            <div className="mt-2 text-[11px] text-slate-400">
              Entities found:{' '}
              {(analyzeResult.entities || []).length === 0
                ? 'None'
                : analyzeResult.entities.map((e) => `${e.entity_type} ×${e.count}`).join(', ')}
            </div>
          </div>
        ) : null}

        {ocrResult ? (
          <div className="mt-5 rounded-lg border border-slate-800 bg-slate-900/40 p-4">
            <div className="flex items-center justify-between">
              <div className="min-w-0">
                <span className="block text-xs font-semibold text-slate-300">OCR scan result</span>
                {ocrResult.scanned_file_name ? (
                  <span className="mt-1 block truncate text-[11px] text-slate-500" title={ocrResult.scanned_file_name}>
                    {ocrResult.scanned_file_name}
                  </span>
                ) : null}
              </div>
              <Badge
                tone={ocrResult.critical_credentials_detected
                  ? 'red'
                  : ocrHasLowScoreFinding
                    ? 'amber'
                    : CATEGORY_TONE[ocrResult.category] || 'neutral'}
              >
                {ocrResult.critical_credentials_detected
                  ? 'CRITICAL CREDENTIAL'
                  : ocrHasLowScoreFinding
                    ? 'PII FOUND · LOW RISK'
                    : ocrResult.category}
              </Badge>
            </div>
            <div className="mt-3 flex items-baseline justify-between gap-3">
              <span className="text-xs text-slate-400">Sensitivity score</span>
              <span className="font-mono text-lg font-semibold text-slate-100">
                {ocrResult.sensitivity_score == null ? 'Unavailable' : `${ocrResult.sensitivity_score}/100`}
              </span>
            </div>
            <div
              className="mt-2 h-2 overflow-hidden rounded-full bg-slate-800"
              role="meter"
              aria-label="OCR sensitivity score"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={ocrResult.sensitivity_score ?? 0}
            >
              <div
                className={`h-full rounded-full transition-all ${ocrResult.critical_credentials_detected || ocrResult.category === 'HIGH_RISK' ? 'bg-red-500' : ocrResult.category === 'SENSITIVE' || ocrHasLowScoreFinding ? 'bg-amber-400' : ocrResult.category === 'SAFE' ? 'bg-emerald-500' : 'bg-slate-600'}`}
                style={{ width: `${Math.max(0, Math.min(100, ocrResult.sensitivity_score ?? 0))}%` }}
              />
            </div>
            <p className="mt-2 text-[11px] text-slate-400">
              {ocrResult.critical_credentials_detected
                ? 'A high-sensitivity credential was detected. Treat this file as sensitive even when its numeric score is below a tier threshold.'
                : ocrResult.category === 'SAFE'
                  ? ocrHasDetectedEntities
                    ? 'PII was detected, but its score is below the SENSITIVE tier threshold (20/100).'
                    : 'No recognized sensitive data was detected in the extracted text.'
                : ocrResult.category === 'UNKNOWN'
                  ? 'The scan completed, but the API did not return a usable sensitivity score.'
                  : `${ocrResult.category === 'HIGH_RISK' ? 'High-risk' : 'Sensitive'} data was detected in the extracted text.`}
            </p>
            <p className="mt-1 text-[11px] text-slate-500">
              Engine: {ocrResult.ocr_engine || 'tesseract'} · Pages: {ocrResult.page_count ?? 1}
            </p>
            <div className="mt-2 text-[11px] text-slate-400">
              Detected entity types:{' '}
              {!ocrHasDetectedEntities
                ? 'None recognized'
                : ocrEntities.map((e) => `${e.entity_type} ×${e.count}${e.sensitivity ? ` (${e.sensitivity})` : ''}`).join(', ')}
            </div>
            {ocrResult.risk_assessment?.combined_score != null ? (
              <p className="mt-2 text-[11px] text-slate-500">
                Overall event risk: {Math.round(ocrResult.risk_assessment.combined_score)}/100
              </p>
            ) : null}
          </div>
        ) : null}
      </Drawer>
    </div>
  );
}
