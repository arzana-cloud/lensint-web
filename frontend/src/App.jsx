import React, { useState, useEffect, useMemo, useRef } from 'react';

const IDB_NAME = 'lensint_db';
const IDB_STORE = 'session';
const LS_TRUTHS_KEY = 'lensint_ground_truths';

function openSessionDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(IDB_STORE)) {
        req.result.createObjectStore(IDB_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbSet(key, value) {
  try {
    const db = await openSessionDb();
    const tx = db.transaction(IDB_STORE, 'readwrite');
    tx.objectStore(IDB_STORE).put(value, key);
  } catch {
    // ignore storage errors
  }
}

async function idbGet(key) {
  try {
    const db = await openSessionDb();
    return await new Promise((resolve) => {
      const tx = db.transaction(IDB_STORE, 'readonly');
      const req = tx.objectStore(IDB_STORE).get(key);
      req.onsuccess = () => resolve(req.result ?? null);
      req.onerror = () => resolve(null);
    });
  } catch {
    return null;
  }
}

function fileToPreviewDataUrl(file) {
  return new Promise((resolve) => {
    const objUrl = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      const maxDim = 640;
      const scale = Math.min(1, maxDim / Math.max(img.width, img.height));
      const canvas = document.createElement('canvas');
      canvas.width = Math.max(1, Math.round(img.width * scale));
      canvas.height = Math.max(1, Math.round(img.height * scale));
      const ctx = canvas.getContext('2d');
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
      URL.revokeObjectURL(objUrl);
      resolve(canvas.toDataURL('image/jpeg', 0.85));
    };
    img.onerror = () => {
      URL.revokeObjectURL(objUrl);
      resolve('');
    };
    img.src = objUrl;
  });
}

export default function App() {
  const [activeTab, setActiveTab] = useState('forensics');
  const [selectedFiles, setSelectedFiles] = useState([]);
  const [threshold, setThreshold] = useState(0.5);
  const [results, setResults] = useState([]);
  const [groundTruths, setGroundTruths] = useState(() => {
    try {
      return JSON.parse(localStorage.getItem(LS_TRUTHS_KEY) || '{}');
    } catch {
      return {};
    }
  });
  const [hydrated, setHydrated] = useState(false);
  const [activeItem, setActiveItem] = useState(null);
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [loading, setLoading] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const [health, setHealth] = useState({ status: 'checking', detector_configured: false });
  const [chainStatus, setChainStatus] = useState(null);
  const [auditLogs, setAuditLogs] = useState([]);
  const [vaultVerifyState, setVaultVerifyState] = useState(null);
  const [copiedHash, setCopiedHash] = useState(false);

  const fileInputRef = useRef(null);
  const docInputRef = useRef(null);
  const isMobile = typeof navigator !== 'undefined' && /Android|iPhone|iPad|iPod/i.test(navigator.userAgent);

  const checkHealthAndChain = () => {
    fetch('/api/health')
      .then((res) => res.json())
      .then((data) => setHealth(data))
      .catch(() => setHealth({ status: 'offline', detector_configured: false }));

    fetch('/api/audit/verify')
      .then((res) => res.json())
      .then((data) => setChainStatus(data))
      .catch(() => setChainStatus(null));
  };

  const loadAuditLogs = async () => {
    try {
      const res = await fetch('/api/audit');
      if (res.ok) {
        const data = await res.json();
        setAuditLogs(data.chain || []);
      }
      const verRes = await fetch('/api/audit/verify');
      if (verRes.ok) {
        setChainStatus(await verRes.json());
      }
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    checkHealthAndChain();
    idbGet('results').then((saved) => {
      if (Array.isArray(saved) && saved.length > 0) {
        setResults(saved);
        setActiveItem(saved[0]);
      }
      setHydrated(true);
    });
  }, []);

  useEffect(() => {
    if (!hydrated) return;
    idbSet('results', results);
  }, [results, hydrated]);

  useEffect(() => {
    try {
      localStorage.setItem(LS_TRUTHS_KEY, JSON.stringify(groundTruths));
    } catch {
      // ignore
    }
  }, [groundTruths]);

  useEffect(() => {
    setVaultVerifyState(null);
  }, [activeItem?.id]);

  const handleFilesSelected = (fileList) => {
    const valid = Array.from(fileList || []).filter(
      (f) => f.type.startsWith('image/') || /\.(jpe?g|png|webp|bmp|tiff?|heic|heif)$/i.test(f.name)
    );
    setSelectedFiles((prev) => {
      const existingKeys = new Set(prev.map((f) => `${f.name}-${f.size}`));
      const uniqueNew = valid.filter((f) => !existingKeys.has(`${f.name}-${f.size}`));
      return [...prev, ...uniqueNew];
    });
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setDragOver(false);
    handleFilesSelected(e.dataTransfer.files);
  };

  const handleAnalyzeAll = async () => {
    if (!selectedFiles.length) return;
    setLoading(true);
    try {
      const formData = new FormData();
      selectedFiles.forEach((f) => formData.append('files', f));
      formData.append('threshold', String(threshold));

      const res = await fetch('/api/analyze', {
        method: 'POST',
        body: formData,
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData.detail || `HTTP ${res.status}`);
      }
      const data = await res.json();

      const previewMap = {};
      await Promise.all(
        selectedFiles.map(async (f) => {
          previewMap[f.name] = await fileToPreviewDataUrl(f);
        })
      );

      const enriched = (data.results || []).map((item) => ({
        ...item,
        previewUrl: item.preview_image || previewMap[item.filename] || '',
      }));

      setResults((prev) => [...prev, ...enriched]);
      setSelectedFiles([]);
      if (fileInputRef.current) fileInputRef.current.value = '';
      setStatusFilter('ALL');
      if (enriched.length > 0) setActiveItem(enriched[0]);
      checkHealthAndChain();
    } catch (err) {
      alert('Gagal memproses analisis batch: ' + err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleVerifyVault = async (evidenceId) => {
    setVaultVerifyState({ loading: true });
    try {
      const res = await fetch(`/api/vault/${encodeURIComponent(evidenceId)}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Verifikasi gagal');
      setVaultVerifyState({ ok: true, data });
      checkHealthAndChain();
    } catch (err) {
      setVaultVerifyState({ ok: false, error: err.message });
    }
  };

  const handleReset = () => {
    setSelectedFiles([]);
    setResults([]);
    setGroundTruths({});
    setActiveItem(null);
    setStatusFilter('ALL');
    idbSet('results', []);
    try {
      localStorage.removeItem(LS_TRUTHS_KEY);
    } catch {
      // ignore
    }
    if (fileInputRef.current) fileInputRef.current.value = '';
    if (docInputRef.current) docInputRef.current.value = '';
  };

  const handleRemoveSelectedFile = (indexToRemove) => {
    setSelectedFiles((prev) => prev.filter((_, i) => i !== indexToRemove));
  };

  const handleRemoveResult = (id) => {
    setResults((prev) => {
      const next = prev.filter((r) => r.id !== id);
      if (activeItem?.id === id) {
        setActiveItem(next.length > 0 ? next[0] : null);
      }
      return next;
    });
    setGroundTruths((prev) => {
      const next = { ...prev };
      delete next[id];
      return next;
    });
  };

  const autoLabelFromFilename = () => {
    const updated = { ...groundTruths };
    results.forEach((r) => {
      const lower = (r.filename || '').toLowerCase();
      const hasCamera = Boolean(r.metadata?.make || r.metadata?.model);
      if (
        /\b(ai|fake|gen|generated|gemini|synthetic|sdxl|midjourney|dalle|chatgpt|imagen|firefly)\b|ai[_-]|[_-]ai/.test(
          lower
        )
      ) {
        updated[r.id] = 'AI';
      } else if (/\b(asli|real|ori|natural)\b|img_|dsc|pxl|photo/.test(lower)) {
        updated[r.id] = 'Asli';
      } else if (r.c2pa_detected && !hasCamera) {
        updated[r.id] = 'AI';
      }
    });
    setGroundTruths(updated);
  };

  const copyText = (text) => {
    navigator.clipboard?.writeText(text);
    setCopiedHash(true);
    setTimeout(() => setCopiedHash(false), 1500);
  };

  const filteredResults = useMemo(() => {
    if (statusFilter === 'ALL') return results;
    return results.filter((r) => r.prediction === statusFilter);
  }, [results, statusFilter]);

  const metrics = useMemo(() => {
    let tp = 0, tn = 0, fp = 0, fn = 0;
    results.forEach((r) => {
      const actual = groundTruths[r.id];
      const pred = r.prediction;
      if (!actual || pred === 'Tidak pasti') return;

      if (actual === 'AI' && pred === 'AI') tp++;
      else if (actual === 'Asli' && pred === 'Asli') tn++;
      else if (actual === 'Asli' && pred === 'AI') fp++;
      else if (actual === 'AI' && pred === 'Asli') fn++;
    });

    const total = tp + tn + fp + fn;
    const accuracy = total ? (((tp + tn) / total) * 100).toFixed(2) : '0.00';
    const precisionVal = tp + fp ? tp / (tp + fp) : 0;
    const recallVal = tp + fn ? tp / (tp + fn) : 0;
    const f1Val = precisionVal + recallVal ? (2 * precisionVal * recallVal) / (precisionVal + recallVal) : 0;

    return {
      tp,
      tn,
      fp,
      fn,
      total,
      accuracy,
      precision: (precisionVal * 100).toFixed(2),
      recall: (recallVal * 100).toFixed(2),
      f1: (f1Val * 100).toFixed(2),
    };
  }, [results, groundTruths]);

  const exportCsv = () => {
    if (!results.length) return;
    const headers = [
      'No',
      'Evidence ID',
      'Nama File',
      'Ukuran (Bytes)',
      'Resolusi',
      'Kamera',
      'GPS',
      'C2PA Provenance',
      'Vault AES-256-GCM',
      'Threshold',
      'Probabilitas AI',
      'Probabilitas Natural',
      'Prediksi Sistem',
      'Label Sebenarnya',
      'Keterangan Status',
      'Chain Index',
      'MD5 File',
      'SHA256 File',
      'Prev Chain Hash',
      'Current Chain Hash',
      'Timestamp UTC',
    ];

    const rows = results.map((r, idx) => {
      const m = r.metadata || {};
      const resText = m.width && m.height ? `${m.width}x${m.height}` : '-';
      const camText = [m.make, m.model].filter(Boolean).join(' ') || '-';
      const gpsText = m.gps ? `${m.gps.lat}, ${m.gps.lon}` : '-';
      const c2paText = r.c2pa_detected ? (r.c2pa_details || []).join('; ') : 'Tidak terdeteksi';
      const natProb = r.ai_probability !== null ? (1 - r.ai_probability).toFixed(4) : 'N/A';

      return [
        idx + 1,
        r.evidence_id || '-',
        `"${r.filename.replace(/"/g, '""')}"`,
        r.size_bytes,
        resText,
        `"${camText.replace(/"/g, '""')}"`,
        `"${gpsText}"`,
        `"${c2paText.replace(/"/g, '""')}"`,
        r.vault_encrypted ? 'Terenkripsi' : 'Tidak disimpan',
        r.threshold,
        r.ai_probability !== null ? r.ai_probability : 'N/A',
        natProb,
        r.prediction,
        groundTruths[r.id] || 'Belum diisi',
        `"${r.status_detail}"`,
        r.chain_index,
        r.file_md5 || '-',
        r.file_sha256,
        r.prev_hash,
        r.chain_hash,
        r.timestamp,
      ];
    });

    rows.push([]);
    rows.push(['=== RINGKASAN EVALUASI MODEL ===']);
    rows.push(['Sampel Terlabel', metrics.total]);
    rows.push(['True Positive (TP)', metrics.tp]);
    rows.push(['True Negative (TN)', metrics.tn]);
    rows.push(['False Positive (FP)', metrics.fp]);
    rows.push(['False Negative (FN)', metrics.fn]);
    rows.push(['Akurasi (%)', `${metrics.accuracy}%`]);
    rows.push(['Presisi (%)', `${metrics.precision}%`]);
    rows.push(['Recall (%)', `${metrics.recall}%`]);
    rows.push(['F1-Score (%)', `${metrics.f1}%`]);

    const csvContent = [headers.join(','), ...rows.map((row) => row.join(','))].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `lensint_audit_evaluasi_${new Date().toISOString().slice(0, 10)}.csv`;
    link.click();
  };

  return (
    <div className="container">
      <header className="topbar">
        <div className="brand">
          <div className="brand-row">
            <h1>Lensint</h1>
            <span className="version-tag">v3.5</span>
          </div>
          <p>Image Forensics, OSINT Metadata, ELA, AES-256-GCM Vault & AI Detection Suite</p>
        </div>
        <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
          <div className="status-pill">
            <span className={`dot ${health.detector_configured ? 'active' : ''}`} />
            <span>
              {health.detector_configured ? 'AI Detector Terhubung' : 'Mode Fallback'}
            </span>
          </div>
          {chainStatus && (
            <div className="status-pill" title="Integritas SHA-256 Audit Chain">
              <span className={`dot ${chainStatus.valid ? 'active' : 'danger'}`} />
              <span>
                {chainStatus.valid
                  ? `Chain Valid (${chainStatus.blocks} blok)`
                  : `Chain Rusak di Blok #${chainStatus.broken_at}`}
              </span>
            </div>
          )}
          <button
            type="button"
            className={activeTab === 'audit' ? '' : 'secondary'}
            onClick={() => {
              const next = activeTab === 'audit' ? 'forensics' : 'audit';
              setActiveTab(next);
              if (next === 'audit') loadAuditLogs();
            }}
          >
            {activeTab === 'audit' ? 'Kembali ke Forensik' : 'Audit Log & Verifikasi'}
          </button>
          <button className="secondary" onClick={handleReset} disabled={!results.length && !selectedFiles.length}>
            Reset Sesi
          </button>
          <button onClick={exportCsv} disabled={!results.length}>
            Ekspor CSV
          </button>
        </div>
      </header>

      {activeTab === 'audit' ? (
        <section className="card" style={{ overflowX: 'auto' }}>
          <div className="card-title">
            <span>Audit Log Berantai UTC & Verifikasi Chain of Custody</span>
            <button type="button" className="mini-btn" onClick={loadAuditLogs}>
              Verifikasi Rantai Sekarang
            </button>
          </div>
          {chainStatus && (
            <div className={chainStatus.valid ? 'alert-success' : 'alert-error'}>
              <strong>{chainStatus.valid ? 'Chain Valid' : 'Chain Rusak'}:</strong> {chainStatus.reason}
              {chainStatus.anchor_hash && (
                <div style={{ marginTop: '4px', fontFamily: 'var(--mono)', fontSize: '0.75rem' }}>
                  Anchor Hash Z5: {chainStatus.anchor_hash}
                </div>
              )}
            </div>
          )}
          <table className="data-table">
            <thead>
              <tr>
                <th>Blok</th>
                <th>Waktu UTC</th>
                <th>Aksi</th>
                <th>Evidence ID</th>
                <th>Hasil</th>
                <th>Alasan / Keterangan</th>
              </tr>
            </thead>
            <tbody>
              {[...auditLogs].reverse().map((log) => (
                <tr key={log.index}>
                  <td style={{ fontFamily: 'var(--mono)' }}>#{log.index}</td>
                  <td style={{ fontFamily: 'var(--mono)', fontSize: '0.76rem' }}>{log.timestamp_utc || log.timestamp}</td>
                  <td style={{ fontFamily: 'var(--mono)', fontSize: '0.78rem' }}>{log.action || 'analyze'}</td>
                  <td style={{ fontFamily: 'var(--mono)', fontSize: '0.78rem' }}>{log.evidence_id || '-'}</td>
                  <td>
                    <span className={`badge ${log.result === 'success' ? 'Asli' : 'AI'}`}>
                      {log.result || 'success'}
                    </span>
                  </td>
                  <td style={{ fontSize: '0.8rem' }}>{log.reason || log.filename || '-'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      ) : (
        <>
          <section className="card">
            <div className="card-title">
              <span>Unggah Dataset Citra Uji</span>
              <small style={{ color: 'var(--text-muted)' }}>
                {selectedFiles.length} file dipilih • Evidence Vault AES-256-GCM Aktif
              </small>
            </div>

            <div
              className={`dropzone ${dragOver ? 'dragover' : ''}`}
              onDragOver={(e) => {
                e.preventDefault();
                setDragOver(true);
              }}
              onDragLeave={() => setDragOver(false)}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
            >
              <input
                ref={fileInputRef}
                type="file"
                accept="image/*,.heic,.heif"
                multiple
                style={{ display: 'none' }}
                onChange={(e) => handleFilesSelected(e.target.files)}
              />
              <input
                ref={docInputRef}
                type="file"
                multiple
                style={{ display: 'none' }}
                onChange={(e) => handleFilesSelected(e.target.files)}
              />
              <p style={{ margin: '0 0 6px', fontWeight: 600 }}>
                Klik untuk memilih foto atau seret (drag & drop) dataset ke area ini
              </p>
              <small style={{ color: 'var(--text-muted)', display: 'block', marginBottom: isMobile ? '12px' : '0' }}>
                Mendukung batch upload JPG, PNG, WEBP, HEIC, BMP, TIFF (disarankan 10 foto asli + 10 foto AI)
              </small>
              {isMobile && (
                <button
                  type="button"
                  className="mini-btn"
                  onClick={(e) => {
                    e.stopPropagation();
                    docInputRef.current?.click();
                  }}
                >
                  Pilih dari File / Dokumen (EXIF & GPS utuh)
                </button>
              )}
            </div>

            {selectedFiles.length > 0 && (
              <div className="file-queue">
                {selectedFiles.map((f, i) => (
                  <span key={`${f.name}-${f.size}-${i}`} className="file-chip">
                    <span>{f.name}</span>
                    <button
                      type="button"
                      title="Hapus dari antrean"
                      onClick={() => handleRemoveSelectedFile(i)}
                    >
                      ×
                    </button>
                  </span>
                ))}
              </div>
            )}

            <div className="toolbar">
              <div className="threshold-control">
                <label htmlFor="threshold">Ambang Batas Klasifikasi AI (Threshold):</label>
                <input
                  id="threshold"
                  type="range"
                  min="0.1"
                  max="0.9"
                  step="0.05"
                  value={threshold}
                  onChange={(e) => setThreshold(parseFloat(e.target.value))}
                />
                <strong style={{ color: 'var(--accent)' }}>{threshold.toFixed(2)}</strong>
              </div>

              <div style={{ display: 'flex', gap: '10px', alignItems: 'center' }}>
                {selectedFiles.length > 0 && (
                  <button
                    type="button"
                    className="secondary"
                    onClick={() => {
                      setSelectedFiles([]);
                      if (fileInputRef.current) fileInputRef.current.value = '';
                    }}
                    disabled={loading}
                  >
                    Hapus Antrean
                  </button>
                )}
                <button onClick={handleAnalyzeAll} disabled={loading || !selectedFiles.length}>
                  {loading ? 'Memproses Batch...' : `Analisis semua (${selectedFiles.length} foto)`}
                </button>
              </div>
            </div>
          </section>

          <section className="card">
            <div className="card-title">
              <span>Matriks Evaluasi & Metrik Performa Real-Time</span>
              <small style={{ color: 'var(--text-muted)' }}>Sampel Terlabel: {metrics.total} / {results.length}</small>
            </div>

            <div className="metrics-layout">
              <div className="metrics-grid">
                <div className="metric-box"><span>True Positive (TP)</span><strong>{metrics.tp}</strong></div>
                <div className="metric-box"><span>True Negative (TN)</span><strong>{metrics.tn}</strong></div>
                <div className="metric-box"><span>False Positive (FP)</span><strong>{metrics.fp}</strong></div>
                <div className="metric-box"><span>False Negative (FN)</span><strong>{metrics.fn}</strong></div>
                <div className="metric-box"><span>Akurasi</span><strong>{metrics.accuracy}%</strong></div>
                <div className="metric-box"><span>Presisi</span><strong>{metrics.precision}%</strong></div>
                <div className="metric-box"><span>Recall</span><strong>{metrics.recall}%</strong></div>
                <div className="metric-box"><span>F1-Score</span><strong>{metrics.f1}%</strong></div>
              </div>

              <div>
                <table className="cm-table">
                  <thead>
                    <tr>
                      <th>Aktual \ Prediksi</th>
                      <th>Prediksi: AI</th>
                      <th>Prediksi: Asli</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <th>Aktual: AI</th>
                      <td className="cm-cell-good">TP: {metrics.tp}</td>
                      <td className="cm-cell-bad">FN: {metrics.fn}</td>
                    </tr>
                    <tr>
                      <th>Aktual: Asli</th>
                      <td className="cm-cell-bad">FP: {metrics.fp}</td>
                      <td className="cm-cell-good">TN: {metrics.tn}</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </section>

          {activeItem && (() => {
            const activeIndex = results.findIndex((r) => r.id === activeItem.id);
            return (
              <section className="card">
                <div className="card-title">
                  <span>
                    Inspeksi Detail Forensik ({activeIndex + 1}/{results.length}) — {activeItem.filename}
                  </span>
                  <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                    <button
                      type="button"
                      className="mini-btn"
                      disabled={activeIndex <= 0}
                      onClick={() => setActiveItem(results[activeIndex - 1])}
                    >
                      ‹ Sebelumnya
                    </button>
                    <button
                      type="button"
                      className="mini-btn"
                      disabled={activeIndex < 0 || activeIndex >= results.length - 1}
                      onClick={() => setActiveItem(results[activeIndex + 1])}
                    >
                      Berikutnya ›
                    </button>
                    <span className={`badge ${activeItem.prediction.split(' ')[0]}`}>{activeItem.prediction}</span>
                  </div>
                </div>

                <div className="detail-panel">
                  <div className="visual-stack">
                    {activeItem.previewUrl && (
                      <div className="visual-box">
                        <span>Citra Asli</span>
                        <img src={activeItem.previewUrl} alt={activeItem.filename} />
                      </div>
                    )}
                    {activeItem.ela_image && (
                      <div className="visual-box">
                        <span>Error Level Analysis (ELA) Map</span>
                        <img src={activeItem.ela_image} alt={`ELA ${activeItem.filename}`} />
                      </div>
                    )}
                  </div>

                  <div className="meta-list">
                    <div className="meta-item" style={{ gridColumn: '1 / -1' }}>
                      <label>Deep Learning AI Detector ({activeItem.detector_model || 'Detector'})</label>
                      {activeItem.ai_probability !== null ? (
                        <div>
                          <span>
                            <strong style={{ color: activeItem.ai_probability >= activeItem.threshold ? 'var(--red)' : 'var(--text)' }}>
                              {(activeItem.ai_probability * 100).toFixed(2)}% AI
                            </strong>{' '}
                            /{' '}
                            <strong style={{ color: 'var(--green)' }}>
                              {((1 - activeItem.ai_probability) * 100).toFixed(2)}% Natural
                            </strong>{' '}
                            <span className="meta-empty">(Threshold: {activeItem.threshold})</span>
                          </span>
                          {activeItem.model_breakdown && activeItem.model_breakdown.length > 0 && (
                            <div className="model-chips">
                              {activeItem.model_breakdown.map((m) => (
                                <span key={m.model} className="model-chip">
                                  {m.model.split('/').pop()}: {(m.ai_probability * 100).toFixed(1)}% AI
                                </span>
                              ))}
                            </div>
                          )}
                        </div>
                      ) : (
                        <span className="meta-empty">Tidak tersedia ({activeItem.status_detail})</span>
                      )}
                    </div>

                    <div className="meta-item" style={{ gridColumn: '1 / -1' }}>
                      <label style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span>Evidence Vault & Enkripsi AES-256-GCM ({activeItem.evidence_id || '-'})</span>
                        {activeItem.vault_encrypted && (
                          <button
                            type="button"
                            className="mini-btn"
                            onClick={() => handleVerifyVault(activeItem.evidence_id)}
                          >
                            Verifikasi & Dekripsi Vault
                          </button>
                        )}
                      </label>
                      {activeItem.vault_encrypted ? (
                        <span style={{ color: 'var(--green)' }}>
                          Terenkripsi AES-256-GCM (Envelope Encryption + KMS Terpisah)
                        </span>
                      ) : (
                        <span className="meta-empty">Tidak disimpan ke Evidence Vault</span>
                      )}
                      {vaultVerifyState && !vaultVerifyState.loading && (
                        <div className={vaultVerifyState.ok ? 'alert-success' : 'alert-error'} style={{ marginTop: '8px', marginBottom: 0 }}>
                          {vaultVerifyState.ok
                            ? `Integritas Vault Terverifikasi: AES-256-GCM & SHA-256 cocok (${vaultVerifyState.data.decrypted_size_bytes} bytes).`
                            : vaultVerifyState.error}
                        </div>
                      )}
                    </div>

                    <div className="meta-item">
                      <label>Dimensi, Megapixels & MIME</label>
                      <span>
                        {activeItem.metadata?.width && activeItem.metadata?.height
                          ? `${activeItem.metadata.width} × ${activeItem.metadata.height} (${activeItem.metadata.megapixels} MP) — `
                          : ''}
                        {(activeItem.size_bytes / 1024).toFixed(2)} KB ({activeItem.mime_type})
                      </span>
                    </div>
                    <div className="meta-item">
                      <label>Perangkat / Kamera & Software (EXIF)</label>
                      {activeItem.metadata?.make || activeItem.metadata?.model || activeItem.metadata?.software ? (
                        <span>
                          {[activeItem.metadata?.make, activeItem.metadata?.model].filter(Boolean).join(' ') || 'Kamera tidak tercatat'}
                          {activeItem.metadata?.software ? ` • ${activeItem.metadata.software}` : ''}
                        </span>
                      ) : (
                        <span className="meta-empty">Tidak ada data kamera</span>
                      )}
                    </div>
                    <div className="meta-item">
                      <label>Tanggal Pengambilan / Modifikasi (EXIF)</label>
                      {activeItem.metadata?.create_date || activeItem.metadata?.modify_date ? (
                        <span>{activeItem.metadata?.create_date || activeItem.metadata?.modify_date}</span>
                      ) : (
                        <span className="meta-empty">Tidak ditemukan pada EXIF</span>
                      )}
                    </div>
                    <div className="meta-item">
                      <label>Geolokasi GPS & Nominatim (EXIF)</label>
                      {activeItem.metadata?.gps ? (
                        <div>
                          <span>
                            {activeItem.metadata.gps.lat}, {activeItem.metadata.gps.lon}{' '}
                            <a
                              className="map-link"
                              href={activeItem.metadata.gps.maps_url}
                              target="_blank"
                              rel="noreferrer"
                            >
                              [Buka Google Maps]
                            </a>
                          </span>
                          {activeItem.metadata.gps.address && (
                            <div style={{ fontSize: '0.76rem', color: 'var(--text-secondary)', marginTop: '4px' }}>
                              {activeItem.metadata.gps.address}
                            </div>
                          )}
                        </div>
                      ) : (
                        <span className="meta-empty">Tidak ditemukan koordinat GPS</span>
                      )}
                    </div>
                    <div className="meta-item" style={{ gridColumn: '1 / -1' }}>
                      <label>Audit C2PA & Content Authenticity Manifest</label>
                      {activeItem.c2pa_detected ? (
                        <span>{activeItem.c2pa_details.join(' | ')}</span>
                      ) : (
                        <span className="meta-empty">
                          Tidak ditemukan manifest digital signature C2PA/AI standar pada metadata.
                        </span>
                      )}
                    </div>
                    <div className="meta-item">
                      <label>MD5 Hash Forensik</label>
                      <code>{activeItem.file_md5 || '—'}</code>
                    </div>
                    <div className="meta-item">
                      <label>Indeks Audit Chain & Waktu (UTC)</label>
                      <span>Block #{activeItem.chain_index} — {activeItem.timestamp}</span>
                    </div>
                    <div className="meta-item" style={{ gridColumn: '1 / -1' }}>
                      <label style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span>SHA-256 Digest Citra Asli</span>
                        <button
                          type="button"
                          className="mini-btn"
                          onClick={() => copyText(activeItem.file_sha256)}
                        >
                          {copiedHash ? 'Tersalin ✓' : 'Salin SHA-256'}
                        </button>
                      </label>
                      <code>{activeItem.file_sha256}</code>
                    </div>
                    <div className="meta-item" style={{ gridColumn: '1 / -1' }}>
                      <label>SHA-256 Audit Chain Hash (Prev H(n-1): {activeItem.prev_hash.slice(0, 16)}...)</label>
                      <code>{activeItem.chain_hash}</code>
                    </div>
                  </div>
                </div>
              </section>
            );
          })()}

          {results.length > 0 && (
            <section className="card" style={{ overflowX: 'auto' }}>
              <div className="card-title">
                <span>Hasil Pengujian Batch</span>
                <div className="filter-tabs">
                  {['ALL', 'AI', 'Asli'].map((f) => (
                    <button
                      key={f}
                      type="button"
                      className={`filter-tab ${statusFilter === f ? 'active' : ''}`}
                      onClick={() => setStatusFilter(f)}
                    >
                      {f === 'ALL' ? `Semua (${results.length})` : f}
                    </button>
                  ))}
                  <button type="button" className="mini-btn" onClick={autoLabelFromFilename}>
                    Auto-Label Nama File
                  </button>
                </div>
              </div>

              <table className="data-table">
                <thead>
                  <tr>
                    <th>No</th>
                    <th>Pratinjau</th>
                    <th>Nama File & Metadata</th>
                    <th>Probabilitas AI & Natural</th>
                    <th>Prediksi Sistem</th>
                    <th>Label Sebenarnya (Ground Truth)</th>
                    <th>Aksi</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredResults.map((item, idx) => (
                    <tr
                      key={item.id}
                      className={activeItem?.id === item.id ? 'selected' : ''}
                      onClick={() => setActiveItem(item)}
                    >
                      <td>{idx + 1}</td>
                      <td>
                        {item.previewUrl && <img className="thumb" src={item.previewUrl} alt={item.filename} />}
                      </td>
                      <td>
                        <strong>{item.filename}</strong>
                        <br />
                        <small style={{ color: 'var(--text-muted)' }}>
                          Chain #{item.chain_index}
                          {item.vault_encrypted ? ' • AES-256-GCM' : ''}
                          {item.c2pa_detected ? ' • C2PA/AI Manifest' : ''}
                          {item.metadata?.gps ? ' • GPS Terdeteksi' : ''}
                        </small>
                      </td>
                      <td>
                        {item.ai_probability !== null ? (
                          <div>
                            <span>
                              <strong style={{ color: item.ai_probability >= item.threshold ? 'var(--red)' : 'var(--text)' }}>
                                {(item.ai_probability * 100).toFixed(1)}% AI
                              </strong>{' '}
                              <small style={{ color: 'var(--green)' }}>
                                ({((1 - item.ai_probability) * 100).toFixed(1)}% Natural)
                              </small>
                            </span>
                            <div className="prob-bar-bg">
                              <div
                                className="prob-bar-fill"
                                style={{ width: `${Math.min(100, item.ai_probability * 100)}%` }}
                              />
                            </div>
                          </div>
                        ) : (
                          <span style={{ color: 'var(--text-muted)' }}>—</span>
                        )}
                      </td>
                      <td>
                        <span className={`badge ${item.prediction.split(' ')[0]}`}>
                          {item.prediction}
                        </span>
                      </td>
                      <td onClick={(e) => e.stopPropagation()}>
                        <select
                          value={groundTruths[item.id] || ''}
                          onChange={(e) =>
                            setGroundTruths((prev) => ({ ...prev, [item.id]: e.target.value }))
                          }
                        >
                          <option value="">-- Pilih Label --</option>
                          <option value="Asli">Asli</option>
                          <option value="AI">AI</option>
                        </select>
                      </td>
                      <td onClick={(e) => e.stopPropagation()}>
                        <button
                          type="button"
                          className="mini-btn danger-btn"
                          onClick={() => handleRemoveResult(item.id)}
                        >
                          Hapus
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}
        </>
      )}
    </div>
  );
}
