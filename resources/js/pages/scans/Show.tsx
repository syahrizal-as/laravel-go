import { router } from '@inertiajs/react';
import { useEffect, useState } from 'react';

interface LayerResult {
    layer: string;
    status: string;
    score: number;
    error?: string;
}

interface Finding {
    id: number;
    layer: string;
    severity: 'critical' | 'high' | 'medium' | 'low';
    title: string;
    evidence: string;
    remediation: string;
    cve_id: string | null;
}

interface Props {
    scan: {
        id: number;
        status: string;
        score: number | null;
        started_at: string | null;
        finished_at: string | null;
        error: string | null;
    };
    target: {
        id: number;
        domain: string;
        verified_at?: string | null;
    };
    layers: LayerResult[];
    findings: Finding[];
    band: string;
}

const layerLabels: Record<string, string> = {
    tls: 'Keamanan TLS',
    headers: 'Header & Cookie',
    dns: 'DNS Records',
    sensitive_files: 'File Sensitif',
    mixed_content: 'Mixed Content',
    libraries: 'Library CVE',
    ports: 'Port Sensitif',
};

const severityColors: Record<string, string> = {
    critical: 'bg-light-error-container text-light-on-error-container',
    high: 'bg-warning-container text-warning',
    medium: 'bg-warning-container/60 text-on-warning-container',
    low: 'bg-light-surface-container text-light-secondary',
};

function layerBadge(score: number, bandText: string) {
    if (score >= 90) return { cls: 'bg-success-container text-on-success-container', bar: 'bg-success', label: `${score} · ${bandText}` };
    if (score >= 50) return { cls: 'bg-warning-container text-on-warning-container', bar: 'bg-warning', label: `${score} · ${bandText}` };
    return { cls: 'bg-light-error-container text-light-on-error-container', bar: 'bg-light-error', label: `${score} · ${bandText}` };
}

function bandShort(score: number) {
    if (score >= 90) return 'Baik';
    if (score >= 70) return 'Perhatian';
    if (score >= 50) return 'Berisiko';
    return 'Kritis';
}

export default function Show({ scan, target, layers, findings, band }: Props) {
    const [copiedId, setCopiedId] = useState<number | null>(null);
    const [activeLayer, setActiveLayer] = useState<string>('all');
    const [activeSeverity, setActiveSeverity] = useState<string>('all');
    const [rescanning, setRescanning] = useState(false);
    const [rescanError, setRescanError] = useState<string | null>(null);

    useEffect(() => {
        if (scan.status === 'queued' || scan.status === 'running') {
            const timer = setTimeout(() => router.reload(), 2000);
            return () => clearTimeout(timer);
        }
    }, [scan.status]);

    const counts = {
        critical: findings.filter((f) => f.severity === 'critical').length,
        high: findings.filter((f) => f.severity === 'high').length,
        medium: findings.filter((f) => f.severity === 'medium').length,
        low: findings.filter((f) => f.severity === 'low').length,
    };

    const layerCounts = findings.reduce<Record<string, number>>((acc, f) => {
        acc[f.layer] = (acc[f.layer] ?? 0) + 1;
        return acc;
    }, {});

    const filterTabs = [
        { key: 'all', label: 'All', count: findings.length },
        ...Object.entries(layerLabels).map(([key, label]) => ({
            key,
            label,
            count: layerCounts[key] ?? 0,
        })),
    ];

    const visibleFindings = findings.filter((f) => {
        const matchLayer = activeLayer === 'all' || f.layer === activeLayer;
        const matchSev = activeSeverity === 'all' || f.severity === activeSeverity;
        return matchLayer && matchSev;
    });

    async function copyRemediation(id: number, text: string) {
        if (navigator.clipboard) {
            await navigator.clipboard.writeText(text);
            setCopiedId(id);
            setTimeout(() => setCopiedId(null), 1500);
        }
    }

    async function triggerRescan() {
        setRescanError(null);
        setRescanning(true);
        try {
            const token = typeof window !== 'undefined' ? window.localStorage.getItem('internal_admin_token') ?? '' : '';
            const headers: Record<string, string> = { 'Content-Type': 'application/json', Accept: 'application/json' };
            if (token) {
                headers['X-Admin-Token'] = token;
            }
            const res = await fetch('/api/scans', {
                method: 'POST',
                headers,
                body: JSON.stringify({ target_id: target.id }),
            });
            const data = await res.json();
            if (!res.ok) {
                setRescanError(data.error ?? 'Gagal menjalankan scan ulang');
                return;
            }
            router.visit(`/scans/${data.scan.id}`);
        } finally {
            setRescanning(false);
        }
    }

    function filterByLayer(layerKey: string) {
        setActiveLayer(layerKey);
        document.getElementById('daftar-temuan')?.scrollIntoView({ behavior: 'smooth' });
    }

    return (
        <div className="min-h-screen flex flex-col bg-light-surface text-light-on-surface font-body">
            {/* Top Navigation */}
            <header className="sticky top-0 z-30 bg-light-surface-container-lowest border-b border-border-subtle">
                <div className="max-w-[1200px] mx-auto px-6 h-16 flex items-center justify-between gap-4">
                    <div className="flex items-center gap-4">
                        <a href="/" className="flex items-center gap-2 rounded-sm">
                            <span className="inline-flex items-center justify-center w-8 h-8 rounded-sm bg-light-primary text-light-on-primary">
                                <span className="material-symbols-outlined text-[18px]" aria-hidden="true">verified_user</span>
                            </span>
                            <span className="flex items-baseline gap-2">
                                <span className="font-title text-[16px] font-semibold text-light-on-surface">PosturGuard</span>
                                <span className="hidden sm:inline font-mono text-[12px] text-light-on-surface-variant">Laravel Go · v1.0</span>
                            </span>
                        </a>
                        <span className="hidden md:inline text-border-subtle">/</span>
                        <span className="hidden md:inline font-mono text-[12px] text-light-on-surface-variant">
                            Laporan Scan #{scan.id}
                        </span>
                    </div>

                    <nav aria-label="Navigasi laporan" className="hidden lg:flex items-center gap-8">
                        <a href="#ringkasan-lapis" className="font-label text-[14px] font-bold text-light-on-surface-variant hover:text-light-on-surface">
                            Ringkasan Lapis
                        </a>
                        <a href="#daftar-temuan" className="font-label text-[14px] font-bold text-light-on-surface-variant hover:text-light-on-surface">
                            Temuan ({findings.length})
                        </a>
                        <a href="/" className="font-label text-[14px] font-bold text-light-secondary hover:text-light-tertiary">
                            ← Dashboard
                        </a>
                    </nav>

                    <div className="flex items-center gap-2">
                        <button
                            type="button"
                            disabled={rescanning}
                            onClick={triggerRescan}
                            className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-sm bg-light-primary text-light-on-primary font-label text-[14px] font-bold hover:bg-light-primary-container transition-colors disabled:opacity-60"
                        >
                            {rescanning ? (
                                <span className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-white/40 border-t-white" />
                            ) : (
                                <span className="material-symbols-outlined text-[18px]" aria-hidden="true">refresh</span>
                            )}
                            <span>{rescanning ? 'Memindai...' : 'Scan ulang'}</span>
                        </button>
                    </div>
                </div>
            </header>

            <main className="flex-1">
                {/* Target & Score Summary Header */}
                <section className="py-8 border-b border-border-subtle bg-light-surface-container-lowest">
                    <div className="max-w-[1200px] mx-auto px-6 flex flex-col gap-6">
                        {rescanError && (
                            <div className="rounded-sm border border-light-error bg-light-error-container/50 px-4 py-3 text-[13px] text-light-on-error-container">
                                {rescanError}
                            </div>
                        )}

                        {(scan.status === 'queued' || scan.status === 'running') && (
                            <div className="flex items-center gap-3 rounded-sm border border-light-secondary bg-light-surface-container-low px-4 py-3 text-[13px] text-light-secondary">
                                <span className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-light-secondary/30 border-t-light-secondary" />
                                <span>Pemindaian sedang berjalan. Halaman akan otomatis diperbarui...</span>
                            </div>
                        )}

                        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                            <div className="flex flex-col gap-1">
                                <div className="flex flex-wrap items-center gap-2">
                                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-xs bg-success-container text-on-success-container font-label text-[11px] font-bold">
                                        <span className="material-symbols-outlined text-[14px]" aria-hidden="true">verified</span>
                                        {target.verified_at ? 'DNS TXT TERVERIFIKASI' : 'MODE INTERNAL ALLOWLIST'}
                                    </span>
                                    <span className="font-mono text-[12px] text-light-on-surface-variant">
                                        Target #{target.id} · Status: {scan.status}
                                    </span>
                                </div>
                                <h1 className="font-headline text-[26px] md:text-[36px] font-semibold text-light-on-surface">
                                    {target.domain}
                                </h1>
                            </div>

                            <div className="flex flex-wrap items-center gap-6 text-light-on-surface-variant">
                                <div className="flex flex-col">
                                    <span className="font-label text-[11px] font-bold uppercase">CAKUPAN</span>
                                    <span className="font-mono text-[13px] text-light-on-surface tabular-nums">
                                        {layers.length} lapis pemeriksaan
                                    </span>
                                </div>
                                <div className="flex flex-col">
                                    <span className="font-label text-[11px] font-bold uppercase">BATAS LAJU</span>
                                    <span className="font-mono text-[13px] text-light-on-surface tabular-nums">
                                        1 scan / 1 menit
                                    </span>
                                </div>
                            </div>
                        </div>

                        {/* Score Banner */}
                        <div className="bg-light-surface-container-low border border-border-subtle rounded-sm p-6 grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
                            <div className="lg:col-span-5 flex items-center gap-6">
                                <div className="flex flex-col items-center justify-center px-6 py-4 bg-light-surface-container-lowest border border-border-subtle rounded-sm shrink-0">
                                    <span className="font-display text-[36px] md:text-[48px] leading-none font-bold text-light-on-surface tabular-nums">
                                        {scan.score !== null ? scan.score : '—'}
                                    </span>
                                    <span className="mt-1 font-label text-[11px] font-bold text-light-on-surface-variant">DARI 100</span>
                                </div>
                                <div className="flex flex-col gap-1">
                                    <div className="flex flex-wrap items-center gap-2">
                                        <span className="font-headline text-[24px] font-semibold text-light-on-surface">
                                            {band || 'Menunggu'}
                                        </span>
                                        {counts.critical > 0 && (
                                            <span className="px-2 py-0.5 rounded-xs bg-light-error-container text-light-on-error-container font-label text-[11px] font-bold uppercase tracking-wider">
                                                PRIORITAS
                                            </span>
                                        )}
                                    </div>
                                    <p className="font-body text-[13px] text-light-on-surface-variant">
                                        {counts.critical > 0
                                            ? 'Terdapat temuan critical yang wajib ditangani segera terlepas dari skor total.'
                                            : 'Ringkasan skor berdasarkan bobot severity dengan batas pengurangan maks 30 poin per lapis.'}
                                    </p>
                                </div>
                            </div>

                            <div className="lg:col-span-7 grid grid-cols-2 sm:grid-cols-4 gap-3">
                                <div className="bg-light-surface-container-lowest border border-border-subtle rounded-sm p-4 flex flex-col gap-1">
                                    <span className="font-label text-[11px] font-bold text-light-error">CRITICAL</span>
                                    <span className="font-headline text-[24px] font-semibold text-light-on-surface tabular-nums">{counts.critical}</span>
                                    <span className="font-body text-[12px] text-light-on-surface-variant">−25 poin / temuan</span>
                                </div>
                                <div className="bg-light-surface-container-lowest border border-border-subtle rounded-sm p-4 flex flex-col gap-1">
                                    <span className="font-label text-[11px] font-bold text-warning">HIGH</span>
                                    <span className="font-headline text-[24px] font-semibold text-light-on-surface tabular-nums">{counts.high}</span>
                                    <span className="font-body text-[12px] text-light-on-surface-variant">−12 poin / temuan</span>
                                </div>
                                <div className="bg-light-surface-container-lowest border border-border-subtle rounded-sm p-4 flex flex-col gap-1">
                                    <span className="font-label text-[11px] font-bold text-light-secondary">MEDIUM</span>
                                    <span className="font-headline text-[24px] font-semibold text-light-on-surface tabular-nums">{counts.medium}</span>
                                    <span className="font-body text-[12px] text-light-on-surface-variant">−5 poin / temuan</span>
                                </div>
                                <div className="bg-light-surface-container-lowest border border-border-subtle rounded-sm p-4 flex flex-col gap-1">
                                    <span className="font-label text-[11px] font-bold text-light-on-surface-variant">LOW</span>
                                    <span className="font-headline text-[24px] font-semibold text-light-on-surface tabular-nums">{counts.low}</span>
                                    <span className="font-body text-[12px] text-light-on-surface-variant">−1 poin / temuan</span>
                                </div>
                            </div>
                        </div>
                    </div>
                </section>

                {/* Layer Breakdown */}
                <section id="ringkasan-lapis" className="py-12 border-b border-border-subtle bg-light-surface">
                    <div className="max-w-[1200px] mx-auto px-6 flex flex-col gap-6">
                        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-2">
                            <div>
                                <span className="font-label text-[12px] font-bold text-light-primary uppercase tracking-wider">RINGKASAN PER LAPIS</span>
                                <h2 className="font-headline text-[24px] font-semibold text-light-on-surface">Skor dan status pemeriksaan</h2>
                            </div>
                            <span className="font-body text-[13px] text-light-on-surface-variant">
                                Klik kartu lapis untuk menyaring daftar temuan di bawah
                            </span>
                        </div>

                        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 items-stretch">
                            {layers.map((layer) => {
                                const badge = layerBadge(layer.score, bandShort(layer.score));
                                const count = layerCounts[layer.layer] ?? 0;
                                return (
                                    <button
                                        key={layer.layer}
                                        type="button"
                                        onClick={() => filterByLayer(layer.layer)}
                                        className={`text-left bg-light-surface-container-lowest border rounded-sm p-4 flex flex-col justify-between gap-3 hover:bg-light-surface-container-low transition-colors ${
                                            layer.score < 50 ? 'border-light-error' : 'border-border-subtle'
                                        }`}
                                    >
                                        <div className="flex items-center justify-between gap-2 w-full">
                                            <span className="font-title text-[16px] font-semibold text-light-on-surface">
                                                {layerLabels[layer.layer] ?? layer.layer}
                                            </span>
                                            <span className={`font-mono text-[12px] px-2 py-0.5 rounded-xs tabular-nums ${badge.cls}`}>
                                                {badge.label}
                                            </span>
                                        </div>
                                        <div className="w-full h-2 bg-light-surface-container rounded-xs overflow-hidden">
                                            <div className={`h-full ${badge.bar}`} style={{ width: `${Math.max(0, Math.min(100, layer.score))}%` }} />
                                        </div>
                                        <span className="font-body text-[13px] text-light-on-surface-variant">
                                            {layer.error
                                                ? `Catatan: ${layer.error}`
                                                : `${count} temuan · status: ${layer.status}`}
                                        </span>
                                    </button>
                                );
                            })}
                        </div>
                    </div>
                </section>

                {/* Findings List */}
                <section id="daftar-temuan" className="py-12 bg-light-surface-container-low">
                    <div className="max-w-[1200px] mx-auto px-6 flex flex-col gap-6">
                        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                            <div>
                                <span className="font-label text-[12px] font-bold text-light-primary uppercase tracking-wider">DETAIL TEMUAN &amp; BUKTI</span>
                                <h2 className="font-headline text-[24px] font-semibold text-light-on-surface">Temuan terurut berdasarkan severity</h2>
                            </div>

                            <div className="flex flex-wrap items-center gap-2">
                                <label htmlFor="severity-filter" className="sr-only">Filter severity</label>
                                <select
                                    id="severity-filter"
                                    value={activeSeverity}
                                    onChange={(e) => setActiveSeverity(e.target.value)}
                                    className="rounded-sm border border-border-subtle bg-light-surface-container-lowest font-body text-[13px] text-light-on-surface py-1.5 px-3 focus:ring-light-secondary"
                                >
                                    <option value="all">Semua severity</option>
                                    <option value="critical">Critical</option>
                                    <option value="high">High</option>
                                    <option value="medium">Medium</option>
                                    <option value="low">Low</option>
                                </select>
                            </div>
                        </div>

                        {/* Filter Tabs */}
                        <div className="flex flex-wrap gap-2">
                            {filterTabs.map((tab) => {
                                const active = activeLayer === tab.key;
                                return (
                                    <button
                                        key={tab.key}
                                        type="button"
                                        onClick={() => setActiveLayer(tab.key)}
                                        className={`inline-flex items-center gap-1.5 rounded-sm px-3 py-1.5 font-label text-[12px] font-bold transition-colors ${
                                            active
                                                ? 'bg-light-on-surface text-light-surface-container-lowest'
                                                : 'bg-light-surface-container-lowest text-light-on-surface-variant border border-border-subtle hover:bg-light-surface-container'
                                        }`}
                                    >
                                        <span>{tab.label}</span>
                                        <span className={`font-mono text-[11px] ${active ? 'opacity-80' : 'opacity-60'}`}>{tab.count}</span>
                                    </button>
                                );
                            })}
                        </div>

                        {/* Findings Stack */}
                        <div className="flex flex-col gap-4">
                            {visibleFindings.length === 0 && (
                                <div className="rounded-sm border border-dashed border-border-subtle bg-light-surface-container-lowest p-8 text-center text-[14px] text-light-on-surface-variant">
                                    {activeLayer === 'all' && activeSeverity === 'all'
                                        ? 'Tidak ada temuan pada scan ini.'
                                        : 'Tidak ada temuan yang cocok dengan filter yang dipilih.'}
                                </div>
                            )}
                            {visibleFindings.map((f) => (
                                <article
                                    key={f.id}
                                    className="bg-light-surface-container-lowest border border-border-subtle rounded-sm p-6 flex flex-col gap-4"
                                >
                                    <header className="flex flex-wrap items-center justify-between gap-2">
                                        <div className="flex flex-wrap items-center gap-2">
                                            <span
                                                className={`px-2 py-0.5 rounded-xs font-label text-[11px] font-bold uppercase tracking-wider ${
                                                    severityColors[f.severity] ?? ''
                                                }`}
                                            >
                                                {f.severity}
                                            </span>
                                            <h3 className="font-title text-[18px] font-semibold text-light-on-surface">{f.title}</h3>
                                        </div>
                                        <span className="font-mono text-[12px] text-light-on-surface-variant">
                                            layer: {f.layer}
                                            {f.cve_id ? ` · ${f.cve_id}` : ''}
                                        </span>
                                    </header>

                                    <div className="flex flex-col gap-3">
                                        <div>
                                            <span className="font-label text-[11px] font-bold text-light-on-surface-variant uppercase block mb-1">
                                                BUKTI PEMERIKSAAN
                                            </span>
                                            <pre className="bg-light-surface-container-low border border-border-subtle rounded-sm p-3 font-mono text-[12px] text-light-on-surface overflow-x-auto whitespace-pre-wrap">
                                                {f.evidence}
                                            </pre>
                                        </div>
                                        <div>
                                            <span className="font-label text-[11px] font-bold text-light-on-surface-variant uppercase block mb-1">
                                                PERBAIKAN SIAP TEMPEL
                                            </span>
                                            <div className="bg-light-surface-container-low border border-border-subtle rounded-sm p-3 font-mono text-[12px] text-light-secondary overflow-x-auto">
                                                {f.remediation}
                                            </div>
                                        </div>
                                    </div>

                                    <footer className="pt-3 border-t border-border-subtle flex flex-wrap items-center justify-between gap-2">
                                        <span className="font-body text-[13px] text-light-on-surface-variant">
                                            Kategori: {layerLabels[f.layer] ?? f.layer}
                                        </span>
                                        <button
                                            type="button"
                                            onClick={() => copyRemediation(f.id, f.remediation)}
                                            className="inline-flex items-center justify-center gap-1.5 px-4 py-1.5 rounded-sm bg-light-secondary text-light-on-secondary font-label text-[13px] font-bold hover:bg-light-tertiary transition-colors"
                                        >
                                            <span className="material-symbols-outlined text-[16px]" aria-hidden="true">content_copy</span>
                                            <span>{copiedId === f.id ? 'Tersalin!' : 'Salin perbaikan'}</span>
                                        </button>
                                    </footer>
                                </article>
                            ))}
                        </div>
                    </div>
                </section>
            </main>

            <footer className="border-t border-border-subtle bg-light-surface-container-lowest py-6">
                <div className="max-w-[1200px] mx-auto px-6 flex flex-wrap items-center justify-between gap-4 text-[12px] text-light-on-surface-variant">
                    <span className="font-mono">PosturGuard · Laporan Scan #{scan.id}</span>
                    <a href="/" className="font-label font-bold text-light-secondary hover:underline">
                        ← Kembali ke Dashboard
                    </a>
                </div>
            </footer>
        </div>
    );
}
