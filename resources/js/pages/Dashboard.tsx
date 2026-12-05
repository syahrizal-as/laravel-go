import { router } from '@inertiajs/react';
import { useState } from 'react';

interface TargetItem {
    id: number;
    domain: string;
    token: string;
    txt_record: string;
    verified_at: string | null;
    allowlisted?: boolean;
    created_at: string;
}

interface ScanItem {
    id: number;
    target_id: number;
    status: string;
    score: number | null;
    created_at: string;
    target?: {
        domain: string;
    };
}

interface Props {
    targets: TargetItem[];
    scans: ScanItem[];
    internal_mode?: boolean;
    internal_mode_safe?: boolean;
    admin_authorized?: boolean;
}

const stepsGuide = [
    { step: '01', title: 'Daftarkan Domain', desc: 'Masukkan domain milik Anda dan setujui pernyataan kepemilikan.' },
    { step: '02', title: 'Pasang TXT Record', desc: 'Salin token verifikasi dan tambahkan ke DNS TXT record domain Anda.' },
    { step: '03', title: 'Verifikasi DNS', desc: 'Klik Verifikasi DNS untuk memastikan Anda pemilik sah domain tersebut.' },
    { step: '04', title: 'Scan & Perbaiki', desc: 'Jalankan scan 7 lapis dan tempel rekomendasi perbaikan ke server Anda.' },
];

function scoreBadgeClass(score: number | null) {
    if (score === null) return 'bg-light-surface-container text-light-on-surface-variant';
    if (score >= 90) return 'bg-success-container text-on-success-container';
    if (score >= 70) return 'bg-warning-container text-on-warning-container';
    if (score >= 50) return 'bg-warning-container text-warning';
    return 'bg-light-error-container text-light-on-error-container';
}

export default function Dashboard({
    targets,
    scans,
    internal_mode = false,
    internal_mode_safe = false,
    admin_authorized = true,
}: Props) {
    const [domain, setDomain] = useState('');
    const [consent, setConsent] = useState(false);
    const [message, setMessage] = useState<string | null>(null);
    const [error, setError] = useState<string | null>(null);
    const [busy, setBusy] = useState(false);
    const [verifyingId, setVerifyingId] = useState<number | null>(null);
    const [scanningId, setScanningId] = useState<number | null>(null);
    const [copiedId, setCopiedId] = useState<number | null>(null);
    const [adminTokenInput, setAdminTokenInput] = useState('');
    const [savedAdminToken, setSavedAdminToken] = useState<string>(() =>
        typeof window !== 'undefined' ? window.localStorage.getItem('internal_admin_token') ?? '' : '',
    );

    const verifiedCount = targets.filter((t) => Boolean(t.verified_at)).length;

    function apiHeaders(extra: Record<string, string> = {}) {
        const headers: Record<string, string> = { Accept: 'application/json', ...extra };
        if (savedAdminToken) {
            headers['X-Admin-Token'] = savedAdminToken;
        }
        return headers;
    }

    async function handleAdminLogin(e: React.FormEvent) {
        e.preventDefault();
        setError(null);
        const res = await fetch('/admin/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            body: JSON.stringify({ token: adminTokenInput }),
        });
        const data = await res.json();
        if (!res.ok) {
            setError(data.error ?? 'Token admin salah');
            return;
        }
        window.localStorage.setItem('internal_admin_token', adminTokenInput);
        setSavedAdminToken(adminTokenInput);
        setAdminTokenInput('');
        router.reload();
    }

    async function handleAddTarget(e: React.FormEvent) {
        e.preventDefault();
        setError(null);
        setMessage(null);
        setBusy(true);
        try {
            const res = await fetch('/api/targets', {
                method: 'POST',
                headers: apiHeaders({ 'Content-Type': 'application/json' }),
                body: JSON.stringify({ domain, consent }),
            });
            const data = await res.json();
            if (!res.ok) {
                if (res.status === 401) {
                    window.localStorage.removeItem('internal_admin_token');
                    setSavedAdminToken('');
                }
                setError(data.error ?? 'Gagal menambahkan domain');
                return;
            }
            setDomain('');
            setConsent(false);
            setMessage(
                internal_mode
                    ? `Domain ${data.target.domain} terdaftar (Mode Internal / Allowlist).`
                    : `Domain ${data.target.domain} terdaftar. Pasang TXT record: ${data.txt_record}`,
            );
            router.reload();
        } finally {
            setBusy(false);
        }
    }

    async function handleVerify(targetId: number) {
        setError(null);
        setMessage(null);
        setVerifyingId(targetId);
        try {
            const res = await fetch(`/api/targets/${targetId}/verify`, {
                method: 'POST',
                headers: apiHeaders(),
            });
            const data = await res.json();
            if (!res.ok) {
                setError(data.error ?? 'Verifikasi DNS TXT gagal');
                return;
            }
            setMessage('Domain berhasil diverifikasi dan siap dipindai.');
            router.reload();
        } finally {
            setVerifyingId(null);
        }
    }

    async function handleScan(targetId: number) {
        setError(null);
        setMessage(null);
        setScanningId(targetId);
        try {
            const res = await fetch('/api/scans', {
                method: 'POST',
                headers: apiHeaders({ 'Content-Type': 'application/json' }),
                body: JSON.stringify({ target_id: targetId }),
            });
            const data = await res.json();
            if (!res.ok) {
                if (res.status === 401) {
                    window.localStorage.removeItem('internal_admin_token');
                    setSavedAdminToken('');
                }
                setError(data.error ?? 'Gagal memulai scan');
                return;
            }
            router.visit(`/scans/${data.scan.id}`);
        } finally {
            setScanningId(null);
        }
    }

    async function copyTXT(id: number, txt: string) {
        if (navigator.clipboard) {
            await navigator.clipboard.writeText(txt);
            setCopiedId(id);
            setTimeout(() => setCopiedId(null), 1500);
        }
    }

    return (
        <div className="min-h-screen flex flex-col bg-light-surface text-light-on-surface font-body">
            {/* Top Navigation */}
            <header className="sticky top-0 z-30 bg-light-surface-container-lowest border-b border-border-subtle">
                <div className="max-w-[1200px] mx-auto px-6 h-16 flex items-center justify-between gap-4">
                    <a href="/" className="flex items-center gap-2 rounded-sm">
                        <span className="inline-flex items-center justify-center w-8 h-8 rounded-sm bg-light-primary text-light-on-primary">
                            <span className="material-symbols-outlined text-[18px]" aria-hidden="true">verified_user</span>
                        </span>
                        <span className="flex items-baseline gap-2">
                            <span className="font-title text-[16px] font-semibold text-light-on-surface">PosturGuard</span>
                            <span className="hidden sm:inline font-mono text-[12px] text-light-on-surface-variant">
                                Laravel Go · v1.0
                            </span>
                        </span>
                    </a>

                    <nav aria-label="Navigasi utama" className="hidden md:flex items-center gap-8">
                        <a href="#workspace-target" className="font-label text-[14px] font-bold text-light-on-surface-variant hover:text-light-on-surface transition-colors">
                            Target &amp; Scan
                        </a>
                        <a href="#tujuh-lapis" className="font-label text-[14px] font-bold text-light-on-surface-variant hover:text-light-on-surface transition-colors">
                            7 Lapis
                        </a>
                        <a href="#panduan" className="font-label text-[14px] font-bold text-light-on-surface-variant hover:text-light-on-surface transition-colors">
                            Manfaat &amp; Cara Pakai
                        </a>
                    </nav>

                    <div className="flex items-center gap-2">
                        <a
                            href="#mulai-verifikasi"
                            className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-sm bg-light-primary text-light-on-primary font-label text-[14px] font-bold hover:bg-light-primary-container transition-colors"
                        >
                            Verifikasi domain
                        </a>
                    </div>
                </div>
            </header>

            <main className="flex-1">
                {/* Centered Hero + Domain Registration Bar */}
                <section id="mulai-verifikasi" className="py-12 md:py-16 border-b border-border-subtle bg-light-surface">
                    <div className="max-w-[1200px] mx-auto px-6 flex flex-col items-center gap-8">
                        {/* Status Strip */}
                        <div className="inline-flex flex-wrap items-center justify-center gap-2 px-4 py-1.5 rounded-sm bg-light-surface-container-lowest border border-border-subtle">
                            <span role="status" className="inline-block w-2 h-2 rounded-full bg-success" />
                            <span className="font-mono text-[12px] text-light-on-surface">
                                {internal_mode
                                    ? 'Mode Internal Aktif · TARGET_ALLOWLIST + 127.0.0.1 + Admin Auth'
                                    : 'Non-eksploitasi · Hanya GET/HEAD maks. 1 KB · Kepatuhan UU ITE Pasal 30'}
                            </span>
                        </div>

                        {/* Centered Headline & Lead */}
                        <div className="max-w-3xl text-center flex flex-col items-center gap-4">
                            <h1 className="font-display text-[32px] leading-[38px] md:text-[48px] md:leading-[56px] tracking-[-0.75px] font-bold text-light-on-surface">
                                Periksa postur keamanan domain milik sendiri dari luar, tanpa eksploitasi.
                            </h1>
                            <p className="font-body text-[17px] leading-[26px] text-light-on-surface-variant max-w-2xl">
                                Dapatkan skor postur 0–100, bukti request/response yang dapat diverifikasi, dan konfigurasi perbaikan siap tempel dalam hitungan menit.
                            </p>
                        </div>

                        {/* Stats Bar */}
                        <div className="grid grid-cols-3 gap-3 sm:gap-4 w-full max-w-xl">
                            <div className="bg-light-surface-container-lowest border border-border-subtle rounded-sm p-3 text-center">
                                <div className="font-headline text-[22px] font-semibold text-light-on-surface tabular-nums">{targets.length}</div>
                                <div className="font-label text-[12px] text-light-on-surface-variant">Target Terdaftar</div>
                            </div>
                            <div className="bg-light-surface-container-lowest border border-border-subtle rounded-sm p-3 text-center">
                                <div className="font-headline text-[22px] font-semibold text-success tabular-nums">{verifiedCount}</div>
                                <div className="font-label text-[12px] text-light-on-surface-variant">Terverifikasi</div>
                            </div>
                            <div className="bg-light-surface-container-lowest border border-border-subtle rounded-sm p-3 text-center">
                                <div className="font-headline text-[22px] font-semibold text-light-secondary tabular-nums">{scans.length}</div>
                                <div className="font-label text-[12px] text-light-on-surface-variant">Total Scan</div>
                            </div>
                        </div>

                        {/* Admin Auth Card (Internal Mode) */}
                        {internal_mode && (!admin_authorized || !savedAdminToken) && (
                            <div className="w-full max-w-2xl bg-warning-container/40 border border-warning rounded-sm p-4 flex flex-col gap-3">
                                <div className="flex items-center gap-2">
                                    <span className="material-symbols-outlined text-[18px] text-warning" aria-hidden="true">admin_panel_settings</span>
                                    <span className="font-title text-[15px] font-semibold text-on-warning-container">
                                        Autentikasi Admin (Mode Internal)
                                    </span>
                                </div>
                                <p className="text-[13px] text-on-warning-container">
                                    Masukkan <code className="font-mono bg-light-surface-container-lowest px-1 rounded-xs">ADMIN_TOKEN</code> dari <code className="font-mono bg-light-surface-container-lowest px-1 rounded-xs">.env</code> untuk mendaftarkan atau memindai domain di allowlist tanpa DNS TXT.
                                </p>
                                <form onSubmit={handleAdminLogin} className="flex flex-wrap gap-2">
                                    <input
                                        type="password"
                                        value={adminTokenInput}
                                        onChange={(e) => setAdminTokenInput(e.target.value)}
                                        placeholder="Masukkan ADMIN_TOKEN"
                                        className="flex-1 min-w-[200px] rounded-sm border border-border-subtle bg-light-surface-container-lowest px-3 py-1.5 font-mono text-[13px] focus:ring-1 focus:ring-light-secondary"
                                        required
                                    />
                                    <button
                                        type="submit"
                                        className="px-4 py-1.5 rounded-sm bg-light-primary text-light-on-primary font-label text-[13px] font-bold hover:bg-light-primary-container transition-colors"
                                    >
                                        Masuk Admin
                                    </button>
                                </form>
                            </div>
                        )}

                        {/* Alerts */}
                        {error && (
                            <div className="w-full max-w-2xl rounded-sm border border-light-error bg-light-error-container/50 px-4 py-3 text-[13px] text-light-on-error-container">
                                {error}
                            </div>
                        )}
                        {message && (
                            <div className="w-full max-w-2xl rounded-sm border border-success bg-success-container/60 px-4 py-3 text-[13px] text-on-success-container">
                                {message}
                            </div>
                        )}

                        {/* Domain Verification / Registration Bar */}
                        <div className="w-full max-w-2xl bg-light-surface-container-lowest border border-border-subtle rounded-sm p-4 flex flex-col gap-4">
                            <form onSubmit={handleAddTarget} className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
                                <label htmlFor="domain-input" className="sr-only">Nama domain milik Anda</label>
                                <div className="flex-1 flex items-center bg-light-surface-container-low border border-border-subtle rounded-sm px-3">
                                    <span className="material-symbols-outlined text-[18px] text-light-on-surface-variant mr-2" aria-hidden="true">language</span>
                                    <input
                                        id="domain-input"
                                        type="text"
                                        value={domain}
                                        onChange={(e) => setDomain(e.target.value)}
                                        placeholder="contoh.id"
                                        className="w-full bg-transparent border-0 py-2 font-mono text-[13px] text-light-on-surface focus:ring-0"
                                        required
                                    />
                                </div>
                                <button
                                    type="submit"
                                    disabled={busy}
                                    className="inline-flex items-center justify-center gap-2 px-5 py-2 rounded-sm bg-light-primary text-light-on-primary font-label text-[14px] font-bold hover:bg-light-primary-container transition-colors disabled:opacity-50"
                                >
                                    {busy ? 'Menyimpan...' : 'Daftarkan Domain'}
                                </button>
                                <a
                                    href="#workspace-target"
                                    className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-sm bg-light-surface-container-lowest text-light-on-surface border border-border-subtle font-label text-[14px] font-bold hover:bg-light-surface-container-low transition-colors"
                                >
                                    Lihat target
                                </a>
                            </form>

                            <div className="pt-3 border-t border-border-subtle">
                                <label className="flex items-start gap-2 cursor-pointer">
                                    <input
                                        type="checkbox"
                                        checked={consent}
                                        onChange={(e) => setConsent(e.target.checked)}
                                        className="mt-0.5 rounded-xs border-border-subtle text-light-primary focus:ring-light-secondary shrink-0"
                                    />
                                    <span className="font-body text-[13px] text-light-on-surface-variant">
                                        Saya memiliki atau berwenang atas domain ini (wajib sesuai Pasal 30 UU ITE; IP publik acak, localhost, dan metadata cloud ditolak otomatis).
                                    </span>
                                </label>
                            </div>
                        </div>
                    </div>
                </section>

                {/* Workspace: Daftar Target & Riwayat Scan */}
                <section id="workspace-target" className="py-12 border-b border-border-subtle bg-light-surface-container-lowest">
                    <div className="max-w-[1200px] mx-auto px-6 grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
                        {/* Targets */}
                        <div className="lg:col-span-7 flex flex-col gap-4">
                            <div className="flex items-center justify-between">
                                <div>
                                    <span className="font-label text-[12px] font-bold text-light-primary uppercase tracking-wider">WORKSPACE TARGET</span>
                                    <h2 className="font-headline text-[22px] font-semibold text-light-on-surface">Daftar Target Domain</h2>
                                </div>
                                <span className="font-mono text-[12px] text-light-on-surface-variant">{targets.length} / 5 slot</span>
                            </div>

                            <div className="flex flex-col gap-3">
                                {targets.length === 0 && (
                                    <div className="rounded-sm border border-dashed border-border-subtle bg-light-surface-container-low p-6 text-center text-[14px] text-light-on-surface-variant">
                                        Belum ada domain terdaftar. Daftarkan domain milik Anda melalui form di atas.
                                    </div>
                                )}
                                {targets.map((t) => {
                                    const canScan = Boolean(t.verified_at) || (internal_mode && internal_mode_safe && Boolean(t.allowlisted));
                                    return (
                                        <div
                                            key={t.id}
                                            className="bg-light-surface-container-low border border-border-subtle rounded-sm p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
                                        >
                                            <div className="min-w-0">
                                                <div className="flex flex-wrap items-center gap-2">
                                                    <span className="font-title text-[16px] font-semibold text-light-on-surface">{t.domain}</span>
                                                    {t.verified_at ? (
                                                        <span className="px-2 py-0.5 rounded-xs bg-success-container text-on-success-container font-label text-[11px] font-bold uppercase">
                                                            Terverifikasi
                                                        </span>
                                                    ) : internal_mode && internal_mode_safe && t.allowlisted ? (
                                                        <span className="px-2 py-0.5 rounded-xs bg-light-surface-container-lowest border border-light-secondary text-light-secondary font-label text-[11px] font-bold uppercase">
                                                            Allowlist (Mode Internal)
                                                        </span>
                                                    ) : (
                                                        <span className="px-2 py-0.5 rounded-xs bg-warning-container text-on-warning-container font-label text-[11px] font-bold uppercase">
                                                            Menunggu TXT Record
                                                        </span>
                                                    )}
                                                </div>

                                                {!t.verified_at && !(internal_mode && t.allowlisted) && (
                                                    <div className="mt-2 flex flex-wrap items-center gap-2">
                                                        <code className="truncate rounded-xs bg-light-surface-container-lowest border border-border-subtle px-2 py-1 font-mono text-[12px] text-light-secondary">
                                                            {t.txt_record}
                                                        </code>
                                                        <button
                                                            type="button"
                                                            onClick={() => copyTXT(t.id, t.txt_record)}
                                                            className="inline-flex items-center gap-1 px-2 py-1 rounded-xs bg-light-surface-container-lowest border border-border-subtle text-[11px] font-bold text-light-on-surface hover:bg-light-surface-container"
                                                        >
                                                            <span className="material-symbols-outlined text-[14px]" aria-hidden="true">content_copy</span>
                                                            {copiedId === t.id ? 'Tersalin!' : 'Salin TXT'}
                                                        </button>
                                                    </div>
                                                )}
                                            </div>

                                            <div className="flex shrink-0 items-center gap-2">
                                                {!t.verified_at && (
                                                    <button
                                                        type="button"
                                                        disabled={verifyingId === t.id}
                                                        onClick={() => handleVerify(t.id)}
                                                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-sm bg-light-surface-container-lowest border border-border-subtle font-label text-[12px] font-bold text-light-on-surface hover:bg-light-surface-container disabled:opacity-60"
                                                    >
                                                        {verifyingId === t.id && (
                                                            <span className="h-3 w-3 animate-spin rounded-full border-2 border-light-on-surface-variant border-t-light-primary" />
                                                        )}
                                                        {verifyingId === t.id ? 'Memverifikasi...' : 'Verifikasi DNS'}
                                                    </button>
                                                )}
                                                <button
                                                    type="button"
                                                    disabled={!canScan || scanningId === t.id}
                                                    onClick={() => handleScan(t.id)}
                                                    className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-sm bg-light-primary text-light-on-primary font-label text-[12px] font-bold hover:bg-light-primary-container disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
                                                >
                                                    {scanningId === t.id && (
                                                        <span className="h-3 w-3 animate-spin rounded-full border-2 border-white/40 border-t-white" />
                                                    )}
                                                    {scanningId === t.id ? 'Memindai...' : 'Jalankan Scan'}
                                                </button>
                                            </div>
                                        </div>
                                    );
                                })}
                            </div>
                        </div>

                        {/* Scan History */}
                        <div className="lg:col-span-5 flex flex-col gap-4">
                            <div>
                                <span className="font-label text-[12px] font-bold text-light-secondary uppercase tracking-wider">RIWAYAT AUDIT</span>
                                <h2 className="font-headline text-[22px] font-semibold text-light-on-surface">Riwayat Scan Terbaru</h2>
                            </div>

                            <div className="flex flex-col gap-2">
                                {scans.length === 0 && (
                                    <div className="rounded-sm border border-dashed border-border-subtle bg-light-surface-container-low p-6 text-center text-[14px] text-light-on-surface-variant">
                                        Belum ada riwayat scan. Jalankan scan pada target untuk melihat laporan.
                                    </div>
                                )}
                                {scans.map((s) => (
                                    <a
                                        key={s.id}
                                        href={`/scans/${s.id}`}
                                        className="flex items-center justify-between bg-light-surface-container-low border border-border-subtle rounded-sm px-4 py-3 hover:border-light-secondary transition-colors"
                                    >
                                        <div className="flex flex-col">
                                            <span className="font-title text-[14px] font-semibold text-light-on-surface">
                                                {s.target?.domain ?? `Target #${s.target_id}`}
                                            </span>
                                            <span className="font-mono text-[11px] text-light-on-surface-variant uppercase">
                                                #{s.id} · {s.status}
                                            </span>
                                        </div>
                                        <div className="flex items-center gap-2">
                                            <span className={`px-2.5 py-0.5 rounded-xs font-mono text-[12px] font-semibold tabular-nums ${scoreBadgeClass(s.score)}`}>
                                                {s.score !== null ? `Skor ${s.score}` : 'Menunggu'}
                                            </span>
                                            <span className="material-symbols-outlined text-[16px] text-light-on-surface-variant" aria-hidden="true">arrow_forward</span>
                                        </div>
                                    </a>
                                ))}
                            </div>
                        </div>
                    </div>
                </section>

                {/* Bento 7 Lapis Pemeriksaan */}
                <section id="tujuh-lapis" className="py-12 md:py-16 border-b border-border-subtle bg-light-surface-container-low">
                    <div className="max-w-[1200px] mx-auto px-6 flex flex-col gap-8">
                        <div className="max-w-2xl flex flex-col gap-2">
                            <span className="font-label text-[12px] font-bold text-light-primary uppercase tracking-wider">CAKUPAN AUDIT EKSTERNAL</span>
                            <h2 className="font-headline text-[26px] md:text-[36px] font-semibold text-light-on-surface">
                                Tujuh lapis pemeriksaan yang berjalan independen.
                            </h2>
                            <p className="font-body text-[15px] text-light-on-surface-variant">
                                Satu lapis yang gagal dijangkau tetap dicatat sebagai status unknown tanpa membatalkan lapis lainnya.
                            </p>
                        </div>

                        <div className="grid grid-cols-1 md:grid-cols-6 gap-6 items-stretch">
                            {/* 1. File Sensitif */}
                            <article className="md:col-span-4 bg-light-surface-container-lowest border border-border-subtle rounded-sm p-6 flex flex-col justify-between gap-4">
                                <header className="flex items-start justify-between gap-4">
                                    <div className="flex items-center gap-2">
                                        <span className="material-symbols-outlined text-[22px] text-light-primary" aria-hidden="true">folder_off</span>
                                        <h3 className="font-title text-[18px] font-semibold text-light-on-surface">File sensitif &amp; endpoint debug</h3>
                                    </div>
                                    <span className="font-label text-[11px] font-bold px-2 py-0.5 rounded-xs bg-light-error-container text-light-on-error-container">
                                        CRITICAL / HIGH
                                    </span>
                                </header>
                                <p className="font-body text-[15px] text-light-on-surface-variant">
                                    Memeriksa kebocoran file konfigurasi, log, dan endpoint debug hanya dengan <code className="font-mono text-[13px] text-light-on-surface">Range: bytes=0-1023</code>. Memvalidasi status, content-type, dan pola isi agar halaman 404 HTML tidak dihitung temuan palsu.
                                </p>
                                <div className="flex flex-wrap gap-2 pt-3 border-t border-border-subtle">
                                    {['/.env', '/.git/HEAD', '/metrics', '/_debugbar/open', '/telescope', '/actuator/env', '/phpinfo.php'].map((p) => (
                                        <code key={p} className="font-mono text-[12px] px-2 py-1 bg-light-surface-container-low border border-border-subtle rounded-xs">
                                            {p}
                                        </code>
                                    ))}
                                </div>
                            </article>

                            {/* 2. TLS */}
                            <article className="md:col-span-2 bg-light-surface-container-lowest border border-border-subtle rounded-sm p-6 flex flex-col justify-between gap-4">
                                <header className="flex items-start justify-between gap-4">
                                    <div className="flex items-center gap-2">
                                        <span className="material-symbols-outlined text-[22px] text-light-secondary" aria-hidden="true">lock</span>
                                        <h3 className="font-title text-[18px] font-semibold text-light-on-surface">Keamanan TLS</h3>
                                    </div>
                                    <span className="font-label text-[11px] font-bold px-2 py-0.5 rounded-xs bg-warning-container text-on-warning-container">
                                        HIGH / MED
                                    </span>
                                </header>
                                <p className="font-body text-[14px] text-light-on-surface-variant">
                                    Validasi masa berlaku sertifikat (&lt; 30 hari), kecocokan hostname, menolak TLS 1.0/1.1, cipher lemah (RC4/3DES/NULL), HSTS, dan redirect HTTP ke HTTPS.
                                </p>
                            </article>

                            {/* 3. Header & Cookie */}
                            <article className="md:col-span-2 bg-light-surface-container-lowest border border-border-subtle rounded-sm p-6 flex flex-col justify-between gap-4">
                                <header className="flex items-start justify-between gap-4">
                                    <div className="flex items-center gap-2">
                                        <span className="material-symbols-outlined text-[22px] text-light-secondary" aria-hidden="true">cookie</span>
                                        <h3 className="font-title text-[18px] font-semibold text-light-on-surface">Header &amp; Cookie</h3>
                                    </div>
                                    <span className="font-label text-[11px] font-bold px-2 py-0.5 rounded-xs bg-warning-container text-on-warning-container">
                                        HIGH / MED
                                    </span>
                                </header>
                                <p className="font-body text-[14px] text-light-on-surface-variant">
                                    Cek CSP, HSTS, X-Frame-Options, X-Content-Type-Options, flag Secure/HttpOnly/SameSite cookie, CORS berbahaya, dan kebocoran Server/X-Powered-By.
                                </p>
                            </article>

                            {/* 4. DNS */}
                            <article className="md:col-span-2 bg-light-surface-container-lowest border border-border-subtle rounded-sm p-6 flex flex-col justify-between gap-4">
                                <header className="flex items-start justify-between gap-4">
                                    <div className="flex items-center gap-2">
                                        <span className="material-symbols-outlined text-[22px] text-light-secondary" aria-hidden="true">dns</span>
                                        <h3 className="font-title text-[18px] font-semibold text-light-on-surface">DNS Security</h3>
                                    </div>
                                    <span className="font-label text-[11px] font-bold px-2 py-0.5 rounded-xs bg-light-surface-container text-light-on-surface-variant">
                                        MED / LOW
                                    </span>
                                </header>
                                <p className="font-body text-[14px] text-light-on-surface-variant">
                                    Validasi SPF (-all vs ~all), DMARC (quarantine/reject), dan lookup DNS CAA asli untuk membatasi penerbit sertifikat.
                                </p>
                            </article>

                            {/* 5. Mixed Content */}
                            <article className="md:col-span-2 bg-light-surface-container-lowest border border-border-subtle rounded-sm p-6 flex flex-col justify-between gap-4">
                                <header className="flex items-start justify-between gap-4">
                                    <div className="flex items-center gap-2">
                                        <span className="material-symbols-outlined text-[22px] text-light-secondary" aria-hidden="true">http</span>
                                        <h3 className="font-title text-[18px] font-semibold text-light-on-surface">Mixed Content</h3>
                                    </div>
                                    <span className="font-label text-[11px] font-bold px-2 py-0.5 rounded-xs bg-warning-container text-on-warning-container">
                                        HIGH / LOW
                                    </span>
                                </header>
                                <p className="font-body text-[14px] text-light-on-surface-variant">
                                    Deteksi resource <code className="font-mono text-[12px]">http://</code> pada script, form action, iframe, stylesheet, dan gambar di halaman HTTPS.
                                </p>
                            </article>

                            {/* 6. Library & CVE */}
                            <article className="md:col-span-3 bg-light-surface-container-lowest border border-border-subtle rounded-sm p-6 flex flex-col justify-between gap-4">
                                <header className="flex items-start justify-between gap-4">
                                    <div className="flex items-center gap-2">
                                        <span className="material-symbols-outlined text-[22px] text-light-secondary" aria-hidden="true">package_2</span>
                                        <h3 className="font-title text-[18px] font-semibold text-light-on-surface">Library Frontend &amp; CVE</h3>
                                    </div>
                                    <span className="font-label text-[11px] font-bold px-2 py-0.5 rounded-xs bg-light-surface-container text-light-on-surface-variant">
                                        OSV.DEV
                                    </span>
                                </header>
                                <p className="font-body text-[14px] text-light-on-surface-variant">
                                    Mendeteksi versi jQuery, Bootstrap, Vue, React, Angular, dan Lodash lalu mencocokkan ke API osv.dev. Jika versi tidak pasti, ditandai unknown.
                                </p>
                            </article>

                            {/* 7. Port Sensitif */}
                            <article className="md:col-span-3 bg-light-surface-container-lowest border border-border-subtle rounded-sm p-6 flex flex-col justify-between gap-4">
                                <header className="flex items-start justify-between gap-4">
                                    <div className="flex items-center gap-2">
                                        <span className="material-symbols-outlined text-[22px] text-light-primary" aria-hidden="true">lan</span>
                                        <h3 className="font-title text-[18px] font-semibold text-light-on-surface">Port Sensitif Terbuka</h3>
                                    </div>
                                    <span className="font-label text-[11px] font-bold px-2 py-0.5 rounded-xs bg-light-error-container text-light-on-error-container">
                                        CRITICAL / HIGH
                                    </span>
                                </header>
                                <p className="font-body text-[14px] text-light-on-surface-variant">
                                    TCP connect pasif tanpa payload untuk mendeteksi port DB/cache/admin yang tidak seharusnya terbuka publik (3306, 5432, 6379, 27017, 9200, 21, 3389, 22).
                                </p>
                            </article>
                        </div>
                    </div>
                </section>

                {/* Manfaat & Cara Penggunaan */}
                <section id="panduan" className="py-12 md:py-16 bg-light-surface">
                    <div className="max-w-[1200px] mx-auto px-6 grid grid-cols-1 lg:grid-cols-2 gap-8">
                        <div className="bg-light-surface-container-lowest border border-border-subtle rounded-sm p-6 flex flex-col gap-4">
                            <span className="font-label text-[12px] font-bold text-light-primary uppercase tracking-wider">MANFAAT UTAMA</span>
                            <h2 className="font-headline text-[22px] font-semibold text-light-on-surface">Kenapa memakai PosturGuard?</h2>
                            <ul className="space-y-3 text-[15px] text-light-on-surface-variant">
                                <li className="flex gap-3">
                                    <span className="material-symbols-outlined text-[18px] text-success mt-0.5" aria-hidden="true">check_circle</span>
                                    <span>
                                        <strong className="text-light-on-surface">Prioritas berbasis severity:</strong> Mengurutkan temuan dari critical hingga low dengan batas pengurangan maks 30 poin per lapis.
                                    </span>
                                </li>
                                <li className="flex gap-3">
                                    <span className="material-symbols-outlined text-[18px] text-success mt-0.5" aria-hidden="true">check_circle</span>
                                    <span>
                                        <strong className="text-light-on-surface">Bukti teknis &amp; perbaikan siap tempel:</strong> Setiap temuan disertai bukti HTTP/DNS/TCP dan tombol salin konfigurasi perbaikan.
                                    </span>
                                </li>
                                <li className="flex gap-3">
                                    <span className="material-symbols-outlined text-[18px] text-success mt-0.5" aria-hidden="true">check_circle</span>
                                    <span>
                                        <strong className="text-light-on-surface">Aman &amp; patuh hukum:</strong> Menolak IP privat/localhost/metadata, hanya GET/HEAD, rate limit 1 scan/menit, dan audit log permanen.
                                    </span>
                                </li>
                            </ul>
                        </div>

                        <div className="bg-light-surface-container-lowest border border-border-subtle rounded-sm p-6 flex flex-col gap-4">
                            <span className="font-label text-[12px] font-bold text-light-secondary uppercase tracking-wider">CARA PENGGUNAAN</span>
                            <h2 className="font-headline text-[22px] font-semibold text-light-on-surface">Empat langkah audit domain</h2>
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                                {stepsGuide.map((item) => (
                                    <div key={item.step} className="bg-light-surface-container-low border border-border-subtle rounded-sm p-4">
                                        <div className="font-mono text-[11px] font-semibold text-light-primary">LANGKAH {item.step}</div>
                                        <div className="mt-1 font-title text-[15px] font-semibold text-light-on-surface">{item.title}</div>
                                        <p className="mt-1 text-[13px] text-light-on-surface-variant">{item.desc}</p>
                                    </div>
                                ))}
                            </div>
                        </div>
                    </div>
                </section>
            </main>

            <footer className="border-t border-border-subtle bg-light-surface-container-lowest py-6">
                <div className="max-w-[1200px] mx-auto px-6 flex flex-wrap items-center justify-between gap-4 text-[12px] text-light-on-surface-variant">
                    <span className="font-mono">PosturGuard · Laravel for Go · Single Binary Audit Tool</span>
                    <span>Khusus domain milik sendiri · Tanpa payload ofensif</span>
                </div>
            </footer>
        </div>
    );
}
