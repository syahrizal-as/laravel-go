package scanner

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"app/models"
)

type PortSpec struct {
	Port        int
	Service     string
	Severity    string
	Remediation string
}

var DefaultPortSpecs = []PortSpec{
	{3306, "MySQL", models.SeverityCritical, "Tutup port 3306 dari akses publik (firewall/security group), hanya izinkan localhost atau IP internal."},
	{5432, "PostgreSQL", models.SeverityCritical, "Tutup port 5432 dari akses publik dan batasi pg_hba.conf ke jaringan internal/VPN."},
	{6379, "Redis", models.SeverityCritical, "Tutup port 6379 dari akses publik, ikat Redis ke 127.0.0.1, dan aktifkan requirepass/ACL."},
	{27017, "MongoDB", models.SeverityCritical, "Tutup port 27017 dari akses publik dan aktifkan autentikasi MongoDB."},
	{9200, "Elasticsearch", models.SeverityHigh, "Tutup port 9200 dari internet publik dan letakkan di belakang reverse proxy + autentikasi."},
	{21, "FTP", models.SeverityMedium, "Nonaktifkan FTP plaintext dan gunakan SFTP atau akses terenkripsi."},
	{3389, "RDP", models.SeverityMedium, "Batasi port 3389 (RDP) hanya melalui VPN atau bastion host."},
	{22, "SSH", models.SeverityLow, "Batasi akses SSH (port 22) ke IP tepercaya/VPN dan nonaktifkan password login."},
}

// CheckPorts melakukan TCP connect pasif singkat ke daftar port sensitif tanpa mengirim payload apa pun.
func CheckPorts(ctx context.Context, spec TargetSpec) LayerResult {
	res := LayerResult{
		Layer:  models.LayerPorts,
		Status: LayerStatusPass,
	}

	host := spec.PortHost
	if host == "" {
		host = spec.Domain
	}
	if host == "" {
		res.Status = LayerStatusUnknown
		res.Error = "host target kosong"
		return res
	}

	specs := spec.PortSpecs
	if len(specs) == 0 {
		specs = DefaultPortSpecs
	}

	cfg := spec.Config
	cfg.Timeout = 1500 * time.Millisecond
	dialer := NewSafeDialer(cfg)

	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		findings []FindingInput
	)

	for _, ps := range specs {
		wg.Add(1)
		go func(p PortSpec) {
			defer wg.Done()
			addr := net.JoinHostPort(host, fmt.Sprintf("%d", p.Port))
			conn, err := dialer.DialContext(ctx, "tcp", addr)
			if err != nil {
				return
			}
			_ = conn.Close()

			mu.Lock()
			findings = append(findings, FindingInput{
				Layer:       models.LayerPorts,
				Severity:    p.Severity,
				Title:       fmt.Sprintf("Port sensitif %d (%s) terbuka ke publik", p.Port, p.Service),
				Evidence:    fmt.Sprintf("TCP connect ke %s berhasil (tanpa payload)", addr),
				Remediation: p.Remediation,
			})
			mu.Unlock()
		}(ps)
	}
	wg.Wait()

	res.Findings = findings
	if len(res.Findings) > 0 {
		res.Status = LayerStatusFail
	}
	return res
}
