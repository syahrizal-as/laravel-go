package scanner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
)

const VerificationPrefix = "laravel-go-security-verify="

func GenerateVerificationToken() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func ExpectedTXTRecord(token string) string {
	return VerificationPrefix + token
}

func VerifyOwnership(ctx context.Context, resolver Resolver, domain, token string) (bool, string, error) {
	if resolver == nil {
		resolver = NewDefaultResolver()
	}
	expected := ExpectedTXTRecord(token)
	records, err := resolver.LookupTXT(ctx, domain)
	if err != nil {
		return false, fmt.Sprintf("gagal membaca TXT record untuk %s: %v", domain, err), err
	}
	for _, rec := range records {
		if strings.TrimSpace(rec) == expected {
			return true, fmt.Sprintf("TXT record %s ditemukan", expected), nil
		}
	}
	return false, fmt.Sprintf("TXT record %q belum ditemukan pada %s", expected, domain), nil
}
