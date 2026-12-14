package dagverify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func makeTestCAAndLeafWithWindows(
	t *testing.T,
	commonName string,
	leafNotBefore time.Time,
	leafNotAfter time.Time,
) (caB64, validOrCustomLeafB64 string, caKey *ecdsa.PrivateKey, caCert *x509.Certificate) {
	t.Helper()
	var err error
	caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey CA: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-72 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}
	caCert, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate CA: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	leafB64 := signLeafB64(t, caKey, caCert, leafNotBefore, leafNotAfter)
	return base64.StdEncoding.EncodeToString(caPEM), leafB64, caKey, caCert
}

func signLeafB64(
	t *testing.T,
	caKey *ecdsa.PrivateKey,
	caCert *x509.Certificate,
	notBefore time.Time,
	notAfter time.Time,
) string {
	t.Helper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey leaf: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "ark-control-plane"},
		DNSNames:     []string{"ark-control-plane.ark-system.svc.cluster.local"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate leaf: %v", err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	return base64.StdEncoding.EncodeToString(leafPEM)
}

func TestBringupAcceptsLeafRenewalWithExpiredHistoricalSecret(t *testing.T) {
	now := time.Now()
	caB64, renewedLeafB64, caKey, caCert := makeTestCAAndLeafWithWindows(
		t,
		"ark-internal-ca-renewal-test",
		now.Add(-1*time.Hour),
		now.Add(48*time.Hour),
	)
	expiredLeafB64 := signLeafB64(
		t,
		caKey,
		caCert,
		now.Add(-72*time.Hour),
		now.Add(-24*time.Hour),
	)

	snaps := buildFullConvergedSnapshots(caB64, renewedLeafB64, expiredLeafB64, true, "127.0.0.1:8443")
	raw, err := json.Marshal(snaps)
	if err != nil {
		t.Fatalf("marshal snapshots: %v", err)
	}
	obs, err := BuildBringupTraceFromFluxJSON(raw)
	if err != nil {
		t.Fatalf("expected leaf renewal with expired historical ark-control-plane-tls secret to pass, got: %v", err)
	}
	if len(obs) == 0 {
		t.Fatal("expected non-empty observations for renewed leaf")
	}

	noSecretSnaps := buildFullConvergedSnapshots(caB64, renewedLeafB64, "", false, "127.0.0.1:8443")
	rawNoSecret, _ := json.Marshal(noSecretSnaps)
	if _, err := BuildBringupTraceFromFluxJSON(rawNoSecret); err != nil {
		t.Fatalf("expected valid tlsProbe without historical ark-control-plane-tls secret to pass, got: %v", err)
	}

	expiredProbeSnaps := buildFullConvergedSnapshots(caB64, expiredLeafB64, expiredLeafB64, true, "127.0.0.1:8443")
	rawExpiredProbe, _ := json.Marshal(expiredProbeSnaps)
	if _, err := BuildBringupTraceFromFluxJSON(rawExpiredProbe); err == nil {
		t.Fatal("expected expired live tlsProbe.presentedLeafCrt to fail")
	}

	earlyBadProbeSnaps := buildFullConvergedSnapshots(caB64, renewedLeafB64, "", false, "127.0.0.1:8443")
	earlyBadProbeSnaps[0].TLSProbe = &TLSProbeObs{
		Endpoint:         "ark-control-plane.ark-system.svc.cluster.local:8443",
		ProbeTarget:      "127.0.0.1:8443",
		ServerName:       "ark-control-plane.ark-system.svc.cluster.local",
		PresentedLeafCrt: expiredLeafB64,
	}
	rawEarlyBad, _ := json.Marshal(earlyBadProbeSnaps)
	if _, err := BuildBringupTraceFromFluxJSON(rawEarlyBad); err == nil {
		t.Fatal("expected invalid early tlsProbe.presentedLeafCrt to fail")
	}
}

func TestBringupAcceptsCARotationWithOldBootstrapSecret(t *testing.T) {
	now := time.Now()
	_, oldBootstrapLeafB64, _, _ := makeTestCAAndLeafWithWindows(
		t,
		"ark-old-bootstrap-ca",
		now.Add(-1*time.Hour),
		now.Add(48*time.Hour),
	)
	newCAB64, newLeafB64, _, _ := makeTestCAAndLeafWithWindows(
		t,
		"ark-rotated-ca",
		now.Add(-1*time.Hour),
		now.Add(48*time.Hour),
	)

	snaps := buildFullConvergedSnapshots(newCAB64, newLeafB64, oldBootstrapLeafB64, true, "127.0.0.1:8443")
	raw, err := json.Marshal(snaps)
	if err != nil {
		t.Fatalf("marshal snapshots: %v", err)
	}
	obs, err := BuildBringupTraceFromFluxJSON(raw)
	if err != nil {
		t.Fatalf("expected CA rotation with old bootstrap secret to pass when live leaf matches current ca.crt, got: %v", err)
	}
	if len(obs) == 0 {
		t.Fatal("expected non-empty observations for rotated CA")
	}

	mismatchSnaps := buildFullConvergedSnapshots(newCAB64, oldBootstrapLeafB64, oldBootstrapLeafB64, true, "127.0.0.1:8443")
	rawMismatch, _ := json.Marshal(mismatchSnaps)
	if _, err := BuildBringupTraceFromFluxJSON(rawMismatch); err == nil {
		t.Fatal("expected live tlsProbe serving old-CA leaf while flux trusts rotated CA to fail")
	}
}
