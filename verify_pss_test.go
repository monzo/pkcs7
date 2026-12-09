package pkcs7

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestVerifyRSASSAPSS(t *testing.T) {
	tests := []struct {
		name       string
		digestOID  asn1.ObjectIdentifier
		hash       crypto.Hash
		mgfHashOID asn1.ObjectIdentifier
		saltLength int
		wantErr    string
	}{
		{name: "sha256", digestOID: OIDDigestAlgorithmSHA256, hash: crypto.SHA256, mgfHashOID: OIDDigestAlgorithmSHA256, saltLength: 32},
		{name: "sha384", digestOID: OIDDigestAlgorithmSHA384, hash: crypto.SHA384, mgfHashOID: OIDDigestAlgorithmSHA384, saltLength: 48},
		{name: "sha512", digestOID: OIDDigestAlgorithmSHA512, hash: crypto.SHA512, mgfHashOID: OIDDigestAlgorithmSHA512, saltLength: 64},
		{name: "salt_length_not_hash_size", digestOID: OIDDigestAlgorithmSHA512, hash: crypto.SHA512, mgfHashOID: OIDDigestAlgorithmSHA512, saltLength: 32, wantErr: "unsupported RSASSA-PSS salt length"},
		{name: "mgf_hash_differs_from_digest", digestOID: OIDDigestAlgorithmSHA512, hash: crypto.SHA512, mgfHashOID: OIDDigestAlgorithmSHA256, saltLength: 64, wantErr: "unsupported RSASSA-PSS parameters"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p7, key := signedDataWithRSASigner(t, tt.digestOID)
			signer := &p7.Signers[0]
			signer.DigestEncryptionAlgorithm = pssAlgorithmIdentifier(t, tt.digestOID, tt.mgfHashOID, tt.saltLength)
			signer.EncryptedDigest = signPSS(t, key, tt.hash, tt.saltLength, signer.AuthenticatedAttributes)

			err := p7.Verify()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Verify() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Verify() error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestVerifyRSASSAPSS_TamperedSignature(t *testing.T) {
	p7, key := signedDataWithRSASigner(t, OIDDigestAlgorithmSHA512)
	signer := &p7.Signers[0]
	signer.DigestEncryptionAlgorithm = pssAlgorithmIdentifier(t, OIDDigestAlgorithmSHA512, OIDDigestAlgorithmSHA512, 64)
	signer.EncryptedDigest = signPSS(t, key, crypto.SHA512, 64, signer.AuthenticatedAttributes)
	signer.EncryptedDigest[0] ^= 0xFF

	if err := p7.Verify(); err == nil {
		t.Fatal("Verify() succeeded with a tampered signature")
	}
}

func TestVerifyRSASSAPSS_MissingParameters(t *testing.T) {
	p7, key := signedDataWithRSASigner(t, OIDDigestAlgorithmSHA512)
	signer := &p7.Signers[0]
	signer.DigestEncryptionAlgorithm = pkix.AlgorithmIdentifier{Algorithm: OIDEncryptionAlgorithmRSASSAPSS}
	signer.EncryptedDigest = signPSS(t, key, crypto.SHA512, 64, signer.AuthenticatedAttributes)

	err := p7.Verify()
	if err == nil || !strings.Contains(err.Error(), "invalid RSASSA-PSS parameters") {
		t.Fatalf("Verify() error = %v, want invalid RSASSA-PSS parameters", err)
	}
}

// signedDataWithRSASigner returns parsed SignedData with one RSA signer, so a test can swap its signature for a PSS one.
func signedDataWithRSASigner(t *testing.T, digestOID asn1.ObjectIdentifier) (*PKCS7, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "PKCS7 PSS Test Signer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}

	sd, err := NewSignedData([]byte("signed content"))
	if err != nil {
		t.Fatal(err)
	}
	sd.SetDigestAlgorithm(digestOID)
	if err := sd.AddSigner(cert, key, SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	der, err := sd.Finish()
	if err != nil {
		t.Fatal(err)
	}
	p7, err := Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	return p7, key
}

func pssAlgorithmIdentifier(t *testing.T, digestOID, mgfHashOID asn1.ObjectIdentifier, saltLength int) pkix.AlgorithmIdentifier {
	t.Helper()
	mgfHash, err := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: mgfHashOID, Parameters: asn1.NullRawValue})
	if err != nil {
		t.Fatal(err)
	}
	params, err := asn1.Marshal(pssParameters{
		Hash:         pkix.AlgorithmIdentifier{Algorithm: digestOID, Parameters: asn1.NullRawValue},
		MGF:          pkix.AlgorithmIdentifier{Algorithm: OIDMaskGenerationFunctionMGF1, Parameters: asn1.RawValue{FullBytes: mgfHash}},
		SaltLength:   saltLength,
		TrailerField: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	return pkix.AlgorithmIdentifier{Algorithm: OIDEncryptionAlgorithmRSASSAPSS, Parameters: asn1.RawValue{FullBytes: params}}
}

func signPSS(t *testing.T, key *rsa.PrivateKey, hash crypto.Hash, saltLength int, attributes []attribute) []byte {
	t.Helper()
	signedAttributes, err := marshalAttributes(attributes)
	if err != nil {
		t.Fatal(err)
	}
	h := hash.New()
	h.Write(signedAttributes)
	signature, err := rsa.SignPSS(rand.Reader, key, hash, h.Sum(nil), &rsa.PSSOptions{SaltLength: saltLength})
	if err != nil {
		t.Fatal(err)
	}
	return signature
}
