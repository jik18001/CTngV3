package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	// IMPORTANT: match the same lib used by def.ThresholdSig
	"github.com/herumi/bls-go-binary/bls"

	def "github.com/jik18001/CTngV3/def"
	merkletree "github.com/txaty/go-merkletree"
)

/*
   This test assumes your server from main.go is already running on :8080.
   It does NOT construct the server in-process.
*/

type updateResp struct {
	Period                int                       `json:"period"`
	STH                   def.STH                   `json:"sth"`
	STHThresholdSignature thresholdSignaturePayload `json:"sth_threshold_signature"`
	SRH                   def.SRH                   `json:"srh"`
	SRHThresholdSignature thresholdSignaturePayload `json:"srh_threshold_signature"`
	DCRV                  def.DCRV                  `json:"dcrv"`
}

// ----- helpers -----

func init() {
	// Ensure BLS is initialized for signature (de)serialization/verify.
	bls.Init(bls.BLS12_381)
}

func httpClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: (&net.Dialer{
				Timeout: 5 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
	}
}

func prettyJSON(v any) []byte {
	b, _ := json.MarshalIndent(v, "", "  ")
	return b
}

func writeFile(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Clean(name), data, 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

func mustLoadCrypto(t *testing.T, configPath string) *def.GlobalCrypto {
	t.Helper()
	stored := new(def.StoredCrypto)
	def.LoadData(stored, configPath)
	crypto, err := def.DecodeCrypto(stored)
	if err != nil {
		t.Fatalf("DecodeCrypto: %v", err)
	}
	return crypto
}

func parseThresholdFromPayload(t *testing.T, p thresholdSignaturePayload) def.ThresholdSig {
	t.Helper()
	var s bls.Sign
	if err := s.DeserializeHexStr(p.Sign); err != nil {
		t.Fatalf("DeserializeHexStr: %v", err)
	}
	ids := make([]def.CTngID, len(p.Signers))
	for i, id := range p.Signers {
		ids[i] = def.CTngID(id)
	}
	return def.ThresholdSig{
		Sign: &s,
		IDs:  ids,
	}
}

func getJSON[T any](t *testing.T, url string, out *T) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("new req %s: %v", url, err)
	}
	res, err := httpClient().Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s status %d body=%s", url, res.StatusCode, string(raw))
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("decode %s: %v\nbody=%s", url, err, string(raw))
	}
	return raw
}

func getRaw(t *testing.T, url string) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("new req %s: %v", url, err)
	}
	res, err := httpClient().Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s status %d body=%s", url, res.StatusCode, string(raw))
	}
	return raw
}

func postJSON[TReq any, TResp any](t *testing.T, url string, reqBody TReq, out *TResp) []byte {
	t.Helper()
	payload, _ := json.Marshal(reqBody)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("new POST %s: %v", url, err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := httpClient().Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("POST %s status %d body=%s", url, res.StatusCode, string(raw))
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("decode %s: %v\nbody=%s", url, err, string(raw))
	}
	return raw
}

// Build the exact leaf bytes the server used (PoI omitted, RN included).
func encodeLeafForSTH(cert dummyCertificate) []byte {
	shadow := cert
	shadow.PoI = def.PoI{} // ensure omitted by `omitempty`
	b, _ := json.Marshal(shadow)
	return b
}

// ----- tests -----

func Test_EndToEnd_Update_Certs_CRV_PoI_ThresholdSigs_Advance(t *testing.T) {
	// 0) /healthz (plain text)
	_ = getRaw(t, "http://localhost:8080/healthz")

	// 1) /certificates → dump
	var certs []dummyCertificate
	rawCerts := getJSON(t, "http://localhost:8080/certificates", &certs)
	writeFile(t, "output_certificates.txt", prettyJSON(json.RawMessage(rawCerts)))
	if len(certs) == 0 {
		t.Fatalf("server returned 0 certificates")
	}

	// 2) /update → dump + threshold signature verification
	var upd updateResp
	rawUpd := getJSON(t, "http://localhost:8080/update", &upd)
	writeFile(t, "output_update.txt", prettyJSON(json.RawMessage(rawUpd)))

	crypto := mustLoadCrypto(t, "testconfig.json")
	sthPayload, _ := json.Marshal(upd.STH)
	srhPayload, _ := json.Marshal(upd.SRH)

	sthSig := parseThresholdFromPayload(t, upd.STHThresholdSignature)
	if ok := sthSig.Verify(string(sthPayload), &crypto.TSS_public_map); !ok {
		t.Fatalf("STH threshold signature verify FAILED")
	}

	srhSig := parseThresholdFromPayload(t, upd.SRHThresholdSignature)
	if ok := srhSig.Verify(string(srhPayload), &crypto.TSS_public_map); !ok {
		t.Fatalf("SRH threshold signature verify FAILED")
	}

	// 3) PoI verification for every certificate against STH.Head
	poiFail := 0
	for i, c := range certs {
		leaf := encodeLeafForSTH(c)

		// Preferred: Verify with STH struct
		ok1, err1 := def.VerifyPOI(upd.STH, c.PoI, leaf)
		if !ok1 {
			// Fallback: verify directly with root hash
			ok2, err2 := def.VerifyPOI2(upd.STH.Head, c.PoI.Proof, leaf)
			if !ok2 {
				poiFail++
				t.Logf("PoI verify FAILED cert[%d] RN=%d: STH err=%v; direct err=%v",
					i, c.RN, err1, err2)
			}
		}
	}
	if poiFail > 0 {
		t.Fatalf("PoI verification failed for %d/%d certificates", poiFail, len(certs))
	}

	// 4) /crv summary → dump
	var crvSummary struct {
		Size          int    `json:"size"`
		RevokedCount  uint64 `json:"revoked_count"`
		LastUpdatedAt string `json:"last_updated_at"`
	}
	rawCRV := getJSON(t, "http://localhost:8080/crv", &crvSummary)
	writeFile(t, "output_crv.txt", prettyJSON(json.RawMessage(rawCRV)))

	// 5) /crv/revoke → dump the response
	type revokeReq struct {
		Index uint `json:"index"`
	}
	var revokeResp struct {
		Index             uint   `json:"index"`
		PreviouslyRevoked bool   `json:"previously_revoked"`
		RevokedCount      uint64 `json:"revoked_count"`
	}
	rawRevoke := postJSON(t, "http://localhost:8080/crv/revoke", revokeReq{Index: 5}, &revokeResp)
	writeFile(t, "output_crv_revoke.txt", prettyJSON(json.RawMessage(rawRevoke)))

	// 6) POST /advance → period++ and updated artifacts (dump)
	//    Body is empty object to keep JSON content-type.
	var advResp updateResp
	rawAdv := postJSON(t, "http://localhost:8080/advance", struct{}{}, &advResp)
	writeFile(t, "output_advance.txt", prettyJSON(json.RawMessage(rawAdv)))

	if advResp.Period != upd.Period+1 {
		t.Fatalf("advance period mismatch: got %d, want %d", advResp.Period, upd.Period+1)
	}

	// Re-check STH threshold signature after advance.
	advSTHPayload, _ := json.Marshal(advResp.STH)
	advSTHSig := parseThresholdFromPayload(t, advResp.STHThresholdSignature)
	if ok := advSTHSig.Verify(string(advSTHPayload), &crypto.TSS_public_map); !ok {
		t.Fatalf("STH threshold signature verify FAILED after advance")
	}

	// Re-check SRH threshold signature after advance.
	advSRHPayload, _ := json.Marshal(advResp.SRH)
	advSRHSig := parseThresholdFromPayload(t, advResp.SRHThresholdSignature)
	if ok := advSRHSig.Verify(string(advSRHPayload), &crypto.TSS_public_map); !ok {
		t.Fatalf("SRH threshold signature verify FAILED after advance")
	}
}

// Optional micro-benchmark for PoI verification cost (off by default)
func Benchmark_VerifyPOIs(b *testing.B) {
	// warm up: fetch once
	var certs []dummyCertificate
	getJSON_bench(b, "http://localhost:8080/certificates", &certs)
	var upd updateResp
	getJSON_bench(b, "http://localhost:8080/update", &upd)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, c := range certs {
			leaf := encodeLeafForSTH(c)
			ok, _ := def.VerifyPOI(upd.STH, c.PoI, leaf)
			if !ok {
				def.VerifyPOI2(upd.STH.Head, c.PoI.Proof, leaf)
			}
		}
	}
}

// getJSON variant for benchmarks (no t.Helper)
func getJSON_bench(b *testing.B, url string, out any) []byte {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		b.Fatalf("new req %s: %v", url, err)
	}
	res, err := httpClient().Do(req)
	if err != nil {
		b.Fatalf("GET %s: %v", url, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		b.Fatalf("GET %s status %d body=%s", url, res.StatusCode, string(raw))
	}
	if err := json.Unmarshal(raw, out); err != nil {
		b.Fatalf("decode %s: %v\nbody=%s", url, err, string(raw))
	}
	return raw
}

// Compile-time guard to ensure the proof type matches what VerifyPOI2 expects.
var _ = func() any {
	var p def.PoI
	var _ *merkletree.Proof = p.Proof
	return nil
}()

// Quick printf helper if you ever need to debug locally.
func dbg(format string, a ...any) {
	fmt.Printf(format+"\n", a...)
}
