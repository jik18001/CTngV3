package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bits-and-blooms/bitset"
	def "github.com/jik18001/CTngV3/def"
	merkletree "github.com/txaty/go-merkletree"
)

/* =========================
   Types
   ========================= */

type dummyCertificate struct {
	SerialNumber int     `json:"serial_number"`
	CAID         string  `json:"ca_id"`     // fixed: "C1"
	LoggerID     string  `json:"logger_id"` // fixed: "L1"
	IssuedAt     string  `json:"issued_at"`
	Payload      string  `json:"payload"`
	PoI          def.PoI `json:"poi,omitempty"` // omitted in leaf bytes
	RN           int     `json:"rn,omitempty"`  // per-CA index (0..N-1)
}

type revocationRequest struct {
	Index uint `json:"index"`
}

type revocationResponse struct {
	Index             uint   `json:"index"`
	PreviouslyRevoked bool   `json:"previously_revoked"`
	RevokedCount      uint64 `json:"revoked_count"`
}

type thresholdSignaturePayload struct {
	Sign    string   `json:"sign"`
	Signers []string `json:"signers"`
}

type simplifiedMonitorServer struct {
	crypto   *def.GlobalCrypto
	settings *def.Settings

	crv     *bitset.BitSet // current snapshot
	prevCRV *bitset.BitSet // previous period snapshot (for DCRV)

	// Single-CA, single-logger world:
	certificates []dummyCertificate // all issued by C1, logged by L1

	// One STH (for L1) per period (since we have one logger)
	sth    def.STH
	sthSig def.ThresholdSig

	// One SRH (CA-wide) per period
	srh    def.SRH
	srhSig def.ThresholdSig

	period  int
	caID    def.CTngID // "C1"
	logger  def.CTngID // "L1"
	signers []def.CTngID
	mu      sync.RWMutex
}

/* =========================
   Construction
   ========================= */

func newSimplifiedMonitorServer(configPath, settingsPath string) (*simplifiedMonitorServer, error) {
	storedConfig := new(def.StoredCrypto)
	def.LoadData(storedConfig, configPath)

	settings := new(def.Settings)
	def.LoadData(settings, settingsPath)

	crypto, err := def.DecodeCrypto(storedConfig)
	if err != nil {
		return nil, fmt.Errorf("decode crypto: %w", err)
	}

	// Always one CA (C1) and one logger (L1)
	caID := def.CTngID("C1")
	if _, ok := crypto.DSS_private_map[caID]; !ok {
		return nil, errors.New("no CA signing key for C1 in crypto configuration")
	}
	logger := def.CTngID("L1")
	if _, ok := crypto.DSS_private_map[logger]; !ok {
		return nil, errors.New("no logger signing key for L1 in crypto configuration")
	}

	// Threshold signer set: pick first Threshold signers among monitors.
	monitorIDs := def.GetIDs('M', *settings)
	if len(monitorIDs) == 0 {
		return nil, errors.New("no monitor IDs available in settings")
	}
	sort.Sort(def.CTngIDs(monitorIDs))
	signers := make([]def.CTngID, 0, crypto.Threshold)
	for _, id := range monitorIDs {
		if _, ok := crypto.TSS_private_map[id]; ok {
			signers = append(signers, id)
		}
		if len(signers) == crypto.Threshold {
			break
		}
	}
	if len(signers) < crypto.Threshold {
		return nil, fmt.Errorf("insufficient monitor signing keys: need %d, have %d", crypto.Threshold, len(signers))
	}

	crv := bitset.New(uint(settings.CRV_size))
	prev := bitset.New(uint(settings.CRV_size)) // initial prev is empty set (all 0)

	certificates := generateDummyCertificatesSingleCA(settings) // RN per-CA

	s := &simplifiedMonitorServer{
		crypto:       crypto,
		settings:     settings,
		crv:          crv,
		prevCRV:      prev,
		certificates: certificates,
		period:       1,
		caID:         caID,
		logger:       logger,
		signers:      signers,
	}
	if err := s.recomputeArtifacts(); err != nil {
		return nil, err
	}
	return s, nil
}

/* =========================
   Data generation (single CA & logger)
   ========================= */

func generateDummyCertificatesSingleCA(settings *def.Settings) []dummyCertificate {
	// Use Certificate_per_logger as the number of certs per period (single logger).
	n := clamp(settings.Certificate_per_logger, 1, 10000)
	certs := make([]dummyCertificate, n)
	now := time.Now().UTC().Format(time.RFC3339)

	// RN is per-CA index: 0..n-1
	for i := 0; i < n; i++ {
		certs[i] = dummyCertificate{
			SerialNumber: i + 1,
			CAID:         "C1",
			LoggerID:     "L1",
			IssuedAt:     now,
			Payload:      fmt.Sprintf("dummy certificate %d for C1/L1", i+1),
			RN:           i,         // per-CA index
			PoI:          def.PoI{}, // zero; omitted in leaf bytes
		}
	}

	// Build a single Merkle tree over these certs with PoI omitted but RN included.
	blocks := make([]merkletree.DataBlock, n)
	for i := 0; i < n; i++ {
		shadow := certs[i]
		shadow.PoI = def.PoI{} // ensure omitted via omitempty
		payload, _ := json.Marshal(shadow)
		blocks[i] = &def.LeafBlock{Content: payload}
	}
	tree, _ := def.GenerateMerkleTree(blocks)
	for i := 0; i < n; i++ {
		proof, err := def.GeneratePOI(tree, blocks, i)
		if err != nil {
			return nil
		}
		certs[i].PoI = proof
	}
	return certs
}

/* =========================
   Helpers
   ========================= */

func clamp(value, min, max int) int {
	if value < min {
		return min
	}
	if value > max {
		return max
	}
	return value
}

func idsToStrings(ids []def.CTngID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return out
}

func makeThresholdSignaturePayload(sig def.ThresholdSig) thresholdSignaturePayload {
	payload := thresholdSignaturePayload{Signers: make([]string, len(sig.IDs))}
	if sig.Sign != nil {
		payload.Sign = sig.Sign.SerializeToHexStr()
	}
	for i, id := range sig.IDs {
		payload.Signers[i] = id.String()
	}
	return payload
}

// computeDeltaLocked returns (current XOR previous) as a fresh *bitset.BitSet.
// Caller must hold s.mu.
func (s *simplifiedMonitorServer) computeDeltaLocked() *bitset.BitSet {
	if s.prevCRV == nil {
		// should not happen, but be defensive
		return s.crv.Clone()
	}
	delta := s.crv.Clone()
	delta.InPlaceSymmetricDifference(s.prevCRV) // XOR
	return delta
}

/* =========================
   HTTP Handlers
   ========================= */

func (s *simplifiedMonitorServer) handleCertificates(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if len(s.certificates) == 0 {
		writeJSON(w, []dummyCertificate{})
		return
	}
	limit := len(s.certificates)
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		if parsed, err := strconv.Atoi(rawLimit); err == nil {
			limit = clamp(parsed, 1, len(s.certificates))
		}
	}
	writeJSON(w, s.certificates[:limit])
}

func (s *simplifiedMonitorServer) handleRevocation(w http.ResponseWriter, r *http.Request) {
	var req revocationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	maxIndex := uint(0)
	if s.settings.CRV_size > 0 {
		maxIndex = uint(s.settings.CRV_size - 1)
	}
	if req.Index > maxIndex {
		http.Error(w, fmt.Sprintf("index %d out of range (0-%d)", req.Index, maxIndex), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	previouslyRevoked := s.crv.Test(req.Index)
	s.crv.Set(req.Index)
	revokedCount := uint64(s.crv.Count())
	s.mu.Unlock()

	writeJSON(w, revocationResponse{
		Index:             req.Index,
		PreviouslyRevoked: previouslyRevoked,
		RevokedCount:      revokedCount,
	})
}

func (s *simplifiedMonitorServer) handleCRVSummary(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	summary := struct {
		Size          int    `json:"size"`
		RevokedCount  uint64 `json:"revoked_count"`
		LastUpdatedAt string `json:"last_updated_at"`
	}{
		Size:          s.settings.CRV_size,
		RevokedCount:  uint64(s.crv.Count()),
		LastUpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	s.mu.RUnlock()
	writeJSON(w, summary)
}

func (s *simplifiedMonitorServer) handleUpdate(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	resp := s.makeUpdatePayloadLocked()
	s.mu.RUnlock()
	writeJSON(w, resp)
}

// Accept any method; ordering ensures DCRV reflects (CRV_t XOR CRV_{t-1}) in the response.
func (s *simplifiedMonitorServer) handleAdvancePeriod(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	// 1) Advance (period++, recompute STH/SRH). SRH/response must still use prevCRV=CRV_{t-1}.
	if err := s.advancePeriodLocked(); err != nil {
		s.mu.Unlock()
		http.Error(w, fmt.Sprintf("advance period: %v", err), http.StatusInternalServerError)
		return
	}
	// 2) Build response while prevCRV points to CRV_{t-1} -> DCRV_t correct.
	resp := s.makeUpdatePayloadLocked()
	// 3) Roll baseline for next period: prevCRV := CRV_t.
	s.prevCRV = s.crv.Clone()
	s.mu.Unlock()

	writeJSON(w, resp)
}

/* =========================
   Artifact computation
   ========================= */

func (s *simplifiedMonitorServer) recomputeArtifacts() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recomputeArtifactsLocked()
}

func (s *simplifiedMonitorServer) advancePeriodLocked() error {
	s.period++
	return s.recomputeArtifactsLocked()
}

func (s *simplifiedMonitorServer) recomputeArtifactsLocked() error {
	// STH (single logger L1) over current certificate set;
	// leaves: RN included, PoI omitted.
	blocks := make([]merkletree.DataBlock, len(s.certificates))
	for i := range s.certificates {
		shadow := s.certificates[i]
		shadow.PoI = def.PoI{} // omit in JSON
		payload, err := json.Marshal(shadow)
		if err != nil {
			return fmt.Errorf("marshal certificate: %w", err)
		}
		blocks[i] = &def.LeafBlock{Content: payload}
	}
	if len(blocks) == 0 {
		return errors.New("no certificates available to build STH")
	}
	tree, err := def.GenerateMerkleTree(blocks)
	if err != nil {
		return fmt.Errorf("build merkle tree: %w", err)
	}
	root := def.GenerateRootHash(tree)
	sth := def.STH{
		LID:       s.logger.String(), // "L1"
		PeriodNum: s.period,
		Size:      len(s.certificates),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Head:      root,
		Signature: def.RSASig{},
	}
	sthPayload, err := json.Marshal(sth)
	if err != nil {
		return fmt.Errorf("marshal sth: %w", err)
	}
	sthSig, err := s.thresholdSignPayload(string(sthPayload))
	if err != nil {
		return err
	}

	// SRH (CA-wide)
	srh, srhPayload, err := s.buildSRH()
	if err != nil {
		return err
	}
	srhSig, err := s.thresholdSignPayload(srhPayload)
	if err != nil {
		return err
	}

	s.sth = sth
	s.sthSig = sthSig
	s.srh = srh
	s.srhSig = srhSig
	return nil
}

func (s *simplifiedMonitorServer) buildSRH() (def.SRH, string, error) {
	// Full CRV bytes & hash
	crvBytes, err := s.crv.MarshalBinary()
	if err != nil {
		return def.SRH{}, "", fmt.Errorf("marshal crv: %w", err)
	}

	// Delta (DCRV) = current XOR previous
	delta := s.computeDeltaLocked()
	deltaBytes, err := delta.MarshalBinary()
	if err != nil {
		return def.SRH{}, "", fmt.Errorf("marshal dcrv(delta): %w", err)
	}
	compressedDelta, err := def.CompressData(deltaBytes)
	if err != nil {
		return def.SRH{}, "", fmt.Errorf("compress dcrv(delta): %w", err)
	}

	srh := def.SRH{
		CAID:      s.caID.String(), // "C1"
		PeriodNum: s.period,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Signature: def.RSASig{},
	}

	// Head = H(CRV) || H(compress(DCRV))
	hcrv, err := def.GenerateSHA256(crvBytes)
	if err != nil {
		return def.SRH{}, "", fmt.Errorf("hash crv: %w", err)
	}
	hdcrv, err := def.GenerateSHA256(compressedDelta)
	if err != nil {
		return def.SRH{}, "", fmt.Errorf("hash compressed dcrv: %w", err)
	}
	srh.Head = append(hcrv, hdcrv...)

	payload, err := json.Marshal(srh)
	if err != nil {
		return def.SRH{}, "", fmt.Errorf("marshal srh: %w", err)
	}
	return srh, string(payload), nil
}

func (s *simplifiedMonitorServer) thresholdSignPayload(payload string) (def.ThresholdSig, error) {
	fragments := make([]def.SigFragment, 0, len(s.signers))
	for _, id := range s.signers {
		frag, err := s.crypto.ThresholdSign(payload, id)
		if err != nil {
			return def.ThresholdSig{}, fmt.Errorf("threshold sign payload with %s: %w", id, err)
		}
		fragments = append(fragments, frag)
	}
	sig, err := s.crypto.ThresholdAggregate(fragments)
	if err != nil {
		return def.ThresholdSig{}, fmt.Errorf("aggregate threshold signature: %w", err)
	}
	return sig, nil
}

/* =========================
   Shared response builder
   ========================= */

func (s *simplifiedMonitorServer) makeUpdatePayloadLocked() struct {
	Period                int                       `json:"period"`
	STH                   def.STH                   `json:"sth"`
	STHThresholdSignature thresholdSignaturePayload `json:"sth_threshold_signature"`
	SRH                   def.SRH                   `json:"srh"`
	SRHThresholdSignature thresholdSignaturePayload `json:"srh_threshold_signature"`
	DCRV                  def.DCRV                  `json:"dcrv"`

	// diagnostics
	DCRVBits      []uint `json:"dcrv_bits"`
	DCRVBinary    string `json:"dcrv_bin"`
	CRVBinary     string `json:"crv_bin"`
	PrevCRVBinary string `json:"prevcrv_bin"`
} {
	// DCRV = current XOR previous
	delta := s.computeDeltaLocked()

	// Human-readable dumps
	crvSize := s.settings.CRV_size
	dcrvBits := bitIndices(delta)
	dcrvBin := bitsetToBin(delta, crvSize)
	crvBin := bitsetToBin(s.crv, crvSize)
	prevBin := bitsetToBin(s.prevCRV, crvSize)

	return struct {
		Period                int                       `json:"period"`
		STH                   def.STH                   `json:"sth"`
		STHThresholdSignature thresholdSignaturePayload `json:"sth_threshold_signature"`
		SRH                   def.SRH                   `json:"srh"`
		SRHThresholdSignature thresholdSignaturePayload `json:"srh_threshold_signature"`
		DCRV                  def.DCRV                  `json:"dcrv"`
		DCRVBits              []uint                    `json:"dcrv_bits"`
		DCRVBinary            string                    `json:"dcrv_bin"`
		CRVBinary             string                    `json:"crv_bin"`
		PrevCRVBinary         string                    `json:"prevcrv_bin"`
	}{
		Period: s.period,
		STH:    s.sth,
		STHThresholdSignature: thresholdSignaturePayload{
			Sign:    s.sthSig.Sign.SerializeToHexStr(),
			Signers: idsToStrings(s.sthSig.IDs),
		},
		SRH: s.srh,
		SRHThresholdSignature: thresholdSignaturePayload{
			Sign:    s.srhSig.Sign.SerializeToHexStr(),
			Signers: idsToStrings(s.srhSig.IDs),
		},
		DCRV:          def.DCRV{BitVector: delta},
		DCRVBits:      dcrvBits,
		DCRVBinary:    dcrvBin,
		CRVBinary:     crvBin,
		PrevCRVBinary: prevBin,
	}
}

/* =========================
   HTTP utilities & main
   ========================= */

func writeJSON(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(data); err != nil {
		log.Printf("failed to write json response: %v", err)
	}
}

func main() {
	var (
		configPath   string
		settingsPath string
		listenAddr   string
	)
	flag.StringVar(&configPath, "config", "testconfig.json", "path to CTng crypto configuration JSON")
	flag.StringVar(&settingsPath, "settings", "testsettings.json", "path to CTng settings JSON")
	flag.StringVar(&listenAddr, "listen", ":8080", "address the HTTP server listens on")
	flag.Parse()

	server, err := newSimplifiedMonitorServer(configPath, settingsPath)
	if err != nil {
		log.Fatalf("failed to start simplified monitor server: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/update", server.handleUpdate)
	mux.HandleFunc("/certificates", server.handleCertificates)
	mux.HandleFunc("/crv", server.handleCRVSummary)
	mux.HandleFunc("/crv/revoke", server.handleRevocation)
	mux.HandleFunc("/advance", server.handleAdvancePeriod) // accept any method

	log.Printf("simplified CTng monitor listening on %s", listenAddr)
	if err := http.ListenAndServe(listenAddr, mux); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("http server error: %v", err)
	}
}

// enumerate set bits of a bitset
func bitIndices(bs *bitset.BitSet) []uint {
	out := []uint{}
	for i, ok := bs.NextSet(0); ok; i, ok = bs.NextSet(i + 1) {
		out = append(out, i)
	}
	return out
}

// render a bitset as a left-to-right binary string of length 'size'.
// Inserts '_' after each 8 bits for readability.
func bitsetToBin(bs *bitset.BitSet, size int) string {
	var b strings.Builder
	b.Grow(size + size/8)
	for i := 0; i < size; i++ {
		if bs.Test(uint(i)) {
			b.WriteByte('1')
		} else {
			b.WriteByte('0')
		}
		if (i+1)%8 == 0 && i+1 != size {
			b.WriteByte('_')
		}
	}
	return b.String()
}
