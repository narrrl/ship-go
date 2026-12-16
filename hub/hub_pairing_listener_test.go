package hub

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/enbility/ship-go/api"
	"github.com/enbility/ship-go/cert"
	"github.com/enbility/ship-go/mocks"
	"github.com/enbility/ship-go/pairing"
)

// pairingEventReader is a hub reader that records the pairing callbacks of
// the hub.
type pairingEventReader struct {
	*mocks.HubReaderInterface

	mux     sync.Mutex
	trusted []api.ServiceIdentity
	failed  []error
}

func (r *pairingEventReader) ServiceAutoTrusted(identity api.ServiceIdentity) {
	r.mux.Lock()
	defer r.mux.Unlock()
	r.trusted = append(r.trusted, identity)
}

func (r *pairingEventReader) ServiceAutoTrustFailed(_ api.ServiceIdentity, reason error) {
	r.mux.Lock()
	defer r.mux.Unlock()
	r.failed = append(r.failed, reason)
}

func (r *pairingEventReader) ServiceAutoTrustRemoved(api.ServiceIdentity, string) {}

func (r *pairingEventReader) trustedShipIDs() []string {
	r.mux.Lock()
	defer r.mux.Unlock()
	ids := make([]string, 0, len(r.trusted))
	for _, identity := range r.trusted {
		ids = append(ids, identity.ShipID)
	}
	return ids
}

func (r *pairingEventReader) failures() []error {
	r.mux.Lock()
	defer r.mux.Unlock()
	return append([]error(nil), r.failed...)
}

// listenerHub is a started hub in listener mode with a real pairing service,
// listener and ring buffer, whose mDNS browse callback the test drives.
type listenerHub struct {
	hub     *Hub
	reader  *pairingEventReader
	secret  api.PairingSecret
	history *TestRingBufferPersistence

	mux      sync.Mutex
	callback func(*api.ShipPairingTXT) bool
}

func newListenerHub(t *testing.T) *listenerHub {
	t.Helper()

	hubReader := mocks.NewHubReaderInterface(t)
	hubReader.EXPECT().ServicePairingDetailUpdate(mock.Anything, mock.Anything).Return().Maybe()
	hubReader.EXPECT().ServiceUpdated(mock.Anything).Return().Maybe()
	reader := &pairingEventReader{HubReaderInterface: hubReader}

	mdns := mocks.NewMdnsInterface(t)
	mdns.EXPECT().Start(mock.Anything, mock.Anything).Return(nil).Maybe()
	mdns.EXPECT().Shutdown().Return().Maybe()
	mdns.EXPECT().SetAutoAccept(mock.Anything).Return().Maybe()
	mdns.EXPECT().AnnounceMdnsEntry().Return(nil).Maybe()
	mdns.EXPECT().RequestMdnsEntries().Return().Maybe()

	lh := &listenerHub{
		reader:  reader,
		secret:  api.PairingSecret([]byte("0123456789abcdef")),
		history: NewTestRingBufferPersistence(),
	}

	mdnsPairing := mocks.NewMdnsPairingInterface(t)
	mdnsPairing.EXPECT().RequestPairingEntries().Return(map[string]*api.ShipPairingTXT{}, nil).Maybe()
	mdnsPairing.EXPECT().SearchPairingServices(mock.Anything).RunAndReturn(func(cb func(*api.ShipPairingTXT) bool) error {
		lh.mux.Lock()
		lh.callback = cb
		lh.mux.Unlock()
		return nil
	}).Maybe()

	certificate, err := cert.CreateCertificate("unit", "org", "DE", "devA")
	require.NoError(t, err)
	localService, err := api.NewServiceDetails("2222222222222222222222222222222222222222", "", "devA-ship-id")
	require.NoError(t, err)

	h, err := NewHub(reader, &CompositeMdnsMock{MdnsInterface: mdns, MdnsPairingInterface: mdnsPairing},
		0, certificate, localService, api.NewPairingConfig(api.PairingModeListener, lh.secret), lh.history)
	require.NoError(t, err)
	require.NoError(t, h.Start())
	t.Cleanup(h.Shutdown)
	lh.hub = h

	return lh
}

// request is a valid addCu-request for the hub from the devZ with this SHIP
// ID and certificate fingerprint.
func (lh *listenerHub) request(t *testing.T, trustID, trustPar string) *api.ShipPairingTXT {
	t.Helper()

	fingerprint, err := lh.hub.GetLocalCertificateFingerprint()
	require.NoError(t, err)

	crypto := pairing.NewHMACCalculator()
	nonce, err := crypto.GenerateNonce()
	require.NoError(t, err)

	txt := &api.ShipPairingTXT{
		TxtVers:    "1",
		ParType:    api.ParTypeFPSHA256,
		ForId:      lh.hub.localService.ShipID(),
		ForPar:     fingerprint,
		TrustId:    trustID,
		TrustPar:   trustPar,
		TrustCurve: api.CurveSecp256r1,
		Type:       api.CommandTypeAddCU,
		TrustNonce: strings.ToUpper(hex.EncodeToString(nonce)),
		Alg:        api.AlgorithmHMACSHA256,
	}
	digest, err := crypto.CalculateDigest(lh.secret, api.HMACParams{Algorithm: txt.Alg, Nonce: nonce, TxtRecord: txt})
	require.NoError(t, err)
	txt.Digest = strings.ToUpper(hex.EncodeToString(digest))

	return txt
}

// deliver hands a TXT record to the browse callback of the listener, as
// mDNS does when it sees the service instance, and reports whether the
// listener has a browse callback at all.
func (lh *listenerHub) deliver(txt *api.ShipPairingTXT) bool {
	lh.mux.Lock()
	cb := lh.callback
	lh.mux.Unlock()
	if cb == nil {
		return false
	}
	cb(txt)
	return true
}

func (lh *listenerHub) listening() bool {
	lh.hub.muxPairingListener.Lock()
	defer lh.hub.muxPairingListener.Unlock()
	return lh.hub.activePairingListener != nil && lh.hub.activePairingListener.GetListenerStatus().Active
}

func (lh *listenerHub) recordedDigests() []string {
	entries, _, _ := lh.history.LoadRingBuffer()
	digests := []string{}
	for _, entry := range entries {
		if entry.Digest != "" {
			digests = append(digests, entry.Digest)
		}
	}
	return digests
}

func fingerprintOf(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// A valid request the hub does not turn into trust must not be consumed: the
// listener keeps processing addCu-requests and the next valid request of
// another devZ is accepted. Pairing spec 4.2 devA step 2 (a request that was
// not accepted is ignored, processing goes on) and 9 step 4 (the digest is
// stored only for an accepted request).
//
// The hub refuses the first request here because its SHIP ID belongs to a
// node the hub already trusts with another certificate, as after an
// application restored the earlier devZ by its SKI alone and a new devZ uses
// the same SHIP ID.
func TestPairingListener_RefusedRequestDoesNotStopTheListener(t *testing.T) {
	lh := newListenerHub(t)
	require.Eventually(t, lh.listening, time.Second, 10*time.Millisecond)

	// the earlier devZ, trusted classically and known with its certificate
	earlier, err := api.NewServiceDetails("1111111111111111111111111111111111111111", fingerprintOf("earlier"), "devZ-ship-id")
	require.NoError(t, err)
	earlier.SetTrusted(true)
	_, err = lh.hub.mergeOrAddService(earlier)
	require.NoError(t, err)

	// a new devZ with the same SHIP ID and a certificate of its own
	require.True(t, lh.deliver(lh.request(t, "devZ-ship-id", fingerprintOf("same id, new certificate"))))

	assert.Empty(t, lh.reader.trustedShipIDs(), "the hub trusted a request that conflicts with a trusted node")
	if assert.Len(t, lh.reader.failures(), 1, "a refused request is reported to the application") {
		assert.ErrorIs(t, lh.reader.failures()[0], api.ErrPairingIdentityConflict)
	}
	assert.Empty(t, lh.recordedDigests(), "a refused request must not take a place in the ring buffer")
	assert.True(t, lh.listening(), "the listener stopped after a request it did not accept")

	// the next devZ pairs
	next := lh.request(t, "other-devZ-ship-id", fingerprintOf("other devZ"))
	require.True(t, lh.deliver(next))
	assert.Equal(t, []string{"other-devZ-ship-id"}, lh.reader.trustedShipIDs())
	assert.Equal(t, []string{next.Digest}, lh.recordedDigests())
	assert.False(t, lh.listening(), "processing of addCu-requests goes off after an accepted request (4.3)")
}

// A request the hub defers because the trusted addCu device is still in its
// 15 minute replacement window (4.3 1.a) must not be consumed either: once the
// window ends, the same request is evaluated again and accepted, instead of
// being rejected as a replay of itself.
func TestPairingListener_DeferredRequestIsAcceptedAfterTheReplacementWindow(t *testing.T) {
	lh := newListenerHub(t)
	require.Eventually(t, lh.listening, time.Second, 10*time.Millisecond)
	lh.hub.addCuReplacementTracker = NewAddCuReplacementTrackerWithTimeout(200 * time.Millisecond)

	// devZ1 paired earlier and is offline: its replacement window runs
	devZ1, err := api.NewServiceDetails("", fingerprintOf("devZ1"), "devZ1-ship-id")
	require.NoError(t, err)
	devZ1.SetTrusted(true)
	devZ1.SetPairingType(api.PairingTypeAddCu)
	_, err = lh.hub.mergeOrAddService(devZ1)
	require.NoError(t, err)
	lh.hub.addCuReplacementTracker.StartTimer("devZ1-ship-id", lh.hub.handleAddCuReplacementTimeout)

	request := lh.request(t, "devZ2-ship-id", fingerprintOf("devZ2"))
	require.True(t, lh.deliver(request))
	assert.Empty(t, lh.reader.trustedShipIDs(), "devZ2 replaced devZ1 inside the replacement window")
	assert.Empty(t, lh.recordedDigests(), "a deferred request must not take a place in the ring buffer")

	// the window ends: the listener is reactivated and evaluates the live
	// records again, the request among them
	require.Eventually(t, lh.listening, 2*time.Second, 10*time.Millisecond)
	require.True(t, lh.deliver(request))

	assert.Equal(t, []string{"devZ2-ship-id"}, lh.reader.trustedShipIDs())
	assert.Equal(t, []string{request.Digest}, lh.recordedDigests())
}
