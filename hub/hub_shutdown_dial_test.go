package hub

import (
	"net"
	"testing"
	"time"

	"github.com/enbility/ship-go/api"
	"github.com/enbility/ship-go/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// peerEntry is the mDNS entry of the scripted peer, reachable at several addresses
func peerEntry(tool *testTool) *api.MdnsEntry {
	return &api.MdnsEntry{
		Ski:       tool.ski,
		Path:      "/ship/",
		Port:      tool.port,
		Addresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("127.0.0.1"), net.ParseIP("127.0.0.1")},
	}
}

func (l *dcEventLog) count(kind dcEventKind) int {
	l.mux.Lock()
	defer l.mux.Unlock()
	n := 0
	for _, e := range l.events {
		if e.kind == kind {
			n++
		}
	}
	return n
}

// An attempt that is under way when the hub shuts down is ended, and the other
// addresses of the peer are not tried: the peer would be left with a connection
// to a hub that is gone.
func TestShutdown_EndsAnAttemptUnderWay(t *testing.T) {
	higher, lower := certsBySkiOrder(t)
	log := newDcEventLog()
	tool := newTestTool(t, log, lower, policyPassive)
	dut := newDUT(t, higher)
	service := dut.trust(t, tool.ski)

	release := tool.holdInbound()
	defer release()

	done := make(chan bool, 1)
	go func() { done <- dut.initateConnection(service, peerEntry(tool)) }()
	log.waitFor(t, evATLSDone, 5*time.Second)

	dut.Shutdown()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("the attempt goes on after the shutdown\n%s", log.dump())
	}
	release()
	log.settle(200 * time.Millisecond)

	assert.Equal(t, 1, log.count(evAAccepted), log.dump())
	assert.False(t, log.has(evACmiRx), log.dump())
	assert.Zero(t, dut.connectionCount())
}

// A hub that was shut down dials nobody, and does again once it is started.
func TestShutdown_NoNewAttemptUntilStarted(t *testing.T) {
	higher, lower := certsBySkiOrder(t)
	log := newDcEventLog()
	tool := newTestTool(t, log, lower, policyPassive)
	dut := newDUT(t, higher)
	service := dut.trust(t, tool.ski)

	dut.Shutdown()
	dut.initateConnection(service, peerEntry(tool))
	log.settle(200 * time.Millisecond)
	assert.Zero(t, log.count(evAAccepted), log.dump())

	require.NoError(t, dut.Start())
	dut.initateConnection(service, peerEntry(tool))
	log.waitFor(t, evACmiRx, 5*time.Second)
	assert.Equal(t, 1, dut.connectionCount())
}

// A connection that is made while the hub shuts down is closed, not registered.
func TestShutdown_ClosesAConnectionMadeTooLate(t *testing.T) {
	higher, lower := certsBySkiOrder(t)
	dut := newDUT(t, higher)
	dut.Shutdown()

	connection := mocks.NewShipConnectionInterface(t)
	connection.EXPECT().RemoteSKI().Return(skiOfCertificate(t, lower))
	connection.EXPECT().CloseConnection(false, 0, "hub shutdown").Once()

	dut.registerConnection(connection)
	assert.Zero(t, dut.connectionCount())
}
