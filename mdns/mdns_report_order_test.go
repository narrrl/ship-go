package mdns

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/enbility/ship-go/api"
	"github.com/stretchr/testify/assert"
)

// orderRecorder keeps the size of every report in the order the reports end.
// A report of one entry waits for the report of two (or 200ms), which is the
// order in which goroutines started for the two might run.
type orderRecorder struct {
	mux     sync.Mutex
	sizes   []int
	second  chan struct{}
	secondO sync.Once
}

func (r *orderRecorder) ReportMdnsEntries(entries map[string]*api.MdnsEntry, newEntries bool) {
	if len(entries) == 1 {
		select {
		case <-r.second:
		case <-time.After(200 * time.Millisecond):
		}
	} else {
		r.secondO.Do(func() { close(r.second) })
	}
	r.mux.Lock()
	r.sizes = append(r.sizes, len(entries))
	r.mux.Unlock()
}

func (r *orderRecorder) last(n int) (int, bool) {
	r.mux.Lock()
	defer r.mux.Unlock()
	if len(r.sizes) < n {
		return 0, false
	}
	return r.sizes[len(r.sizes)-1], true
}

// The hub cancels the connection to a device that a report leaves out. A
// report that overtakes a newer one must not leave out a device the newer one
// already had: the last report the hub gets holds every device seen.
func TestTheLastReportHoldsEveryEntry(t *testing.T) {
	m := NewMDNS("ownski", "brand", "model", "EnergyManagementSystem", "1",
		[]api.DeviceCategoryType{api.DeviceCategoryTypeEnergyManagementSystem},
		"shipid", "serviceName", 4729, nil, MdnsProviderSelectionAll)
	r := &orderRecorder{second: make(chan struct{})}
	m.setReportInterface(r)

	entry := func(ski string) map[string]string {
		return map[string]string{"txtvers": "1", "id": "id-" + ski, "path": "/ship/", "ski": ski, "register": "false"}
	}
	addresses := []net.IP{net.ParseIP("10.0.0.1")}
	m.processShipMdnsEntry(entry("aaaa"), "first", "host", addresses, 4711, false)
	m.processShipMdnsEntry(entry("bbbb"), "second", "host", addresses, 4712, false)

	assert.Eventually(t, func() bool {
		size, ok := r.last(2)
		return ok && size == 2
	}, 2*time.Second, 10*time.Millisecond, "the last report the hub got left out a device")
}
