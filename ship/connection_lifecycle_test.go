package ship

import (
	"errors"
	"testing"
	"time"

	"github.com/enbility/ship-go/mocks"
	"github.com/enbility/ship-go/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/suite"
)

func TestConnectionLifecycleSuite(t *testing.T) {
	suite.Run(t, new(ConnectionLifecycleSuite))
}

type ConnectionLifecycleSuite struct {
	ConnectionSuite
}

func (s *ConnectionLifecycleSuite) TestRun() {
	s.sut.Run()
	state, err := s.sut.ShipHandshakeState()
	assert.Nil(s.T(), err)
	assert.Equal(s.T(), model.CmiStateServerWait, state)
}

func (s *ConnectionLifecycleSuite) TestShipHandshakeState() {
	state, err := s.sut.ShipHandshakeState()
	assert.Nil(s.T(), err)
	assert.Equal(s.T(), model.CmiStateInitStart, state)
}

func (s *ConnectionLifecycleSuite) TestCloseConnection_StateComplete() {
	s.sut.smeState = model.SmeStateComplete
	s.sut.CloseConnection(true, 450, "User Close")
	state, err := s.sut.ShipHandshakeState()
	assert.Nil(s.T(), err)
	assert.Equal(s.T(), model.SmeStateComplete, state)
}

func (s *ConnectionLifecycleSuite) TestCloseConnection_StateComplete_2() {
	s.sut.smeState = model.SmeStateError
	s.sut.CloseConnection(false, 0, "User Close")
	state, err := s.sut.ShipHandshakeState()
	assert.Nil(s.T(), err)
	assert.Equal(s.T(), model.SmeStateError, state)
}

func (s *ConnectionLifecycleSuite) TestCloseConnection_StateComplete_3() {
	s.sut.smeState = model.SmeStateError
	s.sut.CloseConnection(false, 450, "User Close")
	state, err := s.sut.ShipHandshakeState()
	assert.Nil(s.T(), err)
	assert.Equal(s.T(), model.SmeStateError, state)
}

func (s *ConnectionLifecycleSuite) sentShipMessage() []byte {
	s.mux.Lock()
	defer s.mux.Unlock()

	return s.sentMessage
}

// SHIP 13.4.7 termination applies from the moment connection data exchange is entered, which
// includes access methods identification (SHIP 13.4.6.2)
func (s *ConnectionLifecycleSuite) TestCloseConnection_DataExchange_AnnouncesTermination() {
	s.sut.smeState = model.SmeAccessMethodsRequest
	s.sut.CloseConnection(true, 0, "User Close")

	msg := s.sentShipMessage()
	if assert.NotNil(s.T(), msg) {
		assert.Equal(s.T(), model.MsgTypeEnd, msg[0])
	}
}

// The remote closed the websocket while this side closes the connection: the
// termination announce finds the data connection closed, and closing again
// from there must not wait on the close already running.
func (s *ConnectionLifecycleSuite) TestCloseConnection_RemoteClosedFirst_Returns() {
	writer := mocks.NewWebsocketDataWriterInterface(s.T())
	writer.EXPECT().InitDataProcessing(mock.Anything).Return().Maybe()
	writer.EXPECT().IsDataConnectionClosed().Return(true, errors.New("connection is closed")).Maybe()
	writer.EXPECT().CloseDataConnection(mock.Anything, mock.Anything).Return().Maybe()
	sut := NewConnectionHandler(s.infoProvider, writer, ShipRoleServer, "LocalShipID", "RemoveDevice", "RemoteShipID")
	sut.smeState = model.SmeStateComplete

	done := make(chan struct{})
	go func() {
		sut.CloseConnection(true, 0, "User Close")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		s.T().Fatal("CloseConnection did not return: it waits on itself")
	}
}

// Before connection data exchange there is nothing to announce
func (s *ConnectionLifecycleSuite) TestCloseConnection_Handshake_NoAnnounce() {
	s.sut.smeState = model.SmePinStateCheckListen
	s.sut.CloseConnection(true, 0, "User Close")

	assert.Nil(s.T(), s.sentShipMessage())
}

// TC_SHIP_TERM_001: the announced close message must carry a valid SHIP
// ConnectionCloseReasonType. Free-form caller strings (e.g. "User close") map to
// the "unspecific" reason; valid enum values pass through unchanged.
func TestValidCloseReason(t *testing.T) {
	assert.Equal(t, model.ConnectionCloseReasonTypeUnspecific, validCloseReason("User close"))
	assert.Equal(t, model.ConnectionCloseReasonTypeUnspecific, validCloseReason(""))
	assert.Equal(t, model.ConnectionCloseReasonTypeUnspecific,
		validCloseReason(string(model.ConnectionCloseReasonTypeUnspecific)))
	assert.Equal(t, model.ConnectionCloseReasonTypeRemovedconnection,
		validCloseReason(string(model.ConnectionCloseReasonTypeRemovedconnection)))
}
