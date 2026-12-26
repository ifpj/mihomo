package outbound

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/tls"
)

func TestStunXorPeerAddrIPv6RoundTrip(t *testing.T) {
	tid := [12]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
	wantIP := net.ParseIP("2001:db8:1234:5678:90ab:cdef:1234:5678")
	wantPort := uint16(443)

	encoded := stunXorPeerAddr(wantIP, wantPort, tid)
	gotIP, gotPort := stunParseXorPeerAddr(encoded, tid)
	if !gotIP.Equal(wantIP) {
		t.Fatalf("decoded IP %s, want %s", gotIP, wantIP)
	}
	if gotPort != wantPort {
		t.Fatalf("decoded port %d, want %d", gotPort, wantPort)
	}
}

func newTurnTLSTestListener(t *testing.T) (net.Listener, string, int) {
	t.Helper()
	certificatePEM, privateKeyPEM, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := tls.X509KeyPair([]byte(certificatePEM), []byte(privateKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{turnTLSALPN},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	host, portValue, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portValue)
	if err != nil {
		t.Fatal(err)
	}
	return listener, host, port
}

func requireTurnTLSState(conn net.Conn) error {
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return fmt.Errorf("connection type %T is not TLS", conn)
	}
	state := tlsConn.ConnectionState()
	if state.NegotiatedProtocol != turnTLSALPN {
		return fmt.Errorf("negotiated ALPN %q, want %q", state.NegotiatedProtocol, turnTLSALPN)
	}
	if state.ServerName != "turn.test" {
		return fmt.Errorf("received SNI %q, want turn.test", state.ServerName)
	}
	return nil
}

func TestTurnTLSControlAndDataConnections(t *testing.T) {
	listener, host, port := newTurnTLSTestListener(t)
	serverErr := make(chan error, 1)
	go func() {
		controlConn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer controlConn.Close()
		_ = controlConn.SetDeadline(time.Now().Add(10 * time.Second))

		allocate, err := stunReadMessage(controlConn)
		if err != nil {
			serverErr <- err
			return
		}
		if err := requireTurnTLSState(controlConn); err != nil {
			serverErr <- fmt.Errorf("control connection: %w", err)
			return
		}
		if transport := allocate.attr(stunAttrReqTran); allocate.messageType != stunAllocateReq || len(transport) != 4 || transport[0] != 6 {
			serverErr <- fmt.Errorf("unexpected TCP Allocate request")
			return
		}
		lifetime := make([]byte, 4)
		binary.BigEndian.PutUint32(lifetime, 600)
		if err := writeAll(controlConn, stunBuildMsg(stunAllocateOK, allocate.transactionID,
			stunBuildAttr(stunAttrLifetime, lifetime),
			stunBuildAttr(stunAttrXorRelay, stunXorPeerAddr(net.ParseIP("192.0.2.100"), 50000, allocate.transactionID)),
			stunBuildAttr(stunAttrXorMap, stunXorPeerAddr(net.ParseIP("192.0.2.101"), 40000, allocate.transactionID)),
		)); err != nil {
			serverErr <- err
			return
		}

		permission, err := stunReadMessage(controlConn)
		if err != nil {
			serverErr <- err
			return
		}
		if permission.messageType != stunPermReq {
			serverErr <- fmt.Errorf("message type 0x%04x, want CreatePermission", permission.messageType)
			return
		}
		if err := writeAll(controlConn, stunBuildMsg(stunPermOK, permission.transactionID)); err != nil {
			serverErr <- err
			return
		}

		connect, err := stunReadMessage(controlConn)
		if err != nil {
			serverErr <- err
			return
		}
		if connect.messageType != stunConnReq {
			serverErr <- fmt.Errorf("message type 0x%04x, want Connect", connect.messageType)
			return
		}
		connectionID := []byte{1, 2, 3, 4}
		if err := writeAll(controlConn, stunBuildMsg(stunConnOK, connect.transactionID,
			stunBuildAttr(stunAttrConnID, connectionID),
		)); err != nil {
			serverErr <- err
			return
		}

		dataConn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer dataConn.Close()
		_ = dataConn.SetDeadline(time.Now().Add(10 * time.Second))
		bind, err := stunReadMessage(dataConn)
		if err != nil {
			serverErr <- err
			return
		}
		if err := requireTurnTLSState(dataConn); err != nil {
			serverErr <- fmt.Errorf("data connection: %w", err)
			return
		}
		if !dataConn.(*tls.Conn).ConnectionState().DidResume {
			serverErr <- fmt.Errorf("data connection did not resume the control connection TLS session")
			return
		}
		if bind.messageType != stunBindReq || !bytes.Equal(bind.attr(stunAttrConnID), connectionID) {
			serverErr <- fmt.Errorf("unexpected ConnectionBind request")
			return
		}
		if err := writeAll(dataConn, stunBuildMsg(stunBindOK, bind.transactionID)); err != nil {
			serverErr <- err
			return
		}
		payload := make([]byte, 4)
		if _, err := io.ReadFull(dataConn, payload); err != nil {
			serverErr <- err
			return
		}
		if !bytes.Equal(payload, []byte("ping")) {
			serverErr <- fmt.Errorf("application payload = %q, want ping", payload)
			return
		}
		if err := writeAll(dataConn, []byte("pong")); err != nil {
			serverErr <- err
			return
		}

		deletion, err := stunReadMessage(controlConn)
		if err != nil {
			serverErr <- err
			return
		}
		if deletion.messageType != stunRefreshReq || !bytes.Equal(deletion.attr(stunAttrLifetime), []byte{0, 0, 0, 0}) {
			serverErr <- fmt.Errorf("close did not send Refresh(LIFETIME=0)")
			return
		}
		serverErr <- writeAll(controlConn, stunBuildMsg(stunRefreshOK, deletion.transactionID,
			stunBuildAttr(stunAttrLifetime, []byte{0, 0, 0, 0}),
		))
	}()

	turn, err := NewTurn(TurnOption{
		Name:           "turn-tls-test",
		Server:         host,
		Port:           port,
		TLS:            true,
		SNI:            "turn.test",
		SkipCertVerify: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if turn.tlsConfig == nil || len(turn.tlsConfig.NextProtos) != 1 || turn.tlsConfig.NextProtos[0] != turnTLSALPN {
		t.Fatalf("TURN TLS did not configure the default ALPN")
	}
	if turn.tlsConfig.ClientSessionCache == nil {
		t.Fatal("TURN TLS did not configure a client session cache")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := turn.DialContext(ctx, &C.Metadata{
		DstIP:   netip.MustParseAddr("192.0.2.20"),
		DstPort: 443,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 4)
	if _, err := io.ReadFull(conn, response); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(response, []byte("pong")) {
		t.Fatalf("application response = %q, want pong", response)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestTurnTLSUDPAllocation(t *testing.T) {
	listener, host, port := newTurnTLSTestListener(t)
	serverErr := make(chan error, 1)
	go func() {
		controlConn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer controlConn.Close()
		_ = controlConn.SetDeadline(time.Now().Add(10 * time.Second))
		allocate, err := stunReadMessage(controlConn)
		if err != nil {
			serverErr <- err
			return
		}
		if err := requireTurnTLSState(controlConn); err != nil {
			serverErr <- err
			return
		}
		if transport := allocate.attr(stunAttrReqTran); allocate.messageType != stunAllocateReq || len(transport) != 4 || transport[0] != 17 {
			serverErr <- fmt.Errorf("unexpected UDP Allocate request")
			return
		}
		lifetime := make([]byte, 4)
		binary.BigEndian.PutUint32(lifetime, 600)
		if err := writeAll(controlConn, stunBuildMsg(stunAllocateOK, allocate.transactionID,
			stunBuildAttr(stunAttrLifetime, lifetime),
			stunBuildAttr(stunAttrXorRelay, stunXorPeerAddr(net.ParseIP("192.0.2.100"), 50000, allocate.transactionID)),
			stunBuildAttr(stunAttrXorMap, stunXorPeerAddr(net.ParseIP("192.0.2.101"), 40000, allocate.transactionID)),
		)); err != nil {
			serverErr <- err
			return
		}
		deletion, err := stunReadMessage(controlConn)
		if err != nil {
			serverErr <- err
			return
		}
		if deletion.messageType != stunRefreshReq || !bytes.Equal(deletion.attr(stunAttrLifetime), []byte{0, 0, 0, 0}) {
			serverErr <- fmt.Errorf("close did not send Refresh(LIFETIME=0)")
			return
		}
		serverErr <- writeAll(controlConn, stunBuildMsg(stunRefreshOK, deletion.transactionID,
			stunBuildAttr(stunAttrLifetime, []byte{0, 0, 0, 0}),
		))
	}()

	turn, err := NewTurn(TurnOption{
		Name:           "turn-tls-udp-test",
		Server:         host,
		Port:           port,
		TLS:            true,
		SNI:            "turn.test",
		SkipCertVerify: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	packetConn, err := turn.ListenPacketContext(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := packetConn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestStunReadMessageRejectsMalformedAttribute(t *testing.T) {
	tid := stunNewTxnID()
	malformed := stunBuildMsg(stunRefreshOK, tid, []byte{
		0, byte(stunAttrLifetime), 0, 8,
		0, 0, 0, 10,
	})
	if _, err := stunReadMessage(bytes.NewReader(malformed)); err == nil || !strings.Contains(err.Error(), "truncated STUN attribute") {
		t.Fatalf("stunReadMessage error = %v, want truncated attribute", err)
	}
}

func TestTurnControlDispatchesByTransactionID(t *testing.T) {
	client, server := net.Pipe()
	control := newTurnControl(client, "", "")
	t.Cleanup(func() {
		_ = control.Close()
		_ = server.Close()
	})

	serverErr := make(chan error, 1)
	go func() {
		request, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		if request.messageType != stunRefreshReq {
			serverErr <- fmt.Errorf("request type 0x%04x, want Refresh", request.messageType)
			return
		}

		indicationTID := stunNewTxnID()
		peer := stunXorPeerAddr(net.ParseIP("192.0.2.10"), 53, indicationTID)
		if err := writeAll(server, stunBuildMsg(stunDataInd, indicationTID,
			stunBuildAttr(stunAttrXorPeer, peer),
			stunBuildAttr(stunAttrData, []byte("dns")),
		)); err != nil {
			serverErr <- err
			return
		}

		lifetime := make([]byte, 4)
		binary.BigEndian.PutUint32(lifetime, 480)
		if err := writeAll(server, stunBuildMsg(stunRefreshOK, request.transactionID,
			stunBuildAttr(stunAttrLifetime, lifetime),
		)); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	lifetime, err := control.refreshAllocation(context.Background(), 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if lifetime != 8*time.Minute {
		t.Fatalf("refreshed lifetime %s, want 8m", lifetime)
	}
	select {
	case indication := <-control.indications:
		if indication.messageType != stunDataInd || !bytes.Equal(indication.attr(stunAttrData), []byte("dns")) {
			t.Fatalf("unexpected indication: type=0x%04x data=%q", indication.messageType, indication.attr(stunAttrData))
		}
	case <-time.After(time.Second):
		t.Fatal("data indication was not dispatched independently")
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestTurnControlAuthenticatesAndRetriesStaleNonce(t *testing.T) {
	client, server := net.Pipe()
	control := newTurnControl(client, "user", "pass")
	t.Cleanup(func() {
		_ = control.Close()
		_ = server.Close()
	})

	keySum := md5.Sum([]byte("user:example.org:pass"))
	key := keySum[:]
	serverErr := make(chan error, 1)
	go func() {
		request, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		if request.messageType != stunRefreshReq || request.attr(stunAttrMsgIntg) != nil {
			serverErr <- fmt.Errorf("initial Refresh was not unauthenticated")
			return
		}
		if err := writeAll(server, stunBuildMsg(stunRefreshErr, request.transactionID,
			stunBuildAttr(stunAttrErrCode, []byte{0, 0, 4, 1}),
			stunBuildAttr(stunAttrRealm, []byte("example.org")),
			stunBuildAttr(stunAttrNonce, []byte("old-nonce")),
		)); err != nil {
			serverErr <- err
			return
		}

		request, err = stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		if err := request.verifyMessageIntegrity(key); err != nil {
			serverErr <- fmt.Errorf("verify authenticated request: %w", err)
			return
		}
		if !bytes.Equal(request.attr(stunAttrNonce), []byte("old-nonce")) {
			serverErr <- fmt.Errorf("authenticated request did not use old nonce")
			return
		}
		stale := stunBuildMsg(stunRefreshErr, request.transactionID,
			stunBuildAttr(stunAttrErrCode, []byte{0, 0, 4, 38}),
			stunBuildAttr(stunAttrRealm, []byte("example.org")),
			stunBuildAttr(stunAttrNonce, []byte("new-nonce")),
		)
		if err := writeAll(server, stunSign(stale, key)); err != nil {
			serverErr <- err
			return
		}

		request, err = stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		if err := request.verifyMessageIntegrity(key); err != nil {
			serverErr <- fmt.Errorf("verify retried request: %w", err)
			return
		}
		if !bytes.Equal(request.attr(stunAttrNonce), []byte("new-nonce")) {
			serverErr <- fmt.Errorf("retried request did not use new nonce")
			return
		}
		lifetime := make([]byte, 4)
		binary.BigEndian.PutUint32(lifetime, 600)
		success := stunBuildMsg(stunRefreshOK, request.transactionID,
			stunBuildAttr(stunAttrLifetime, lifetime),
		)
		if err := writeAll(server, stunSign(success, key)); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	if _, err := control.refreshAllocation(context.Background(), 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestTurnControlRetriesTemporaryServerError(t *testing.T) {
	client, server := net.Pipe()
	control := newTurnControl(client, "", "")
	t.Cleanup(func() {
		_ = control.Close()
		_ = server.Close()
	})

	serverErr := make(chan error, 1)
	go func() {
		for attempt := 0; attempt <= turnServerErrorMaxRetries; attempt++ {
			request, err := stunReadMessage(server)
			if err != nil {
				serverErr <- err
				return
			}
			if request.messageType != stunRefreshReq {
				serverErr <- fmt.Errorf("request type 0x%04x, want Refresh", request.messageType)
				return
			}
			if attempt < turnServerErrorMaxRetries {
				if err := writeAll(server, stunBuildMsg(stunRefreshErr, request.transactionID,
					stunBuildAttr(stunAttrErrCode, []byte{0, 0, 5, 0}),
				)); err != nil {
					serverErr <- err
					return
				}
				continue
			}

			lifetime := make([]byte, 4)
			binary.BigEndian.PutUint32(lifetime, 600)
			serverErr <- writeAll(server, stunBuildMsg(stunRefreshOK, request.transactionID,
				stunBuildAttr(stunAttrLifetime, lifetime),
			))
			return
		}
	}()

	lifetime, err := control.refreshAllocation(context.Background(), 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if lifetime != 10*time.Minute {
		t.Fatalf("refreshed lifetime %s, want 10m", lifetime)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestTurnControlLimitsTemporaryServerErrorRetries(t *testing.T) {
	client, server := net.Pipe()
	control := newTurnControl(client, "", "")
	t.Cleanup(func() {
		_ = control.Close()
		_ = server.Close()
	})

	serverErr := make(chan error, 1)
	go func() {
		for attempt := 0; attempt <= turnServerErrorMaxRetries; attempt++ {
			request, err := stunReadMessage(server)
			if err != nil {
				serverErr <- err
				return
			}
			if err := writeAll(server, stunBuildMsg(stunRefreshErr, request.transactionID,
				stunBuildAttr(stunAttrErrCode, []byte{0, 0, 5, 0}),
			)); err != nil {
				serverErr <- err
				return
			}
		}
		serverErr <- nil
	}()

	_, err := control.refreshAllocation(context.Background(), 10*time.Minute)
	var responseErr *turnResponseError
	if !errors.As(err, &responseErr) || responseErr.code != 500 {
		t.Fatalf("refresh error = %v, want TURN 500 response error", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestTurnConnectionBindRetriesTemporaryServerError(t *testing.T) {
	controlClient, controlServer := net.Pipe()
	dataClient, dataServer := net.Pipe()
	control := newTurnControl(controlClient, "", "")
	t.Cleanup(func() {
		_ = control.Close()
		_ = controlServer.Close()
		_ = dataClient.Close()
		_ = dataServer.Close()
	})

	connectionID := []byte{1, 2, 3, 4}
	serverErr := make(chan error, 1)
	go func() {
		for attempt := 0; attempt <= turnServerErrorMaxRetries; attempt++ {
			request, err := stunReadMessage(dataServer)
			if err != nil {
				serverErr <- err
				return
			}
			if request.messageType != stunBindReq || !bytes.Equal(request.attr(stunAttrConnID), connectionID) {
				serverErr <- fmt.Errorf("unexpected ConnectionBind request")
				return
			}
			if attempt < turnServerErrorMaxRetries {
				if err := writeAll(dataServer, stunBuildMsg(stunBindErr, request.transactionID,
					stunBuildAttr(stunAttrErrCode, []byte{0, 0, 5, 0}),
				)); err != nil {
					serverErr <- err
					return
				}
				continue
			}
			serverErr <- writeAll(dataServer, stunBuildMsg(stunBindOK, request.transactionID))
			return
		}
	}()

	if err := control.bindDataConnection(context.Background(), dataClient, connectionID); err != nil {
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestTurnConnectionBindLimitsTemporaryServerErrorRetries(t *testing.T) {
	controlClient, controlServer := net.Pipe()
	dataClient, dataServer := net.Pipe()
	control := newTurnControl(controlClient, "", "")
	t.Cleanup(func() {
		_ = control.Close()
		_ = controlServer.Close()
		_ = dataClient.Close()
		_ = dataServer.Close()
	})

	serverErr := make(chan error, 1)
	go func() {
		for attempt := 0; attempt <= turnServerErrorMaxRetries; attempt++ {
			request, err := stunReadMessage(dataServer)
			if err != nil {
				serverErr <- err
				return
			}
			if err := writeAll(dataServer, stunBuildMsg(stunBindErr, request.transactionID,
				stunBuildAttr(stunAttrErrCode, []byte{0, 0, 5, 0}),
			)); err != nil {
				serverErr <- err
				return
			}
		}
		serverErr <- nil
	}()

	err := control.bindDataConnection(context.Background(), dataClient, []byte{1, 2, 3, 4})
	if err == nil || !strings.Contains(err.Error(), "connection bind failed (500)") {
		t.Fatalf("ConnectionBind error = %v, want TURN 500 response error", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestTurnControlNegotiatesSHA256AndUserHash(t *testing.T) {
	client, server := net.Pipe()
	control := newTurnControl(client, "user", "pass")
	t.Cleanup(func() {
		_ = control.Close()
		_ = server.Close()
	})

	passwordAlgorithms := []byte{
		0, byte(stunPasswordAlgorithmMD5), 0, 0,
		0, byte(stunPasswordAlgorithmSHA256), 0, 0,
	}
	nonce := []byte("obMatJos2wAAAnonce") // Password algorithms + username anonymity.
	keySum := sha256.Sum256([]byte("user:example.org:pass"))
	userHash := sha256.Sum256([]byte("user:example.org"))
	serverErr := make(chan error, 1)
	go func() {
		request, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		challenge := stunBuildMsg(stunRefreshErr, request.transactionID,
			stunBuildAttr(stunAttrErrCode, []byte{0, 0, 4, 1}),
			stunBuildAttr(stunAttrRealm, []byte("example.org")),
			stunBuildAttr(stunAttrNonce, nonce),
			stunBuildAttr(stunAttrPasswordAlgorithms, passwordAlgorithms),
		)
		if err := writeAll(server, challenge); err != nil {
			serverErr <- err
			return
		}

		request, err = stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		if request.attr(stunAttrUsername) != nil || !bytes.Equal(request.attr(stunAttrUserHash), userHash[:]) {
			serverErr <- fmt.Errorf("authenticated request did not use the expected USERHASH")
			return
		}
		if !bytes.Equal(request.attr(stunAttrPasswordAlgorithms), passwordAlgorithms) {
			serverErr <- fmt.Errorf("authenticated request did not echo PASSWORD-ALGORITHMS")
			return
		}
		selected := request.attr(stunAttrPasswordAlgorithm)
		if len(selected) != 4 || binary.BigEndian.Uint16(selected) != stunPasswordAlgorithmSHA256 {
			serverErr <- fmt.Errorf("selected password algorithm = %x, want SHA-256", selected)
			return
		}
		if err := request.verifyIntegrity(keySum[:], stunIntegritySHA256); err != nil {
			serverErr <- fmt.Errorf("verify SHA-256 request: %w", err)
			return
		}

		lifetime := make([]byte, 4)
		binary.BigEndian.PutUint32(lifetime, 600)
		success := stunBuildMsg(stunRefreshOK, request.transactionID,
			stunBuildAttr(stunAttrLifetime, lifetime),
		)
		serverErr <- writeAll(server, stunSignWithIntegrity(success, keySum[:], stunIntegritySHA256))
	}()

	if _, err := control.refreshAllocation(context.Background(), 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	if control.passwordAlgorithm != stunPasswordAlgorithmSHA256 || control.integrity != stunIntegritySHA256 || !control.useUserHash {
		t.Fatalf("negotiated auth state = algorithm %d, integrity %d, userHash %v", control.passwordAlgorithm, control.integrity, control.useUserHash)
	}
}

func TestTurnControlUsesSHA256IntegrityWithMD5PasswordAlgorithm(t *testing.T) {
	client, server := net.Pipe()
	control := newTurnControl(client, "user", "pass")
	t.Cleanup(func() {
		_ = control.Close()
		_ = server.Close()
	})

	passwordAlgorithms := []byte{0, byte(stunPasswordAlgorithmMD5), 0, 0}
	keySum := md5.Sum([]byte("user:example.org:pass"))
	serverErr := make(chan error, 1)
	go func() {
		request, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		challenge := stunBuildMsg(stunRefreshErr, request.transactionID,
			stunBuildAttr(stunAttrErrCode, []byte{0, 0, 4, 1}),
			stunBuildAttr(stunAttrRealm, []byte("example.org")),
			stunBuildAttr(stunAttrNonce, []byte("nonce")),
			stunBuildAttr(stunAttrPasswordAlgorithms, passwordAlgorithms),
		)
		if err := writeAll(server, challenge); err != nil {
			serverErr <- err
			return
		}

		request, err = stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		selected := request.attr(stunAttrPasswordAlgorithm)
		if len(selected) != 4 || binary.BigEndian.Uint16(selected) != stunPasswordAlgorithmMD5 {
			serverErr <- fmt.Errorf("selected password algorithm = %x, want MD5", selected)
			return
		}
		if err := request.verifyIntegrity(keySum[:], stunIntegritySHA256); err != nil {
			serverErr <- fmt.Errorf("verify SHA-256 request with MD5-derived key: %w", err)
			return
		}

		lifetime := make([]byte, 4)
		binary.BigEndian.PutUint32(lifetime, 600)
		success := stunBuildMsg(stunRefreshOK, request.transactionID,
			stunBuildAttr(stunAttrLifetime, lifetime),
		)
		serverErr <- writeAll(server, stunSignWithIntegrity(success, keySum[:], stunIntegritySHA256))
	}()

	if _, err := control.refreshAllocation(context.Background(), 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	if control.passwordAlgorithm != stunPasswordAlgorithmMD5 || control.integrity != stunIntegritySHA256 {
		t.Fatalf("negotiated auth state = algorithm %d, integrity %d", control.passwordAlgorithm, control.integrity)
	}
}

func TestTurnControlRejectsPasswordAlgorithmBidDown(t *testing.T) {
	client, server := net.Pipe()
	control := newTurnControl(client, "user", "pass")
	t.Cleanup(func() {
		_ = control.Close()
		_ = server.Close()
	})

	serverErr := make(chan error, 1)
	go func() {
		request, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		serverErr <- writeAll(server, stunBuildMsg(stunRefreshErr, request.transactionID,
			stunBuildAttr(stunAttrErrCode, []byte{0, 0, 4, 1}),
			stunBuildAttr(stunAttrRealm, []byte("example.org")),
			stunBuildAttr(stunAttrNonce, []byte("obMatJos2gAAAnonce")),
		))
	}()

	_, err := control.refreshAllocation(context.Background(), 10*time.Minute)
	if err == nil || !strings.Contains(err.Error(), "omitted PASSWORD-ALGORITHMS") {
		t.Fatalf("refresh error = %v, want password algorithm bid-down error", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestTurnControlRejectsMissingResponseIntegrity(t *testing.T) {
	client, server := net.Pipe()
	control := newTurnControl(client, "user", "pass")
	keySum := md5.Sum([]byte("user:example.org:pass"))
	control.realm = "example.org"
	control.nonce = []byte("nonce")
	control.key = append([]byte(nil), keySum[:]...)
	t.Cleanup(func() {
		_ = control.Close()
		_ = server.Close()
	})

	serverErr := make(chan error, 1)
	go func() {
		request, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		lifetime := make([]byte, 4)
		binary.BigEndian.PutUint32(lifetime, 600)
		serverErr <- writeAll(server, stunBuildMsg(stunRefreshOK, request.transactionID,
			stunBuildAttr(stunAttrLifetime, lifetime),
		))
	}()

	_, err := control.refreshAllocation(context.Background(), 10*time.Minute)
	if err == nil || !strings.Contains(err.Error(), "missing MESSAGE-INTEGRITY") {
		t.Fatalf("refresh error = %v, want missing MESSAGE-INTEGRITY", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestTurnPacketConnWaitsForPermissionSuccess(t *testing.T) {
	client, server := net.Pipe()
	control := newTurnControl(client, "", "")
	packetConn := newTurnPacketConn(control, turnAddressFamilyIPv4)
	t.Cleanup(func() {
		_ = server.Close()
		_ = packetConn.Close()
	})

	serverErr := make(chan error, 1)
	go func() {
		permission, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		if permission.messageType != stunPermReq {
			serverErr <- fmt.Errorf("first message type 0x%04x, want CreatePermission", permission.messageType)
			return
		}
		if err := server.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
			serverErr <- err
			return
		}
		if _, err := stunReadMessage(server); err == nil {
			serverErr <- fmt.Errorf("Send Indication arrived before permission success")
			return
		} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
			serverErr <- fmt.Errorf("probe read error = %v, want timeout", err)
			return
		}
		_ = server.SetReadDeadline(time.Time{})
		if err := writeAll(server, stunBuildMsg(stunPermOK, permission.transactionID)); err != nil {
			serverErr <- err
			return
		}

		indication, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		if indication.messageType != stunSendInd || !bytes.Equal(indication.attr(stunAttrData), []byte("payload")) {
			serverErr <- fmt.Errorf("unexpected Send Indication type=0x%04x data=%q", indication.messageType, indication.attr(stunAttrData))
			return
		}
		serverErr <- nil
	}()

	n, err := packetConn.WriteTo([]byte("payload"), &net.UDPAddr{IP: net.ParseIP("192.0.2.20"), Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	if n != len("payload") {
		t.Fatalf("WriteTo returned %d, want %d", n, len("payload"))
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestTurnAllocateUDPIPv6AndDeleteOnClose(t *testing.T) {
	client, server := net.Pipe()
	turn := &Turn{Base: &Base{prefer: C.DualStack}}
	var packetConn net.PacketConn
	t.Cleanup(func() {
		_ = server.Close()
		if packetConn != nil {
			_ = packetConn.Close()
		}
	})

	peerIP := net.ParseIP("2001:db8::53")
	serverErr := make(chan error, 1)
	go func() {
		allocate, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		requestedFamily := allocate.attr(stunAttrReqFamily)
		if len(requestedFamily) != 4 || requestedFamily[0] != stunAddressFamilyIPv6 {
			serverErr <- fmt.Errorf("requested address family = %x, want IPv6", requestedFamily)
			return
		}
		if allocate.attr(stunAttrAdditionalFamily) != nil {
			serverErr <- fmt.Errorf("IPv6 allocation unexpectedly requested dual families")
			return
		}
		lifetime := make([]byte, 4)
		binary.BigEndian.PutUint32(lifetime, 600)
		if err := writeAll(server, stunBuildMsg(stunAllocateOK, allocate.transactionID,
			stunBuildAttr(stunAttrLifetime, lifetime),
			stunBuildAttr(stunAttrXorRelay, stunXorPeerAddr(net.ParseIP("2001:db8::100"), 50000, allocate.transactionID)),
			stunBuildAttr(stunAttrXorMap, stunXorPeerAddr(net.ParseIP("192.0.2.100"), 40000, allocate.transactionID)),
		)); err != nil {
			serverErr <- err
			return
		}

		permission, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		permissionIP, _ := stunParseXorPeerAddr(permission.attr(stunAttrXorPeer), permission.transactionID)
		if permission.messageType != stunPermReq || !permissionIP.Equal(peerIP) {
			serverErr <- fmt.Errorf("unexpected IPv6 permission peer %s", permissionIP)
			return
		}
		if err := writeAll(server, stunBuildMsg(stunPermOK, permission.transactionID)); err != nil {
			serverErr <- err
			return
		}

		indication, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		indicationIP, indicationPort := stunParseXorPeerAddr(indication.attr(stunAttrXorPeer), indication.transactionID)
		if indication.messageType != stunSendInd || !indicationIP.Equal(peerIP) || indicationPort != 53 {
			serverErr <- fmt.Errorf("unexpected IPv6 Send Indication peer %s:%d", indicationIP, indicationPort)
			return
		}

		deletion, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		if deletion.messageType != stunRefreshReq || !bytes.Equal(deletion.attr(stunAttrLifetime), []byte{0, 0, 0, 0}) {
			serverErr <- fmt.Errorf("close did not send Refresh(LIFETIME=0)")
			return
		}
		serverErr <- writeAll(server, stunBuildMsg(stunRefreshOK, deletion.transactionID,
			stunBuildAttr(stunAttrLifetime, []byte{0, 0, 0, 0}),
		))
	}()

	var err error
	packetConn, err = turn.turnAllocateUDP(context.Background(), client, stunAddressFamilyIPv6)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := packetConn.WriteTo([]byte("payload"), &net.UDPAddr{IP: peerIP, Port: 53}); err != nil {
		t.Fatal(err)
	}
	if err := packetConn.Close(); err != nil {
		t.Fatal(err)
	}
	packetConn = nil
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestTurnAllocateUDPRequestsDualFamiliesByDefault(t *testing.T) {
	client, server := net.Pipe()
	turn := &Turn{Base: &Base{prefer: C.DualStack}}
	serverErr := make(chan error, 1)
	go func() {
		allocate, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		additionalFamily := allocate.attr(stunAttrAdditionalFamily)
		if allocate.attr(stunAttrReqFamily) != nil || len(additionalFamily) != 4 || additionalFamily[0] != stunAddressFamilyIPv6 {
			serverErr <- fmt.Errorf("allocate family attributes requested=%x additional=%x, want additional IPv6", allocate.attr(stunAttrReqFamily), additionalFamily)
			return
		}
		lifetime := make([]byte, 4)
		binary.BigEndian.PutUint32(lifetime, 600)
		if err := writeAll(server, stunBuildMsg(stunAllocateOK, allocate.transactionID,
			stunBuildAttr(stunAttrLifetime, lifetime),
			stunBuildAttr(stunAttrXorRelay, stunXorPeerAddr(net.ParseIP("192.0.2.100"), 50000, allocate.transactionID)),
			stunBuildAttr(stunAttrXorMap, stunXorPeerAddr(net.ParseIP("192.0.2.101"), 40000, allocate.transactionID)),
		)); err != nil {
			serverErr <- err
			return
		}

		deletion, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		if deletion.messageType != stunRefreshReq || !bytes.Equal(deletion.attr(stunAttrLifetime), []byte{0, 0, 0, 0}) {
			serverErr <- fmt.Errorf("close did not send Refresh(LIFETIME=0)")
			return
		}
		serverErr <- writeAll(server, stunBuildMsg(stunRefreshOK, deletion.transactionID,
			stunBuildAttr(stunAttrLifetime, []byte{0, 0, 0, 0}),
		))
	}()

	packetConn, err := turn.turnAllocateUDP(context.Background(), client, 0)
	if err != nil {
		_ = server.Close()
		t.Fatal(err)
	}
	if err := packetConn.Close(); err != nil {
		_ = server.Close()
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		_ = server.Close()
		t.Fatal(err)
	}
	_ = server.Close()
}

func serveTurnUDPIPv4Allocation(server net.Conn, allocate *stunMessage) error {
	lifetime := make([]byte, 4)
	binary.BigEndian.PutUint32(lifetime, 600)
	if err := writeAll(server, stunBuildMsg(stunAllocateOK, allocate.transactionID,
		stunBuildAttr(stunAttrLifetime, lifetime),
		stunBuildAttr(stunAttrXorRelay, stunXorPeerAddr(net.ParseIP("192.0.2.100"), 50000, allocate.transactionID)),
		stunBuildAttr(stunAttrXorMap, stunXorPeerAddr(net.ParseIP("192.0.2.101"), 40000, allocate.transactionID)),
	)); err != nil {
		return err
	}

	deletion, err := stunReadMessage(server)
	if err != nil {
		return err
	}
	if deletion.messageType != stunRefreshReq || !bytes.Equal(deletion.attr(stunAttrLifetime), []byte{0, 0, 0, 0}) {
		return fmt.Errorf("close did not send Refresh(LIFETIME=0)")
	}
	return writeAll(server, stunBuildMsg(stunRefreshOK, deletion.transactionID,
		stunBuildAttr(stunAttrLifetime, []byte{0, 0, 0, 0}),
	))
}

func TestTurnAllocateUDPFallsBackWhenDualAllocationUnsupported(t *testing.T) {
	client, server := net.Pipe()
	turn := &Turn{Base: &Base{prefer: C.DualStack}}
	var packetConn net.PacketConn
	t.Cleanup(func() {
		_ = server.Close()
		if packetConn != nil {
			_ = packetConn.Close()
		}
	})

	serverErr := make(chan error, 1)
	go func() {
		allocate, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		additionalFamily := allocate.attr(stunAttrAdditionalFamily)
		if allocate.attr(stunAttrReqFamily) != nil || len(additionalFamily) != 4 || additionalFamily[0] != stunAddressFamilyIPv6 {
			serverErr <- fmt.Errorf("initial allocation did not request an additional IPv6 family")
			return
		}
		if err := writeAll(server, stunBuildMsg(stunAllocateErr, allocate.transactionID,
			stunBuildAttr(stunAttrErrCode, []byte{0, 0, 4, 40}),
		)); err != nil {
			serverErr <- err
			return
		}

		fallback, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		if fallback.messageType != stunAllocateReq || fallback.attr(stunAttrReqFamily) != nil || fallback.attr(stunAttrAdditionalFamily) != nil {
			serverErr <- fmt.Errorf("fallback allocation retained address-family attributes")
			return
		}
		transport := fallback.attr(stunAttrReqTran)
		if len(transport) != 4 || transport[0] != 17 {
			serverErr <- fmt.Errorf("fallback requested transport = %x, want UDP", transport)
			return
		}
		serverErr <- serveTurnUDPIPv4Allocation(server, fallback)
	}()

	var err error
	packetConn, err = turn.turnAllocateUDP(context.Background(), client, 0)
	if err != nil {
		t.Fatal(err)
	}
	turnPacketConn := packetConn.(*turnPacketConn)
	if !turnPacketConn.families.contains(stunAddressFamilyIPv4) || turnPacketConn.families.contains(stunAddressFamilyIPv6) {
		t.Fatalf("fallback relay families = %02b, want IPv4 only", turnPacketConn.families)
	}
	if err := packetConn.Close(); err != nil {
		t.Fatal(err)
	}
	packetConn = nil
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	if !turn.dualAllocationUnsupported.Load() {
		t.Fatal("TURN instance did not remember that dual allocations are unsupported")
	}

	cachedClient, cachedServer := net.Pipe()
	t.Cleanup(func() { _ = cachedServer.Close() })
	cachedServerErr := make(chan error, 1)
	go func() {
		allocate, err := stunReadMessage(cachedServer)
		if err != nil {
			cachedServerErr <- err
			return
		}
		if allocate.attr(stunAttrReqFamily) != nil || allocate.attr(stunAttrAdditionalFamily) != nil {
			cachedServerErr <- fmt.Errorf("cached fallback allocation requested address-family attributes")
			return
		}
		cachedServerErr <- serveTurnUDPIPv4Allocation(cachedServer, allocate)
	}()

	packetConn, err = turn.turnAllocateUDP(context.Background(), cachedClient, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := packetConn.Close(); err != nil {
		t.Fatal(err)
	}
	packetConn = nil
	if err := <-cachedServerErr; err != nil {
		t.Fatal(err)
	}
}

func TestTurnPacketConnCoalescesConcurrentPermissionCreation(t *testing.T) {
	client, server := net.Pipe()
	control := newTurnControl(client, "", "")
	packetConn := newTurnPacketConn(control, turnAddressFamilyIPv4)
	t.Cleanup(func() {
		_ = server.Close()
		_ = packetConn.Close()
	})

	serverErr := make(chan error, 1)
	go func() {
		permission, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		if permission.messageType != stunPermReq {
			serverErr <- fmt.Errorf("first message type 0x%04x, want CreatePermission", permission.messageType)
			return
		}
		time.Sleep(20 * time.Millisecond)
		if err := writeAll(server, stunBuildMsg(stunPermOK, permission.transactionID)); err != nil {
			serverErr <- err
			return
		}
		for i := 0; i < 2; i++ {
			message, err := stunReadMessage(server)
			if err != nil {
				serverErr <- err
				return
			}
			if message.messageType != stunSendInd {
				serverErr <- fmt.Errorf("message type 0x%04x, want Send Indication", message.messageType)
				return
			}
		}
		serverErr <- nil
	}()

	peer := &net.UDPAddr{IP: net.ParseIP("192.0.2.25"), Port: 53}
	start := make(chan struct{})
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			_, err := packetConn.WriteTo([]byte("payload"), peer)
			results <- err
		}()
	}
	close(start)
	for i := 0; i < 2; i++ {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestTurnPacketConnRetriesFailedPermission(t *testing.T) {
	client, server := net.Pipe()
	control := newTurnControl(client, "", "")
	packetConn := newTurnPacketConn(control, turnAddressFamilyIPv4)
	t.Cleanup(func() {
		_ = server.Close()
		_ = packetConn.Close()
	})

	serverErr := make(chan error, 1)
	go func() {
		first, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		if err := writeAll(server, stunBuildMsg(stunPermErr, first.transactionID,
			stunBuildAttr(stunAttrErrCode, []byte{0, 0, 4, 3}),
		)); err != nil {
			serverErr <- err
			return
		}
		second, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		if second.messageType != stunPermReq {
			serverErr <- fmt.Errorf("retry type 0x%04x, want CreatePermission", second.messageType)
			return
		}
		if err := writeAll(server, stunBuildMsg(stunPermOK, second.transactionID)); err != nil {
			serverErr <- err
			return
		}
		if _, err := stunReadMessage(server); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	peer := &net.UDPAddr{IP: net.ParseIP("192.0.2.30"), Port: 53}
	if _, err := packetConn.WriteTo([]byte("first"), peer); err == nil || !strings.Contains(err.Error(), "failed (403)") {
		t.Fatalf("first WriteTo error = %v, want 403", err)
	}
	if _, err := packetConn.WriteTo([]byte("second"), peer); err != nil {
		t.Fatalf("second WriteTo: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestTurnPacketConnReadDeadlineIsRecoverable(t *testing.T) {
	client, server := net.Pipe()
	control := newTurnControl(client, "", "")
	packetConn := newTurnPacketConn(control, turnAddressFamilyIPv4)
	t.Cleanup(func() {
		_ = server.Close()
		_ = packetConn.Close()
	})

	if err := packetConn.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	if _, _, err := packetConn.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ReadFrom error = %v, want deadline exceeded", err)
	}
	select {
	case <-control.done:
		t.Fatal("read deadline closed the TURN control connection")
	default:
	}

	if err := packetConn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	wantAddr := &net.UDPAddr{IP: net.ParseIP("192.0.2.40"), Port: 1234}
	packetConn.recvCh <- turnUDPPacket{data: []byte("ok"), addr: wantAddr}
	n, addr, err := packetConn.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "ok" || addr.String() != wantAddr.String() {
		t.Fatalf("ReadFrom = %q from %v, want ok from %v", buf[:n], addr, wantAddr)
	}
}

func TestTurnPacketConnMaintainsAllocation(t *testing.T) {
	client, server := net.Pipe()
	control := newTurnControl(client, "", "")
	packetConn := newTurnPacketConn(control, turnAddressFamilyIPv4)
	t.Cleanup(func() {
		_ = server.Close()
		_ = packetConn.Close()
	})

	serverErr := make(chan error, 1)
	go func() {
		request, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		if request.messageType != stunRefreshReq {
			serverErr <- fmt.Errorf("message type 0x%04x, want Refresh", request.messageType)
			return
		}
		lifetime := make([]byte, 4)
		binary.BigEndian.PutUint32(lifetime, 2)
		serverErr <- writeAll(server, stunBuildMsg(stunRefreshOK, request.transactionID,
			stunBuildAttr(stunAttrLifetime, lifetime),
		))
	}()

	go packetConn.maintain(100 * time.Millisecond)
	select {
	case err := <-serverErr:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("allocation was not refreshed before its lifetime expired")
	}
}

func TestTurnPacketConnRefreshesActivePermission(t *testing.T) {
	client, server := net.Pipe()
	control := newTurnControl(client, "", "")
	packetConn := newTurnPacketConn(control, turnAddressFamilyIPv4)
	t.Cleanup(func() {
		_ = server.Close()
		_ = packetConn.Close()
	})

	ip := net.ParseIP("192.0.2.50").To4()
	packetConn.perms[ip.String()] = &turnPermission{
		ip:         ip,
		expiresAt:  time.Now().Add(time.Minute),
		lastUsedAt: time.Now(),
	}
	serverErr := make(chan error, 1)
	go func() {
		request, err := stunReadMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		if request.messageType != stunPermReq {
			serverErr <- fmt.Errorf("message type 0x%04x, want CreatePermission", request.messageType)
			return
		}
		peerIP, _ := stunParseXorPeerAddr(request.attr(stunAttrXorPeer), request.transactionID)
		if !peerIP.Equal(ip) {
			serverErr <- fmt.Errorf("permission peer %s, want %s", peerIP, ip)
			return
		}
		serverErr <- writeAll(server, stunBuildMsg(stunPermOK, request.transactionID))
	}()

	packetConn.refreshActivePermissions()
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	packetConn.permsMu.Lock()
	permission := packetConn.perms[ip.String()]
	remaining := time.Until(permission.expiresAt)
	packetConn.permsMu.Unlock()
	if remaining < turnPermissionLifetime-time.Second {
		t.Fatalf("permission lifetime after refresh = %s, want about %s", remaining, turnPermissionLifetime)
	}
}

func TestValidateAllocateResponseRequiresIPv4Addresses(t *testing.T) {
	tid := stunNewTxnID()
	lifetime := make([]byte, 4)
	binary.BigEndian.PutUint32(lifetime, 600)
	message := stunBuildMsg(stunAllocateOK, tid,
		stunBuildAttr(stunAttrLifetime, lifetime),
		stunBuildAttr(stunAttrXorRelay, stunXorPeerAddr(net.ParseIP("2001:db8::1"), 50000, tid)),
		stunBuildAttr(stunAttrXorMap, stunXorPeerAddr(net.ParseIP("192.0.2.60"), 40000, tid)),
	)
	response, err := stunReadMessage(bytes.NewReader(message))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validateAllocateResponse(response, stunAddressFamilyIPv4); err == nil || !strings.Contains(err.Error(), "XOR-RELAYED-ADDRESS") {
		t.Fatalf("validateAllocateResponse error = %v, want IPv4 relay error", err)
	}
}

func TestValidateAllocateResponseAcceptsDualRelayFamilies(t *testing.T) {
	tid := stunNewTxnID()
	lifetime := make([]byte, 4)
	binary.BigEndian.PutUint32(lifetime, 600)
	message := stunBuildMsg(stunAllocateOK, tid,
		stunBuildAttr(stunAttrLifetime, lifetime),
		stunBuildAttr(stunAttrXorRelay, stunXorPeerAddr(net.ParseIP("192.0.2.61"), 50000, tid)),
		stunBuildAttr(stunAttrXorRelay, stunXorPeerAddr(net.ParseIP("2001:db8::61"), 50001, tid)),
		stunBuildAttr(stunAttrXorMap, stunXorPeerAddr(net.ParseIP("192.0.2.60"), 40000, tid)),
	)
	response, err := stunReadMessage(bytes.NewReader(message))
	if err != nil {
		t.Fatal(err)
	}
	allocation, err := validateAllocateResponse(response, stunAddressFamilyIPv6)
	if err != nil {
		t.Fatal(err)
	}
	if !allocation.families.contains(stunAddressFamilyIPv4) || !allocation.families.contains(stunAddressFamilyIPv6) {
		t.Fatalf("relay families = %02b, want IPv4 and IPv6", allocation.families)
	}
}

func TestTurnRequiredAddressFamilyRejectsOnlyModeConflict(t *testing.T) {
	turn := &Turn{Base: &Base{prefer: C.IPv4Only}}
	metadata := &C.Metadata{DstIP: netip.MustParseAddr("2001:db8::1")}
	if _, err := turn.requiredAddressFamily(metadata); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("requiredAddressFamily error = %v, want address-family conflict", err)
	}

	turn.prefer = C.IPv6Only
	metadata.DstIP = netip.MustParseAddr("192.0.2.1")
	if _, err := turn.requiredAddressFamily(metadata); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("requiredAddressFamily error = %v, want address-family conflict", err)
	}
}

func TestTurnControlRefreshInterval(t *testing.T) {
	if got := turnControlRefreshInterval(10*time.Minute, 2*time.Minute); got != 2*time.Minute {
		t.Fatalf("interval %s, want 2m", got)
	}
	if got := turnControlRefreshInterval(time.Minute, 2*time.Minute); got != 30*time.Second {
		t.Fatalf("interval %s, want 30s", got)
	}
	if got := turnControlRefreshInterval(time.Second, 0); got != 500*time.Millisecond {
		t.Fatalf("interval %s, want 500ms", got)
	}
}

func TestTurnDataConnNormalCloseDoesNotRecordControlError(t *testing.T) {
	controlClient, controlServer := net.Pipe()
	dataClient, dataServer := net.Pipe()
	control := newTurnControl(controlClient, "", "")
	conn := newTurnDataConn(dataClient, control)
	t.Cleanup(func() {
		_ = controlServer.Close()
		_ = dataServer.Close()
	})

	// Closing the control first makes allocation deletion a no-op and models
	// the point at which a refresh wakes up because normal Close shut it down.
	_ = control.Close()
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	conn.closeWithControlError(errors.New("refresh interrupted by normal close"))

	conn.controlMu.RLock()
	controlErr := conn.controlErr
	conn.controlMu.RUnlock()
	if controlErr != nil {
		t.Fatalf("normal close recorded a control error: %v", controlErr)
	}
}

type closeWriteTestConn struct {
	net.Conn
	closeWriteCalled bool
}

func (c *closeWriteTestConn) CloseWrite() error {
	c.closeWriteCalled = true
	return nil
}

func TestTurnDataConnCloseWriteAndUpstream(t *testing.T) {
	dataClient, dataServer := net.Pipe()
	ctrlClient, ctrlServer := net.Pipe()
	defer dataServer.Close()
	defer ctrlServer.Close()

	upstream := &closeWriteTestConn{Conn: dataClient}
	control := newTurnControl(ctrlClient, "", "")
	conn := newTurnDataConn(upstream, control)
	if conn.Upstream() != upstream {
		t.Fatal("Upstream did not return the wrapped data connection")
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if !upstream.closeWriteCalled {
		t.Fatal("CloseWrite was not forwarded to the data connection")
	}
	select {
	case <-conn.done:
		t.Fatal("CloseWrite unexpectedly closed the TURN control connection")
	default:
	}
	deleteErr := make(chan error, 1)
	go func() {
		request, err := stunReadMessage(ctrlServer)
		if err != nil {
			deleteErr <- err
			return
		}
		if request.messageType != stunRefreshReq || !bytes.Equal(request.attr(stunAttrLifetime), []byte{0, 0, 0, 0}) {
			deleteErr <- fmt.Errorf("Close did not send Refresh(LIFETIME=0)")
			return
		}
		deleteErr <- writeAll(ctrlServer, stunBuildMsg(stunRefreshOK, request.transactionID,
			stunBuildAttr(stunAttrLifetime, []byte{0, 0, 0, 0}),
		))
	}()
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-deleteErr; err != nil {
		t.Fatal(err)
	}
}
