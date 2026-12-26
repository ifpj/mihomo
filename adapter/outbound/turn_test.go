package outbound

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"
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

func TestTurnControlRefreshesAllocationAndPermission(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	targetIP := net.ParseIP("192.0.2.1")
	control := &turnControl{
		conn:       client,
		targetIP:   targetIP,
		targetPort: 443,
	}
	serverErr := make(chan error, 1)
	go func() {
		msgType, tid, attrs, err := stunReadMsg(server)
		if err != nil {
			serverErr <- err
			return
		}
		if msgType != stunRefreshReq {
			serverErr <- fmt.Errorf("first request type 0x%04x, want Refresh", msgType)
			return
		}
		if got := binary.BigEndian.Uint32(attrs[stunAttrLifetime]); got != 600 {
			serverErr <- fmt.Errorf("requested lifetime %d, want 600", got)
			return
		}
		lifetime := make([]byte, 4)
		binary.BigEndian.PutUint32(lifetime, 480)
		if _, err := server.Write(stunBuildMsg(stunRefreshOK, tid, stunBuildAttr(stunAttrLifetime, lifetime))); err != nil {
			serverErr <- err
			return
		}

		msgType, tid, attrs, err = stunReadMsg(server)
		if err != nil {
			serverErr <- err
			return
		}
		if msgType != stunPermReq {
			serverErr <- fmt.Errorf("second request type 0x%04x, want CreatePermission", msgType)
			return
		}
		peerIP, peerPort := stunParseXorPeerAddr(attrs[stunAttrXorPeer], tid)
		if !peerIP.Equal(targetIP) || peerPort != 443 {
			serverErr <- fmt.Errorf("permission peer %s:%d, want %s:443", peerIP, peerPort, targetIP)
			return
		}
		if _, err := server.Write(stunBuildMsg(stunPermOK, tid)); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	lifetime, err := control.refreshAllocation(10 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if lifetime != 8*time.Minute {
		t.Fatalf("refreshed lifetime %s, want 8m", lifetime)
	}
	if err := control.refreshPermission(); err != nil {
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestTurnControlRetriesStaleNonce(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	control := &turnControl{conn: client, user: "user", pass: "pass"}
	if err := control.updateAuth(map[uint16][]byte{
		stunAttrRealm: []byte("example.org"),
		stunAttrNonce: []byte("old-nonce"),
	}); err != nil {
		t.Fatal(err)
	}

	serverErr := make(chan error, 1)
	go func() {
		msgType, tid, attrs, err := stunReadMsg(server)
		if err != nil {
			serverErr <- err
			return
		}
		if msgType != stunRefreshReq || !bytes.Equal(attrs[stunAttrNonce], []byte("old-nonce")) {
			serverErr <- fmt.Errorf("first refresh did not use old nonce")
			return
		}
		errorCode := []byte{0, 0, 4, 38}
		if _, err := server.Write(stunBuildMsg(stunRefreshErr, tid,
			stunBuildAttr(stunAttrErrCode, errorCode),
			stunBuildAttr(stunAttrRealm, []byte("example.org")),
			stunBuildAttr(stunAttrNonce, []byte("new-nonce")),
		)); err != nil {
			serverErr <- err
			return
		}

		msgType, tid, attrs, err = stunReadMsg(server)
		if err != nil {
			serverErr <- err
			return
		}
		if msgType != stunRefreshReq || !bytes.Equal(attrs[stunAttrNonce], []byte("new-nonce")) {
			serverErr <- fmt.Errorf("retried refresh did not use new nonce")
			return
		}
		lifetime := make([]byte, 4)
		binary.BigEndian.PutUint32(lifetime, 600)
		if _, err := server.Write(stunBuildMsg(stunRefreshOK, tid, stunBuildAttr(stunAttrLifetime, lifetime))); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	if _, err := control.refreshAllocation(10 * time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestTurnControlRefreshInterval(t *testing.T) {
	if got := turnControlRefreshInterval(10*time.Minute, 2*time.Minute); got != 2*time.Minute {
		t.Fatalf("interval %s, want 2m", got)
	}
	if got := turnControlRefreshInterval(time.Minute, 2*time.Minute); got != 30*time.Second {
		t.Fatalf("interval %s, want 30s", got)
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
	conn := newTurnDataConn(upstream, ctrlClient)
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
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
}
