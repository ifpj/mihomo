package outbound

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/tls"
	"golang.org/x/text/secure/precis"
)

// STUN magic cookie (RFC 5389)
var stunMagicCookie = [4]byte{0x21, 0x12, 0xA4, 0x42}

// STUN/TURN message types
const (
	stunAllocateReq uint16 = 0x0003
	stunAllocateOK  uint16 = 0x0103
	stunAllocateErr uint16 = 0x0113
	stunRefreshReq  uint16 = 0x0004
	stunRefreshOK   uint16 = 0x0104
	stunRefreshErr  uint16 = 0x0114
	stunPermReq     uint16 = 0x0008
	stunPermOK      uint16 = 0x0108
	stunPermErr     uint16 = 0x0118
	stunConnReq     uint16 = 0x000A
	stunConnOK      uint16 = 0x010A
	stunConnErr     uint16 = 0x011A
	stunBindReq     uint16 = 0x000B
	stunBindOK      uint16 = 0x010B
	stunBindErr     uint16 = 0x011B
	stunSendInd     uint16 = 0x0016
	stunDataInd     uint16 = 0x0017
)

// STUN attribute types
const (
	stunAttrUsername           uint16 = 0x0006
	stunAttrMsgIntg            uint16 = 0x0008
	stunAttrErrCode            uint16 = 0x0009
	stunAttrLifetime           uint16 = 0x000D
	stunAttrXorPeer            uint16 = 0x0012
	stunAttrData               uint16 = 0x0013
	stunAttrRealm              uint16 = 0x0014
	stunAttrNonce              uint16 = 0x0015
	stunAttrXorRelay           uint16 = 0x0016
	stunAttrReqFamily          uint16 = 0x0017
	stunAttrReqTran            uint16 = 0x0019
	stunAttrMsgIntgSHA256      uint16 = 0x001C
	stunAttrPasswordAlgorithm  uint16 = 0x001D
	stunAttrUserHash           uint16 = 0x001E
	stunAttrConnID             uint16 = 0x002A
	stunAttrXorMap             uint16 = 0x0020
	stunAttrAdditionalFamily   uint16 = 0x8000
	stunAttrPasswordAlgorithms uint16 = 0x8002
)

const (
	turnDefaultAllocationLifetime = 10 * time.Minute
	turnPermissionLifetime        = 5 * time.Minute
	turnPermissionRefreshInterval = 2 * time.Minute
	turnPermissionSweepInterval   = time.Minute
	turnControlRequestTimeout     = 30 * time.Second
	turnAllocationDeleteTimeout   = time.Second
	turnServerErrorRetryInterval  = 100 * time.Millisecond
	turnServerErrorMaxRetries     = 2
	turnTLSSessionCacheSize       = 8
	turnTLSALPN                   = "stun.turn"
)

const (
	stunAddressFamilyIPv4 byte = 0x01
	stunAddressFamilyIPv6 byte = 0x02
)

const (
	stunPasswordAlgorithmMD5    uint16 = 0x0001
	stunPasswordAlgorithmSHA256 uint16 = 0x0002
)

type stunIntegrityAlgorithm uint8

const (
	stunIntegritySHA1 stunIntegrityAlgorithm = iota + 1
	stunIntegritySHA256
)

func (a stunIntegrityAlgorithm) attributeType() uint16 {
	if a == stunIntegritySHA256 {
		return stunAttrMsgIntgSHA256
	}
	return stunAttrMsgIntg
}

func (a stunIntegrityAlgorithm) newHash() hash.Hash {
	if a == stunIntegritySHA256 {
		return sha256.New()
	}
	return sha1.New()
}

type Turn struct {
	*Base
	option      *TurnOption
	user        string
	pass        string
	tlsConfig   *tls.Config
	dnsResolver resolver.Resolver

	dualAllocationUnsupported atomic.Bool
}

type TurnOption struct {
	BasicOption
	Name           string   `proxy:"name"`
	Server         string   `proxy:"server"`
	Port           int      `proxy:"port"`
	UserName       string   `proxy:"username,omitempty"`
	Password       string   `proxy:"password,omitempty"`
	TLS            bool     `proxy:"tls,omitempty"`
	SNI            string   `proxy:"sni,omitempty"`
	SkipCertVerify bool     `proxy:"skip-cert-verify,omitempty"`
	NameCertVerify string   `proxy:"name-cert-verify,omitempty"`
	Fingerprint    string   `proxy:"fingerprint,omitempty"`
	Certificate    string   `proxy:"certificate,omitempty"`
	PrivateKey     string   `proxy:"private-key,omitempty"`
	ALPN           []string `proxy:"alpn,omitempty"`
}

// DialContext implements C.ProxyAdapter
func (t *Turn) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	c, err := t.dialer.DialContext(ctx, "tcp", t.addr)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %w", t.addr, err)
	}
	defer func(c net.Conn) {
		safeConnClose(c, err)
	}(c)

	c, err = t.StreamConnContext(ctx, c, metadata)
	if err != nil {
		return nil, err
	}

	return NewConn(c, t), nil
}

// StreamConnContext performs the TURN handshake over an existing control connection.
// It returns a new net.Conn (the data connection) that is tunneled to the target.
func (t *Turn) StreamConnContext(ctx context.Context, c net.Conn, metadata *C.Metadata) (_ net.Conn, err error) {
	if ctx.Done() != nil {
		done := N.SetupContextForConn(ctx, c)
		defer done(&err)
	}
	c, err = t.wrapServerTLS(ctx, c)
	if err != nil {
		return nil, err
	}

	targetIP, err := t.resolveTargetIP(ctx, metadata)
	if err != nil {
		return nil, err
	}

	return t.turnConnect(ctx, c, targetIP, metadata.DstPort)
}

// ProxyInfo implements C.ProxyAdapter
func (t *Turn) ProxyInfo() C.ProxyInfo {
	info := t.Base.ProxyInfo()
	info.DialerProxy = t.option.DialerProxy
	return info
}

func (t *Turn) wrapServerTLS(ctx context.Context, conn net.Conn) (net.Conn, error) {
	if t.tlsConfig == nil {
		return conn, nil
	}
	tlsConn := tls.Client(conn, t.tlsConfig)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("turn: TLS handshake with %s: %w", t.addr, err)
	}
	return tlsConn, nil
}

func (t *Turn) dialServerContext(ctx context.Context) (net.Conn, error) {
	conn, err := t.dialer.DialContext(ctx, "tcp", t.addr)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %w", t.addr, err)
	}
	tlsConn, err := t.wrapServerTLS(ctx, conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return tlsConn, nil
}

// ListenPacketContext implements C.ProxyAdapter using TURN UDP allocation (RFC 5766).
func (t *Turn) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	if metadata != nil && !metadata.Resolved() {
		if err := t.ResolveUDP(ctx, metadata); err != nil {
			return nil, err
		}
	}
	requiredFamily, err := t.requiredAddressFamily(metadata)
	if err != nil {
		return nil, err
	}

	c, err := t.dialServerContext(ctx)
	if err != nil {
		return nil, err
	}

	pc, err := t.turnAllocateUDP(ctx, c, requiredFamily)
	if err != nil {
		c.Close()
		return nil, err
	}

	return NewPacketConn(pc, t), nil
}

// turnAllocateUDP performs TURN UDP allocation and returns a net.PacketConn.
func (t *Turn) turnAllocateUDP(ctx context.Context, ctrlConn net.Conn, requiredFamily byte) (net.PacketConn, error) {
	transportVal := []byte{17, 0, 0, 0} // UDP = protocol number 17
	control := newTurnControl(ctrlConn, t.user, t.pass)
	requestedFamily := byte(0)
	additionalFamily := byte(0)
	switch t.prefer {
	case C.IPv4Only:
		requestedFamily = stunAddressFamilyIPv4
	case C.IPv6Only:
		requestedFamily = stunAddressFamilyIPv6
	default:
		if requiredFamily == stunAddressFamilyIPv6 {
			// Request IPv6 directly for compatibility with RFC 6156 servers
			// that predate dual-family allocations.
			requestedFamily = stunAddressFamilyIPv6
		} else {
			// A UDP PacketConn can serve multiple peers, so request both relay
			// families when the server supports dual allocations.
			additionalFamily = stunAddressFamilyIPv6
		}
	}
	if additionalFamily != 0 && t.dualAllocationUnsupported.Load() {
		additionalFamily = 0
	}
	requestAllocation := func(requestedFamily, additionalFamily byte) (*stunMessage, error) {
		return control.request(ctx, stunAllocateReq, stunAllocateOK, stunAllocateErr, func([12]byte) [][]byte {
			attrs := [][]byte{stunBuildAttr(stunAttrReqTran, transportVal)}
			if requestedFamily != 0 {
				attrs = append(attrs, stunAddressFamilyAttr(stunAttrReqFamily, requestedFamily))
			}
			if additionalFamily != 0 {
				attrs = append(attrs, stunAddressFamilyAttr(stunAttrAdditionalFamily, additionalFamily))
			}
			return attrs
		})
	}
	response, err := requestAllocation(requestedFamily, additionalFamily)
	if err != nil && additionalFamily != 0 {
		var responseErr *turnResponseError
		if errors.As(err, &responseErr) && responseErr.code == 440 {
			// RFC 8656 servers can reject an ADDITIONAL-ADDRESS-FAMILY request
			// when dual allocations are disabled. Retry without address-family
			// attributes, which requests the default single IPv4 allocation.
			t.dualAllocationUnsupported.Store(true)
			response, err = requestAllocation(0, 0)
		}
	}
	if err != nil {
		_ = control.Close()
		return nil, fmt.Errorf("turn udp: allocate relay: %w", err)
	}
	allocation, err := validateAllocateResponse(response, requiredFamily)
	if err != nil {
		control.deleteAllocationBestEffort()
		_ = control.Close()
		return nil, fmt.Errorf("turn udp: invalid allocate response: %w", err)
	}

	pc := newTurnPacketConn(control, allocation.families)
	go pc.readLoop()
	go pc.maintain(allocation.lifetime)
	return pc, nil
}

type turnAddressFamilies uint8

const (
	turnAddressFamilyIPv4 turnAddressFamilies = 1 << iota
	turnAddressFamilyIPv6
)

func (f turnAddressFamilies) contains(family byte) bool {
	switch family {
	case stunAddressFamilyIPv4:
		return f&turnAddressFamilyIPv4 != 0
	case stunAddressFamilyIPv6:
		return f&turnAddressFamilyIPv6 != 0
	default:
		return false
	}
}

func (f *turnAddressFamilies) add(family byte) {
	switch family {
	case stunAddressFamilyIPv4:
		*f |= turnAddressFamilyIPv4
	case stunAddressFamilyIPv6:
		*f |= turnAddressFamilyIPv6
	}
}

type turnAllocation struct {
	lifetime time.Duration
	families turnAddressFamilies
}

const (
	stunSecurityFeaturePasswordAlgorithms byte = 0x80
	stunSecurityFeatureUsernameAnonymity  byte = 0x40
)

func stunNonceFeatures(nonce []byte) (features byte, hasCookie bool, err error) {
	const nonceCookiePrefix = "obMatJos2"
	if !bytesHasPrefix(nonce, []byte(nonceCookiePrefix)) {
		return 0, false, nil
	}
	if len(nonce) < len(nonceCookiePrefix)+4 {
		return 0, false, fmt.Errorf("turn: malformed authentication nonce cookie")
	}
	decoded, err := base64.StdEncoding.DecodeString(string(nonce[len(nonceCookiePrefix) : len(nonceCookiePrefix)+4]))
	if err != nil || len(decoded) != 3 {
		return 0, false, fmt.Errorf("turn: malformed authentication nonce cookie")
	}
	return decoded[0], true, nil
}

func bytesHasPrefix(value, prefix []byte) bool {
	return len(value) >= len(prefix) && hmac.Equal(value[:len(prefix)], prefix)
}

func stunPrepareOpaque(value, field string) (string, error) {
	prepared, err := precis.OpaqueString.String(value)
	if err != nil {
		return "", fmt.Errorf("turn: invalid authentication %s: %w", field, err)
	}
	return prepared, nil
}

func stunPasswordAlgorithmValue(algorithm uint16) []byte {
	value := make([]byte, 4)
	binary.BigEndian.PutUint16(value, algorithm)
	return value
}

func stunSelectPasswordAlgorithm(value []byte) (uint16, error) {
	var supportsMD5 bool
	var supportsSHA256 bool
	for offset := 0; offset < len(value); {
		if offset+4 > len(value) {
			return 0, fmt.Errorf("turn: malformed PASSWORD-ALGORITHMS")
		}
		algorithm := binary.BigEndian.Uint16(value[offset:])
		parameterLength := int(binary.BigEndian.Uint16(value[offset+2:]))
		paddedLength := parameterLength + (4-parameterLength%4)%4
		if offset+4+paddedLength > len(value) {
			return 0, fmt.Errorf("turn: malformed PASSWORD-ALGORITHMS parameters")
		}
		if parameterLength == 0 {
			switch algorithm {
			case stunPasswordAlgorithmMD5:
				supportsMD5 = true
			case stunPasswordAlgorithmSHA256:
				supportsSHA256 = true
			}
		}
		offset += 4 + paddedLength
	}
	// RFC 8656 requires TURN clients that support both algorithms to select
	// SHA-256 when the server offers both, regardless of list ordering.
	if supportsSHA256 {
		return stunPasswordAlgorithmSHA256, nil
	}
	if supportsMD5 {
		return stunPasswordAlgorithmMD5, nil
	}
	return 0, fmt.Errorf("turn: server offered no supported password algorithm")
}

func stunAddressFamilyForIP(ip net.IP) byte {
	if ip.To4() != nil {
		return stunAddressFamilyIPv4
	}
	if ip.To16() != nil {
		return stunAddressFamilyIPv6
	}
	return 0
}

func stunAddressFamilyName(family byte) string {
	if family == stunAddressFamilyIPv6 {
		return "IPv6"
	}
	return "IPv4"
}

func stunAddressFamilyAttr(attrType uint16, family byte) []byte {
	return stunBuildAttr(attrType, []byte{family, 0, 0, 0})
}

type turnUDPPacket struct {
	data []byte
	addr net.Addr
}

type turnPermission struct {
	ip         net.IP
	expiresAt  time.Time
	lastUsedAt time.Time
	refreshing bool
	ready      chan struct{}
	err        error
}

// turnPacketConn implements net.PacketConn over a TURN UDP allocation.
// It uses Send Indication (0x0016) to send and receives Data Indication (0x0017).
type turnPacketConn struct {
	control   *turnControl
	families  turnAddressFamilies
	recvCh    chan turnUDPPacket
	closed    chan struct{}
	closeOnce sync.Once

	errMu       sync.RWMutex
	terminalErr error

	permsMu sync.Mutex
	perms   map[string]*turnPermission

	deadlineMu          sync.Mutex
	readDeadline        time.Time
	writeDeadline       time.Time
	readDeadlineChanged chan struct{}
}

func newTurnPacketConn(control *turnControl, families turnAddressFamilies) *turnPacketConn {
	return &turnPacketConn{
		control:             control,
		families:            families,
		recvCh:              make(chan turnUDPPacket, 64),
		closed:              make(chan struct{}),
		perms:               make(map[string]*turnPermission),
		readDeadlineChanged: make(chan struct{}),
	}
}

func (p *turnPacketConn) readLoop() {
	for {
		select {
		case <-p.closed:
			return
		case <-p.control.done:
			select {
			case <-p.closed:
				return
			default:
			}
			p.closeWithError(fmt.Errorf("turn udp: %w", p.control.Err()))
			return
		case msg := <-p.control.indications:
			if msg.messageType != stunDataInd {
				continue
			}
			peerVal := msg.attr(stunAttrXorPeer)
			data := msg.attr(stunAttrData)
			if data == nil {
				continue
			}
			ip, port := stunParseXorPeerAddr(peerVal, msg.transactionID)
			if ip == nil || !p.touchPermission(ip) {
				continue
			}
			buf := make([]byte, len(data))
			copy(buf, data)
			select {
			case p.recvCh <- turnUDPPacket{data: buf, addr: &net.UDPAddr{IP: ip, Port: int(port)}}:
			case <-p.closed:
				return
			}
		}
	}
}

func (p *turnPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("turn udp: unsupported addr type")
	}
	if udpAddr.Port <= 0 || udpAddr.Port > 65535 {
		return 0, fmt.Errorf("turn udp: invalid peer port %d", udpAddr.Port)
	}
	targetIP := udpAddr.IP
	family := stunAddressFamilyForIP(targetIP)
	if family == 0 {
		return 0, fmt.Errorf("turn udp: invalid peer address")
	}
	if !p.families.contains(family) {
		return 0, fmt.Errorf("turn udp: no %s relay allocation", stunAddressFamilyName(family))
	}
	if family == stunAddressFamilyIPv4 {
		targetIP = targetIP.To4()
	} else {
		targetIP = targetIP.To16()
	}
	if len(b) > 65535 {
		return 0, fmt.Errorf("turn udp: payload too large: %d", len(b))
	}

	ctx, cancel, err := p.writeContext()
	if err != nil {
		return 0, err
	}
	defer cancel()
	if err := p.ensurePermission(ctx, targetIP, false); err != nil {
		return 0, normalizePacketDeadlineError(err)
	}

	tid := stunNewTxnID()
	peerVal := stunXorPeerAddr(targetIP, uint16(udpAddr.Port), tid)
	if peerVal == nil {
		return 0, fmt.Errorf("turn udp: unsupported peer address")
	}
	attrs := [][]byte{
		stunBuildAttr(stunAttrXorPeer, peerVal),
		stunBuildAttr(stunAttrData, b),
	}
	bodyLen := 0
	for _, attr := range attrs {
		bodyLen += len(attr)
	}
	if bodyLen > 65535 {
		return 0, fmt.Errorf("turn udp: payload too large for STUN message: %d", len(b))
	}
	msg := stunBuildMsg(stunSendInd, tid, attrs...) // Send Indication: no MESSAGE-INTEGRITY per RFC 5766
	if err := p.control.writeMessage(ctx, msg); err != nil {
		return 0, normalizePacketDeadlineError(err)
	}
	return len(b), nil
}

func (p *turnPacketConn) ensurePermission(ctx context.Context, ip net.IP, force bool) error {
	ip = append(net.IP(nil), ip...)
	key := ip.String()
	for {
		now := time.Now()
		p.permsMu.Lock()
		permission := p.perms[key]
		if permission != nil && !force && permission.err == nil && permission.expiresAt.After(now) {
			permission.lastUsedAt = now
			p.permsMu.Unlock()
			return nil
		}
		if permission != nil && permission.refreshing {
			ready := permission.ready
			p.permsMu.Unlock()
			select {
			case <-ready:
				p.permsMu.Lock()
				err := permission.err
				valid := err == nil && permission.expiresAt.After(time.Now())
				if valid {
					permission.lastUsedAt = time.Now()
				}
				p.permsMu.Unlock()
				if err != nil {
					return err
				}
				if valid {
					return nil
				}
				force = false
				continue
			case <-ctx.Done():
				return ctx.Err()
			case <-p.closed:
				return net.ErrClosed
			}
		}
		if permission == nil {
			permission = &turnPermission{ip: ip}
			p.perms[key] = permission
		}
		permission.refreshing = true
		permission.ready = make(chan struct{})
		wasValid := permission.err == nil && permission.expiresAt.After(now)
		if !force {
			permission.lastUsedAt = now
		}
		p.permsMu.Unlock()

		err := p.control.refreshPermission(ctx, ip, 0)
		p.permsMu.Lock()
		permission.refreshing = false
		if err == nil {
			permission.err = nil
			permission.expiresAt = time.Now().Add(turnPermissionLifetime)
		} else if !wasValid || !permission.expiresAt.After(time.Now()) {
			permission.err = err
		}
		close(permission.ready)
		p.permsMu.Unlock()
		return err
	}
}

func (p *turnPacketConn) touchPermission(ip net.IP) bool {
	p.permsMu.Lock()
	defer p.permsMu.Unlock()
	permission := p.perms[ip.String()]
	if permission == nil || permission.err != nil || !permission.expiresAt.After(time.Now()) {
		return false
	}
	permission.lastUsedAt = time.Now()
	return true
}

func (p *turnPacketConn) maintain(lifetime time.Duration) {
	allocationTimer := time.NewTimer(turnControlRefreshInterval(lifetime, 0))
	permissionTicker := time.NewTicker(turnPermissionSweepInterval)
	defer allocationTimer.Stop()
	defer permissionTicker.Stop()
	for {
		select {
		case <-p.closed:
			return
		case <-p.control.done:
			select {
			case <-p.closed:
				return
			default:
			}
			p.closeWithError(fmt.Errorf("turn udp: %w", p.control.Err()))
			return
		case <-allocationTimer.C:
			refreshed, err := p.control.refreshAllocation(context.Background(), lifetime)
			if err != nil {
				p.closeWithError(fmt.Errorf("turn udp: refresh allocation: %w", err))
				return
			}
			lifetime = refreshed
			allocationTimer.Reset(turnControlRefreshInterval(lifetime, 0))
		case <-permissionTicker.C:
			p.refreshActivePermissions()
		}
	}
}

func (p *turnPacketConn) refreshActivePermissions() {
	now := time.Now()
	var refresh []net.IP
	p.permsMu.Lock()
	for key, permission := range p.perms {
		if now.Sub(permission.lastUsedAt) >= turnPermissionLifetime {
			if !permission.refreshing {
				delete(p.perms, key)
			}
			continue
		}
		if !permission.refreshing && permission.expiresAt.Sub(now) <= turnPermissionRefreshInterval {
			refresh = append(refresh, append(net.IP(nil), permission.ip...))
		}
	}
	p.permsMu.Unlock()
	for _, ip := range refresh {
		ctx, cancel := context.WithTimeout(context.Background(), turnControlRequestTimeout)
		_ = p.ensurePermission(ctx, ip, true)
		cancel()
	}
}

func (p *turnPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		deadline, changed := p.readDeadlineSnapshot()
		var timer *time.Timer
		var timeout <-chan time.Time
		if !deadline.IsZero() {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(remaining)
			timeout = timer.C
		}
		select {
		case pkt := <-p.recvCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(b, pkt.data)
			return n, pkt.addr, nil
		case <-p.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, p.closedError()
		case <-timeout:
			return 0, nil, os.ErrDeadlineExceeded
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (p *turnPacketConn) Close() error {
	p.close(nil)
	return nil
}

func (p *turnPacketConn) closeWithError(err error) {
	p.close(err)
}

func (p *turnPacketConn) close(err error) {
	if err != nil {
		p.errMu.Lock()
		if p.terminalErr == nil {
			p.terminalErr = err
		}
		p.errMu.Unlock()
	}
	p.closeOnce.Do(func() {
		close(p.closed)
		p.control.deleteAllocationBestEffort()
		_ = p.control.Close()
	})
}

func (p *turnPacketConn) closedError() error {
	p.errMu.RLock()
	err := p.terminalErr
	p.errMu.RUnlock()
	if err != nil {
		return err
	}
	return net.ErrClosed
}

func (p *turnPacketConn) readDeadlineSnapshot() (time.Time, <-chan struct{}) {
	p.deadlineMu.Lock()
	defer p.deadlineMu.Unlock()
	return p.readDeadline, p.readDeadlineChanged
}

func (p *turnPacketConn) writeContext() (context.Context, context.CancelFunc, error) {
	p.deadlineMu.Lock()
	deadline := p.writeDeadline
	p.deadlineMu.Unlock()
	if !deadline.IsZero() {
		if !deadline.After(time.Now()) {
			return nil, nil, os.ErrDeadlineExceeded
		}
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		return ctx, cancel, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	return ctx, cancel, nil
}

func normalizePacketDeadlineError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return os.ErrDeadlineExceeded
	}
	return err
}

func (p *turnPacketConn) LocalAddr() net.Addr { return p.control.conn.LocalAddr() }

func (p *turnPacketConn) SetDeadline(t time.Time) error {
	_ = p.SetReadDeadline(t)
	return p.SetWriteDeadline(t)
}

func (p *turnPacketConn) SetReadDeadline(t time.Time) error {
	p.deadlineMu.Lock()
	p.readDeadline = t
	close(p.readDeadlineChanged)
	p.readDeadlineChanged = make(chan struct{})
	p.deadlineMu.Unlock()
	return nil
}

func (p *turnPacketConn) SetWriteDeadline(t time.Time) error {
	p.deadlineMu.Lock()
	p.writeDeadline = t
	p.deadlineMu.Unlock()
	return nil
}

func NewTurn(option TurnOption) (*Turn, error) {
	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	var tlsConfig *tls.Config
	if option.TLS {
		serverName := option.Server
		if option.SNI != "" {
			serverName = option.SNI
		}
		alpn := option.ALPN
		if len(alpn) == 0 {
			alpn = []string{turnTLSALPN}
		}
		var err error
		tlsConfig, err = ca.GetTLSConfig(ca.Option{
			TLSConfig: &tls.Config{
				ServerName:         serverName,
				InsecureSkipVerify: option.SkipCertVerify,
				NextProtos:         append([]string(nil), alpn...),
				ClientSessionCache: tls.NewLRUClientSessionCache(turnTLSSessionCacheSize),
			},
			Fingerprint:    option.Fingerprint,
			NameCertVerify: option.NameCertVerify,
			Certificate:    option.Certificate,
			PrivateKey:     option.PrivateKey,
		})
		if err != nil {
			return nil, fmt.Errorf("turn: TLS configuration: %w", err)
		}
	}

	outbound := &Turn{
		Base: &Base{
			name:   option.Name,
			addr:   addr,
			tp:     C.Turn,
			udp:    true,
			pdName: option.ProviderName,
			tfo:    option.TFO,
			mpTcp:  option.MPTCP,
			iface:  option.Interface,
			rmark:  option.RoutingMark,
			prefer: option.IPVersion,
		},
		option:    &option,
		user:      option.UserName,
		pass:      option.Password,
		tlsConfig: tlsConfig,
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())

	// Create a dedicated DNS resolver that routes queries through this TURN
	// instance's own UDP relay, so target domains are resolved from the TURN
	// server's network (trusted, unpolluted). Match the DNS server transport
	// family to ip-version; otherwise an IPv6-only allocation could not reach
	// an IPv4 DNS server to resolve the actual target.
	dnsServers := []dns.NameServer{
		{Addr: "1.1.1.1:53", ProxyAdapter: outbound},
		{Addr: "8.8.8.8:53", ProxyAdapter: outbound},
	}
	if option.IPVersion == C.IPv6Only {
		dnsServers = []dns.NameServer{
			{Addr: "[2606:4700:4700::1111]:53", ProxyAdapter: outbound},
			{Addr: "[2001:4860:4860::8888]:53", ProxyAdapter: outbound},
		}
	} else if option.IPVersion == C.IPv6Prefer {
		dnsServers = append([]dns.NameServer{
			{Addr: "[2606:4700:4700::1111]:53", ProxyAdapter: outbound},
			{Addr: "[2001:4860:4860::8888]:53", ProxyAdapter: outbound},
		}, dnsServers...)
	}
	rs := dns.NewResolver(dns.Config{
		Main: dnsServers,
		IPv6: true,
	})
	outbound.dnsResolver = rs.Resolver

	return outbound, nil
}

func (t *Turn) requiredAddressFamily(metadata *C.Metadata) (byte, error) {
	requiredFamily := byte(0)
	if metadata != nil && metadata.Resolved() {
		requiredFamily = stunAddressFamilyForIP(metadata.DstIP.AsSlice())
		if requiredFamily == 0 {
			return 0, fmt.Errorf("turn: invalid target address")
		}
	}

	switch t.prefer {
	case C.IPv4Only:
		if requiredFamily == stunAddressFamilyIPv6 {
			return 0, fmt.Errorf("turn: IPv6 target conflicts with ip-version %s", t.prefer)
		}
		return stunAddressFamilyIPv4, nil
	case C.IPv6Only:
		if requiredFamily == stunAddressFamilyIPv4 {
			return 0, fmt.Errorf("turn: IPv4 target conflicts with ip-version %s", t.prefer)
		}
		return stunAddressFamilyIPv6, nil
	default:
		return requiredFamily, nil
	}
}

// ResolveUDP resolves target names through the TURN instance's own relay and
// applies the same address-family preference used by TCP targets.
func (t *Turn) ResolveUDP(ctx context.Context, metadata *C.Metadata) error {
	if metadata == nil {
		return fmt.Errorf("turn: missing UDP target")
	}
	if !metadata.Resolved() {
		ip, err := resolveIPWithResolver(ctx, metadata.Host, t.prefer, t.dnsResolver)
		if err != nil {
			return fmt.Errorf("turn: resolve UDP target %s: %w", metadata.Host, err)
		}
		metadata.DstIP = ip
	}
	_, err := t.requiredAddressFamily(metadata)
	return err
}

// resolveTargetIP resolves the target address from metadata to a net.IP.
// When the target is not yet resolved, it uses the TURN instance's own DNS
// resolver which routes queries through the TURN UDP relay to public resolvers,
// avoiding local DNS pollution.
func (t *Turn) resolveTargetIP(ctx context.Context, metadata *C.Metadata) (net.IP, error) {
	if metadata == nil {
		return nil, fmt.Errorf("turn: missing TCP target")
	}
	if metadata.Resolved() {
		if _, err := t.requiredAddressFamily(metadata); err != nil {
			return nil, err
		}
		return metadata.DstIP.AsSlice(), nil
	}
	ip, err := resolveIPWithResolver(ctx, metadata.Host, t.prefer, t.dnsResolver)
	if err != nil {
		return nil, fmt.Errorf("turn: resolve target %s: %w", metadata.Host, err)
	}
	return ip.AsSlice(), nil
}

// turnConnect performs the full TURN TCP Connect handshake (RFC 6062).
//
// Protocol flow:
//  1. Allocate Request, with a long-term credential retry when challenged
//  2. CreatePermission, followed by Connect after each preceding success
//  3. Open data connection and bind it with the returned CONNECTION-ID
//  4. Data connection becomes a transparent TCP tunnel
func (t *Turn) turnConnect(ctx context.Context, ctrlConn net.Conn, targetIP net.IP, targetPort uint16) (net.Conn, error) {
	targetFamily := stunAddressFamilyForIP(targetIP)
	if targetFamily == 0 {
		return nil, fmt.Errorf("turn: invalid target address")
	}
	transportVal := []byte{6, 0, 0, 0} // TCP = protocol number 6
	control := newTurnControl(ctrlConn, t.user, t.pass)
	allocated := false
	connected := false
	defer func() {
		if !connected {
			if allocated {
				control.deleteAllocationBestEffort()
			}
			_ = control.Close()
		}
	}()

	allocateResponse, err := control.request(ctx, stunAllocateReq, stunAllocateOK, stunAllocateErr, func([12]byte) [][]byte {
		attrs := [][]byte{stunBuildAttr(stunAttrReqTran, transportVal)}
		if targetFamily == stunAddressFamilyIPv6 {
			attrs = append(attrs, stunAddressFamilyAttr(stunAttrReqFamily, targetFamily))
		}
		return attrs
	})
	if err != nil {
		return nil, fmt.Errorf("turn: allocate TCP relay: %w", err)
	}
	allocated = true
	allocation, err := validateAllocateResponse(allocateResponse, targetFamily)
	if err != nil {
		return nil, fmt.Errorf("turn: invalid allocate response: %w", err)
	}
	if err := control.refreshPermission(ctx, targetIP, targetPort); err != nil {
		return nil, fmt.Errorf("turn: create permission: %w", err)
	}

	connectResponse, err := control.request(ctx, stunConnReq, stunConnOK, stunConnErr, func(tid [12]byte) [][]byte {
		peer := stunXorPeerAddr(targetIP, targetPort, tid)
		if peer == nil {
			return nil
		}
		return [][]byte{stunBuildAttr(stunAttrXorPeer, peer)}
	})
	if err != nil {
		return nil, fmt.Errorf("turn: connect peer: %w", err)
	}
	connID := connectResponse.attr(stunAttrConnID)
	if len(connID) != 4 {
		return nil, fmt.Errorf("turn: missing CONNECTION-ID in connect response")
	}

	// Step 2: Open data connection and perform ConnectionBind
	dataConn, err := t.dialServerContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("turn: dial data connection: %w", err)
	}

	if err := control.bindDataConnection(ctx, dataConn, connID); err != nil {
		dataConn.Close()
		return nil, err
	}

	// Clear deadline - data connection is now a transparent TCP tunnel
	dataConn.SetDeadline(time.Time{})

	conn := newTurnDataConn(dataConn, control)
	go control.runTCP(conn, allocation.lifetime, append(net.IP(nil), targetIP...), targetPort)
	connected = true
	return conn, nil
}

func validateAllocateResponse(response *stunMessage, requiredFamily byte) (turnAllocation, error) {
	lifetimeValue := response.attr(stunAttrLifetime)
	if len(lifetimeValue) != 4 {
		return turnAllocation{}, fmt.Errorf("missing valid LIFETIME")
	}
	lifetime := stunParseLifetimeValue(lifetimeValue, 0)
	if lifetime <= 0 {
		return turnAllocation{}, fmt.Errorf("invalid zero LIFETIME")
	}

	relayed := response.attrs(stunAttrXorRelay)
	if len(relayed) == 0 {
		return turnAllocation{}, fmt.Errorf("missing XOR-RELAYED-ADDRESS")
	}
	var families turnAddressFamilies
	for _, value := range relayed {
		ip, _ := stunParseXorPeerAddr(value, response.transactionID)
		family := stunAddressFamilyForIP(ip)
		if family == 0 {
			return turnAllocation{}, fmt.Errorf("invalid XOR-RELAYED-ADDRESS")
		}
		families.add(family)
	}
	if requiredFamily != 0 && !families.contains(requiredFamily) {
		return turnAllocation{}, fmt.Errorf("missing %s XOR-RELAYED-ADDRESS", stunAddressFamilyName(requiredFamily))
	}
	if ip, _ := stunParseXorPeerAddr(response.attr(stunAttrXorMap), response.transactionID); stunAddressFamilyForIP(ip) == 0 {
		return turnAllocation{}, fmt.Errorf("missing or invalid XOR-MAPPED-ADDRESS")
	}
	return turnAllocation{lifetime: lifetime, families: families}, nil
}

type turnControl struct {
	conn net.Conn
	user string
	pass string

	requestMu          sync.Mutex
	authUsername       string
	authPassword       string
	realm              string
	nonce              []byte
	key                []byte
	passwordAlgorithm  uint16
	passwordAlgorithms []byte
	useUserHash        bool
	securityFeatures   byte
	integrity          stunIntegrityAlgorithm

	writeMu sync.Mutex

	pendingMu sync.Mutex
	pending   map[[12]byte]chan *stunMessage

	indications chan *stunMessage
	done        chan struct{}
	closeOnce   sync.Once
	closeErr    error
	errMu       sync.RWMutex
	err         error
}

func newTurnControl(conn net.Conn, user, pass string) *turnControl {
	control := &turnControl{
		conn:        conn,
		user:        user,
		pass:        pass,
		pending:     make(map[[12]byte]chan *stunMessage),
		indications: make(chan *stunMessage, 64),
		done:        make(chan struct{}),
	}
	go control.readLoop()
	return control
}

func (c *turnControl) readLoop() {
	for {
		msg, err := stunReadMessage(c.conn)
		if err != nil {
			c.closeWithError(fmt.Errorf("read control connection: %w", err))
			return
		}

		class := stunMessageClass(msg.messageType)
		c.pendingMu.Lock()
		responseCh := c.pending[msg.transactionID]
		c.pendingMu.Unlock()
		if responseCh != nil && (class == stunClassSuccessResponse || class == stunClassErrorResponse) {
			select {
			case responseCh <- msg:
			default:
			}
			continue
		}

		if class == stunClassIndication {
			select {
			case c.indications <- msg:
			default:
				// TURN data indications are datagrams and may be dropped under backpressure.
			}
		}
	}
}

func (c *turnControl) authAttrsLocked() [][]byte {
	if c.key == nil {
		return nil
	}
	identityType := stunAttrUsername
	identity := []byte(c.authUsername)
	if c.useUserHash {
		identityType = stunAttrUserHash
		hash := sha256.Sum256([]byte(c.authUsername + ":" + c.realm))
		identity = hash[:]
	}
	attrs := [][]byte{
		stunBuildAttr(identityType, identity),
		stunBuildAttr(stunAttrRealm, []byte(c.realm)),
		stunBuildAttr(stunAttrNonce, c.nonce),
	}
	if len(c.passwordAlgorithms) > 0 {
		attrs = append(attrs,
			stunBuildAttr(stunAttrPasswordAlgorithms, c.passwordAlgorithms),
			stunBuildAttr(stunAttrPasswordAlgorithm, stunPasswordAlgorithmValue(c.passwordAlgorithm)),
		)
	}
	return attrs
}

func (c *turnControl) updateAuthLocked(msg *stunMessage) error {
	if c.user == "" {
		return fmt.Errorf("turn: server requested authentication without configured credentials")
	}
	realm := msg.attr(stunAttrRealm)
	if len(realm) == 0 {
		realm = []byte(c.realm)
	}
	nonce := msg.attr(stunAttrNonce)
	if len(realm) == 0 || len(nonce) == 0 {
		return fmt.Errorf("turn: authentication challenge missing realm or nonce")
	}
	if !utf8.Valid(nonce) || utf8.RuneCount(nonce) >= 128 {
		return fmt.Errorf("turn: authentication nonce is invalid or too long")
	}
	username, err := stunPrepareOpaque(c.user, "username")
	if err != nil {
		return err
	}
	if len(username) >= 509 {
		return fmt.Errorf("turn: authentication username is too long")
	}
	preparedRealm, err := stunPrepareOpaque(string(realm), "realm")
	if err != nil {
		return err
	}
	if utf8.RuneCountInString(preparedRealm) >= 128 {
		return fmt.Errorf("turn: authentication realm is too long")
	}
	password, err := stunPrepareOpaque(c.pass, "password")
	if err != nil {
		return err
	}
	features, hasCookie, err := stunNonceFeatures(nonce)
	if err != nil {
		return err
	}
	passwordAlgorithms := msg.attr(stunAttrPasswordAlgorithms)
	if hasCookie && features&stunSecurityFeaturePasswordAlgorithms != 0 && passwordAlgorithms == nil {
		return fmt.Errorf("turn: authentication challenge omitted PASSWORD-ALGORITHMS required by nonce")
	}
	if c.key != nil && c.securityFeatures&^features != 0 {
		return fmt.Errorf("turn: authentication challenge attempted a security feature downgrade")
	}
	if c.key != nil && len(c.passwordAlgorithms) > 0 && passwordAlgorithms == nil {
		return fmt.Errorf("turn: authentication challenge attempted a password algorithm downgrade")
	}

	passwordAlgorithm := stunPasswordAlgorithmMD5
	integrity := stunIntegritySHA1
	if passwordAlgorithms != nil {
		passwordAlgorithm, err = stunSelectPasswordAlgorithm(passwordAlgorithms)
		if err != nil {
			return err
		}
		integrity = stunIntegritySHA256
	}

	c.authUsername = username
	c.authPassword = password
	c.realm = preparedRealm
	c.nonce = append(c.nonce[:0], nonce...)
	c.passwordAlgorithm = passwordAlgorithm
	c.passwordAlgorithms = append(c.passwordAlgorithms[:0], passwordAlgorithms...)
	c.useUserHash = hasCookie && features&stunSecurityFeatureUsernameAnonymity != 0
	c.securityFeatures = features
	c.integrity = integrity
	keyInput := []byte(c.authUsername + ":" + c.realm + ":" + c.authPassword)
	if passwordAlgorithm == stunPasswordAlgorithmSHA256 {
		hash := sha256.Sum256(keyInput)
		c.key = append(c.key[:0], hash[:]...)
	} else {
		hash := md5.Sum(keyInput)
		c.key = append(c.key[:0], hash[:]...)
	}
	return nil
}

type turnResponseError struct {
	requestType uint16
	code        int
}

func (e *turnResponseError) Error() string {
	return fmt.Sprintf("turn: control request 0x%04x failed (%d)", e.requestType, e.code)
}

func waitTurnServerErrorRetry(ctx context.Context, retry int) error {
	timer := time.NewTimer(turnServerErrorRetryInterval << retry)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *turnControl) request(ctx context.Context, requestType, successType, errorType uint16, buildAttrs func([12]byte) [][]byte) (*stunMessage, error) {
	c.requestMu.Lock()
	defer c.requestMu.Unlock()
	return c.requestLocked(ctx, requestType, successType, errorType, buildAttrs)
}

func (c *turnControl) requestLocked(ctx context.Context, requestType, successType, errorType uint16, buildAttrs func([12]byte) [][]byte) (*stunMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, turnControlRequestTimeout)
	defer cancel()
	authRetries := 0
	serverErrorRetries := 0
	for {
		tid := stunNewTxnID()
		attrs := buildAttrs(tid)
		authenticated := c.key != nil
		if authenticated {
			attrs = append(attrs, c.authAttrsLocked()...)
		}
		request := stunBuildMsg(requestType, tid, attrs...)
		key := append([]byte(nil), c.key...)
		integrity := c.integrity
		if integrity == 0 {
			integrity = stunIntegritySHA1
		}
		if authenticated {
			request = stunSignWithIntegrity(request, key, integrity)
		}

		response, err := c.roundTripLocked(ctx, tid, request)
		if err != nil {
			return nil, fmt.Errorf("turn: control request 0x%04x: %w", requestType, err)
		}
		responseCode := 0
		if response.messageType == errorType {
			responseCode = stunParseErrCode(response.attr(stunAttrErrCode))
		}
		if authenticated {
			if err := response.verifyIntegrity(key, integrity); err != nil &&
				!(response.messageType == errorType && (responseCode == 401 || responseCode == 438) && !response.hasIntegrity()) {
				return nil, fmt.Errorf("turn: response integrity for request 0x%04x: %w", requestType, err)
			}
		}

		switch response.messageType {
		case successType:
			return response, nil
		case errorType:
			if responseCode == 401 && authenticated {
				return nil, &turnResponseError{requestType: requestType, code: responseCode}
			}
			if (responseCode == 401 || responseCode == 438) && authRetries < 2 {
				if err := c.updateAuthLocked(response); err != nil {
					return nil, err
				}
				authRetries++
				continue
			}
			if responseCode == 500 && serverErrorRetries < turnServerErrorMaxRetries {
				if err := waitTurnServerErrorRetry(ctx, serverErrorRetries); err != nil {
					return nil, fmt.Errorf("turn: control request 0x%04x retry after server error: %w", requestType, err)
				}
				serverErrorRetries++
				continue
			}
			return nil, &turnResponseError{requestType: requestType, code: responseCode}
		default:
			return nil, fmt.Errorf("turn: unexpected control response 0x%04x for request 0x%04x", response.messageType, requestType)
		}
	}
}

func (c *turnControl) roundTripLocked(ctx context.Context, tid [12]byte, request []byte) (*stunMessage, error) {
	responseCh := make(chan *stunMessage, 1)
	c.pendingMu.Lock()
	c.pending[tid] = responseCh
	c.pendingMu.Unlock()
	defer func() {
		c.pendingMu.Lock()
		delete(c.pending, tid)
		c.pendingMu.Unlock()
	}()

	if err := c.writeMessage(ctx, request); err != nil {
		return nil, err
	}
	select {
	case response := <-responseCh:
		return response, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, c.Err()
	}
}

func (c *turnControl) writeMessage(ctx context.Context, message []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	deadline := time.Now().Add(turnControlRequestTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := c.conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	defer c.conn.SetWriteDeadline(time.Time{})
	for len(message) > 0 {
		n, err := c.conn.Write(message)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
		message = message[n:]
	}
	return nil
}

func (c *turnControl) Close() error {
	c.closeOnce.Do(func() {
		close(c.done)
		c.closeErr = c.conn.Close()
	})
	return c.closeErr
}

func (c *turnControl) closeWithError(err error) {
	c.errMu.Lock()
	if c.err == nil {
		c.err = err
	}
	c.errMu.Unlock()
	_ = c.Close()
}

func (c *turnControl) Err() error {
	c.errMu.RLock()
	err := c.err
	c.errMu.RUnlock()
	if err != nil {
		return err
	}
	return net.ErrClosed
}

func (c *turnControl) refreshAllocation(ctx context.Context, lifetime time.Duration) (time.Duration, error) {
	if lifetime <= 0 {
		lifetime = turnDefaultAllocationLifetime
	}
	lifetimeValue := make([]byte, 4)
	binary.BigEndian.PutUint32(lifetimeValue, uint32(lifetime/time.Second))
	response, err := c.request(ctx, stunRefreshReq, stunRefreshOK, stunRefreshErr, func([12]byte) [][]byte {
		return [][]byte{stunBuildAttr(stunAttrLifetime, lifetimeValue)}
	})
	if err != nil {
		return 0, err
	}
	value := response.attr(stunAttrLifetime)
	if len(value) != 4 {
		return 0, fmt.Errorf("turn: refresh response missing valid LIFETIME")
	}
	refreshed := stunParseLifetimeValue(value, 0)
	if refreshed <= 0 {
		return 0, fmt.Errorf("turn: allocation was deleted during refresh")
	}
	return refreshed, nil
}

func (c *turnControl) deleteAllocationBestEffort() {
	select {
	case <-c.done:
		return
	default:
	}
	if !c.requestMu.TryLock() {
		return
	}
	defer c.requestMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), turnAllocationDeleteTimeout)
	defer cancel()
	zeroLifetime := []byte{0, 0, 0, 0}
	response, err := c.requestLocked(ctx, stunRefreshReq, stunRefreshOK, stunRefreshErr, func([12]byte) [][]byte {
		return [][]byte{stunBuildAttr(stunAttrLifetime, zeroLifetime)}
	})
	if err != nil {
		var responseErr *turnResponseError
		if errors.As(err, &responseErr) && responseErr.code == 437 {
			return
		}
		return
	}
	lifetime := response.attr(stunAttrLifetime)
	if len(lifetime) != 4 || binary.BigEndian.Uint32(lifetime) != 0 {
		return
	}
}

func (c *turnControl) refreshPermission(ctx context.Context, targetIP net.IP, targetPort uint16) error {
	_, err := c.request(ctx, stunPermReq, stunPermOK, stunPermErr, func(tid [12]byte) [][]byte {
		peer := stunXorPeerAddr(targetIP, targetPort, tid)
		if peer == nil {
			return nil
		}
		return [][]byte{stunBuildAttr(stunAttrXorPeer, peer)}
	})
	return err
}

func (c *turnControl) bindDataConnection(ctx context.Context, dataConn net.Conn, connID []byte) error {
	c.requestMu.Lock()
	defer c.requestMu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, turnControlRequestTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := dataConn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("turn: set connection bind deadline: %w", err)
	}
	defer dataConn.SetDeadline(time.Time{})

	authRetries := 0
	serverErrorRetries := 0
retry:
	for {
		tid := stunNewTxnID()
		attrs := [][]byte{stunBuildAttr(stunAttrConnID, connID)}
		authenticated := c.key != nil
		if authenticated {
			attrs = append(attrs, c.authAttrsLocked()...)
		}
		request := stunBuildMsg(stunBindReq, tid, attrs...)
		key := append([]byte(nil), c.key...)
		integrity := c.integrity
		if integrity == 0 {
			integrity = stunIntegritySHA1
		}
		if authenticated {
			request = stunSignWithIntegrity(request, key, integrity)
		}
		if err := writeAll(dataConn, request); err != nil {
			return fmt.Errorf("turn: send connection bind: %w", err)
		}

		for {
			response, err := stunReadMessage(dataConn)
			if err != nil {
				return fmt.Errorf("turn: read connection bind: %w", err)
			}
			if response.transactionID != tid {
				continue
			}
			responseCode := 0
			if response.messageType == stunBindErr {
				responseCode = stunParseErrCode(response.attr(stunAttrErrCode))
			}
			if authenticated {
				if err := response.verifyIntegrity(key, integrity); err != nil &&
					!(response.messageType == stunBindErr && (responseCode == 401 || responseCode == 438) && !response.hasIntegrity()) {
					return fmt.Errorf("turn: connection bind response integrity: %w", err)
				}
			}
			switch response.messageType {
			case stunBindOK:
				return nil
			case stunBindErr:
				if responseCode == 401 && authenticated {
					return fmt.Errorf("turn: connection bind failed (%d)", responseCode)
				}
				if (responseCode == 401 || responseCode == 438) && authRetries < 2 {
					if err := c.updateAuthLocked(response); err != nil {
						return err
					}
					authRetries++
					continue retry
				}
				if responseCode == 500 && serverErrorRetries < turnServerErrorMaxRetries {
					if err := waitTurnServerErrorRetry(ctx, serverErrorRetries); err != nil {
						return fmt.Errorf("turn: connection bind retry after server error: %w", err)
					}
					serverErrorRetries++
					continue retry
				}
				return fmt.Errorf("turn: connection bind failed (%d)", responseCode)
			default:
				return fmt.Errorf("turn: unexpected connection bind response 0x%04x", response.messageType)
			}
		}
	}
}

func writeAll(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
		data = data[n:]
	}
	return nil
}

func (c *turnControl) runTCP(conn *turnDataConn, lifetime time.Duration, targetIP net.IP, targetPort uint16) {
	timer := time.NewTimer(turnControlRefreshInterval(lifetime, turnPermissionRefreshInterval))
	defer timer.Stop()
	for {
		select {
		case <-conn.done:
			return
		case <-c.done:
			select {
			case <-conn.done:
				return
			default:
				conn.closeWithControlError(c.Err())
				return
			}
		case <-timer.C:
			refreshedLifetime, err := c.refreshAllocation(context.Background(), lifetime)
			if err == nil {
				err = c.refreshPermission(context.Background(), targetIP, targetPort)
			}
			if err != nil {
				conn.closeWithControlError(err)
				return
			}
			lifetime = refreshedLifetime
			timer.Reset(turnControlRefreshInterval(lifetime, turnPermissionRefreshInterval))
		}
	}
}

func turnControlRefreshInterval(lifetime, permissionInterval time.Duration) time.Duration {
	if lifetime <= 0 {
		lifetime = turnDefaultAllocationLifetime
	}
	interval := lifetime / 2
	if permissionInterval > 0 && permissionInterval < interval {
		interval = permissionInterval
	}
	if interval <= 0 {
		return time.Millisecond
	}
	return interval
}

// turnDataConn wraps the TURN data connection and ensures the control connection is closed together.
type turnDataConn struct {
	net.Conn
	control    *turnControl
	done       chan struct{}
	closeOnce  sync.Once
	closeErr   error
	controlMu  sync.RWMutex
	controlErr error
}

func newTurnDataConn(conn net.Conn, control *turnControl) *turnDataConn {
	return &turnDataConn{
		Conn:    conn,
		control: control,
		done:    make(chan struct{}),
	}
}

func (c *turnDataConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	return n, c.replaceWithControlError(err)
}

func (c *turnDataConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	return n, c.replaceWithControlError(err)
}

func (c *turnDataConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.done)
		c.control.deleteAllocationBestEffort()
		ctrlErr := c.control.Close()
		c.closeErr = c.Conn.Close()
		if c.closeErr == nil {
			c.closeErr = ctrlErr
		}
	})
	return c.closeErr
}

func (c *turnDataConn) CloseWrite() error {
	type closeWriter interface {
		CloseWrite() error
	}
	if conn, ok := N.FindUpstream[closeWriter](c.Conn, nil); ok {
		return conn.CloseWrite()
	}
	return c.Close()
}

func (c *turnDataConn) Upstream() any {
	return c.Conn
}

func (c *turnDataConn) closeWithControlError(err error) {
	select {
	case <-c.done:
		// A normal Close won the race with a background refresh failure.
		// Preserve normal connection-close semantics in that case.
		return
	default:
	}
	c.controlMu.Lock()
	select {
	case <-c.done:
		c.controlMu.Unlock()
		return
	default:
	}
	if c.controlErr == nil {
		c.controlErr = fmt.Errorf("turn control connection failed: %w", err)
	}
	c.controlMu.Unlock()
	_ = c.Close()
}

func (c *turnDataConn) replaceWithControlError(err error) error {
	if err == nil {
		return nil
	}
	c.controlMu.RLock()
	controlErr := c.controlErr
	c.controlMu.RUnlock()
	if controlErr != nil {
		return controlErr
	}
	return err
}

// --- STUN protocol helpers ---

func stunBuildAttr(attrType uint16, value []byte) []byte {
	padLen := (4 - len(value)%4) % 4
	b := make([]byte, 4+len(value)+padLen)
	binary.BigEndian.PutUint16(b, attrType)
	binary.BigEndian.PutUint16(b[2:], uint16(len(value)))
	copy(b[4:], value)
	return b
}

func stunBuildMsg(msgType uint16, tid [12]byte, attrs ...[]byte) []byte {
	bodyLen := 0
	for _, a := range attrs {
		bodyLen += len(a)
	}
	msg := make([]byte, 20+bodyLen)
	binary.BigEndian.PutUint16(msg, msgType)
	binary.BigEndian.PutUint16(msg[2:], uint16(bodyLen))
	copy(msg[4:8], stunMagicCookie[:])
	copy(msg[8:20], tid[:])
	off := 20
	for _, a := range attrs {
		copy(msg[off:], a)
		off += len(a)
	}
	return msg
}

func stunNewTxnID() [12]byte {
	var tid [12]byte
	if _, err := rand.Read(tid[:]); err != nil {
		panic(fmt.Sprintf("turn: generate STUN transaction ID: %v", err))
	}
	return tid
}

// stunXorPeerAddr encodes an XOR-PEER-ADDRESS attribute value (RFC 5389 Section 15.2).
// For IPv4: XOR with magic cookie. For IPv6: XOR with magic cookie + transaction ID.
func stunXorPeerAddr(ip net.IP, port uint16, tid [12]byte) []byte {
	if ip4 := ip.To4(); ip4 != nil {
		b := make([]byte, 8)
		b[1] = 0x01 // IPv4 family
		binary.BigEndian.PutUint16(b[2:], port^0x2112)
		for i := 0; i < 4; i++ {
			b[4+i] = ip4[i] ^ stunMagicCookie[i]
		}
		return b
	}
	if ip6 := ip.To16(); ip6 != nil {
		b := make([]byte, 20)
		b[1] = 0x02 // IPv6 family
		binary.BigEndian.PutUint16(b[2:], port^0x2112)
		var xorKey [16]byte
		copy(xorKey[:4], stunMagicCookie[:])
		copy(xorKey[4:], tid[:])
		for i := 0; i < 16; i++ {
			b[4+i] = ip6[i] ^ xorKey[i]
		}
		return b
	}
	return nil
}

// stunParseXorPeerAddr decodes an XOR-PEER-ADDRESS attribute value back to IP and port.
func stunParseXorPeerAddr(b []byte, tid [12]byte) (net.IP, uint16) {
	if len(b) < 4 || b[0] != 0 {
		return nil, 0
	}
	port := binary.BigEndian.Uint16(b[2:]) ^ 0x2112
	if b[1] == 0x01 && len(b) == 8 {
		ip := make(net.IP, 4)
		for i := 0; i < 4; i++ {
			ip[i] = b[4+i] ^ stunMagicCookie[i]
		}
		return ip, port
	}
	if b[1] == 0x02 && len(b) == 20 {
		ip := make(net.IP, 16)
		var xorKey [16]byte
		copy(xorKey[:4], stunMagicCookie[:])
		copy(xorKey[4:], tid[:])
		for i := 0; i < 16; i++ {
			ip[i] = b[4+i] ^ xorKey[i]
		}
		return ip, port
	}
	return nil, 0
}

// stunSign adds MESSAGE-INTEGRITY to a STUN message using HMAC-SHA1.
func stunSign(msg []byte, key []byte) []byte {
	return stunSignWithIntegrity(msg, key, stunIntegritySHA1)
}

func stunSignWithIntegrity(msg []byte, key []byte, algorithm stunIntegrityAlgorithm) []byte {
	if key == nil {
		return msg
	}
	integrityLength := algorithm.newHash().Size()
	adjusted := make([]byte, len(msg))
	copy(adjusted, msg)
	binary.BigEndian.PutUint16(adjusted[2:], uint16(len(msg)-20+4+integrityLength))

	mac := hmac.New(algorithm.newHash, key)
	_, _ = mac.Write(adjusted)
	return append(adjusted, stunBuildAttr(algorithm.attributeType(), mac.Sum(nil))...)
}

type stunAttribute struct {
	typeID uint16
	value  []byte
	offset int // absolute offset of the attribute header in raw
}

type stunMessage struct {
	messageType   uint16
	transactionID [12]byte
	attributes    []stunAttribute
	raw           []byte
}

func (m *stunMessage) attr(typeID uint16) []byte {
	for _, attr := range m.attributes {
		if attr.typeID == typeID {
			return attr.value
		}
	}
	return nil
}

func (m *stunMessage) attrs(typeID uint16) [][]byte {
	var values [][]byte
	for _, attr := range m.attributes {
		if attr.typeID == typeID {
			values = append(values, attr.value)
		}
	}
	return values
}

// stunReadMessage reads and strictly parses one STUN message from a stream.
func stunReadMessage(r io.Reader) (*stunMessage, error) {
	hdr := make([]byte, 20)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	if hdr[0]&0xC0 != 0 {
		return nil, fmt.Errorf("invalid STUN message type")
	}
	if hdr[4] != stunMagicCookie[0] || hdr[5] != stunMagicCookie[1] ||
		hdr[6] != stunMagicCookie[2] || hdr[7] != stunMagicCookie[3] {
		return nil, fmt.Errorf("invalid STUN magic cookie")
	}

	bodyLen := int(binary.BigEndian.Uint16(hdr[2:]))
	if bodyLen%4 != 0 {
		return nil, fmt.Errorf("invalid STUN body length %d", bodyLen)
	}
	raw := make([]byte, 20+bodyLen)
	copy(raw, hdr)
	if bodyLen > 0 {
		if _, err := io.ReadFull(r, raw[20:]); err != nil {
			return nil, err
		}
	}

	msg := &stunMessage{
		messageType: binary.BigEndian.Uint16(hdr),
		raw:         raw,
	}
	copy(msg.transactionID[:], hdr[8:20])
	for offset := 20; offset < len(raw); {
		if offset+4 > len(raw) {
			return nil, fmt.Errorf("truncated STUN attribute header")
		}
		typeID := binary.BigEndian.Uint16(raw[offset:])
		valueLen := int(binary.BigEndian.Uint16(raw[offset+2:]))
		paddedLen := valueLen + (4-valueLen%4)%4
		if offset+4+paddedLen > len(raw) {
			return nil, fmt.Errorf("truncated STUN attribute 0x%04x", typeID)
		}
		value := make([]byte, valueLen)
		copy(value, raw[offset+4:offset+4+valueLen])
		msg.attributes = append(msg.attributes, stunAttribute{
			typeID: typeID,
			value:  value,
			offset: offset,
		})
		offset += 4 + paddedLen
	}
	return msg, nil
}

const (
	stunClassRequest         = 0
	stunClassIndication      = 1
	stunClassSuccessResponse = 2
	stunClassErrorResponse   = 3
)

func stunMessageClass(messageType uint16) uint16 {
	return ((messageType >> 4) & 1) | ((messageType >> 7) & 2)
}

func (m *stunMessage) hasIntegrity() bool {
	return m.attr(stunAttrMsgIntg) != nil || m.attr(stunAttrMsgIntgSHA256) != nil
}

func (m *stunMessage) verifyMessageIntegrity(key []byte) error {
	return m.verifyIntegrity(key, stunIntegritySHA1)
}

func (m *stunMessage) verifyIntegrity(key []byte, algorithm stunIntegrityAlgorithm) error {
	var integrity *stunAttribute
	for i := range m.attributes {
		attr := &m.attributes[i]
		if attr.typeID != stunAttrMsgIntg && attr.typeID != stunAttrMsgIntgSHA256 {
			continue
		}
		if integrity != nil {
			return fmt.Errorf("multiple message integrity attributes")
		}
		integrity = attr
	}
	if integrity == nil {
		return fmt.Errorf("missing %s", stunIntegrityName(algorithm))
	}
	if integrity.typeID != algorithm.attributeType() {
		return fmt.Errorf("unexpected message integrity algorithm")
	}
	integrityLength := algorithm.newHash().Size()
	if len(integrity.value) != integrityLength {
		return fmt.Errorf("invalid %s length %d", stunIntegrityName(algorithm), len(integrity.value))
	}

	signed := append([]byte(nil), m.raw[:integrity.offset]...)
	binary.BigEndian.PutUint16(signed[2:], uint16(integrity.offset+4+integrityLength-20))
	mac := hmac.New(algorithm.newHash, key)
	_, _ = mac.Write(signed)
	if !hmac.Equal(mac.Sum(nil), integrity.value) {
		return fmt.Errorf("invalid %s", stunIntegrityName(algorithm))
	}
	return nil
}

func stunIntegrityName(algorithm stunIntegrityAlgorithm) string {
	if algorithm == stunIntegritySHA256 {
		return "MESSAGE-INTEGRITY-SHA256"
	}
	return "MESSAGE-INTEGRITY"
}

// stunParseErrCode extracts the error code from an ERROR-CODE attribute value.
func stunParseErrCode(d []byte) int {
	if len(d) < 4 {
		return 0
	}
	return int(d[2]&7)*100 + int(d[3])
}

func stunParseLifetimeValue(value []byte, fallback time.Duration) time.Duration {
	if len(value) < 4 {
		return fallback
	}
	seconds := binary.BigEndian.Uint32(value)
	if seconds == 0 {
		return fallback
	}
	return time.Duration(seconds) * time.Second
}
