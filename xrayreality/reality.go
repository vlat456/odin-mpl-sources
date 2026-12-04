// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright (c) Project X (XTLS) and the Xray-core contributors.
// Source: github.com/xtls/xray-core v1.260327.0, transport/internet/reality/reality.go — UClient, UConn.VerifyPeerCertificate and the
// cover spider, copied for N-389: the upstream package imports transport/internet, which links the GPL-3.0 github.com/sagernet/sing.
// Changes from the source, none of them on the wire: Config is a plain struct holding only the fields UClient reads (upstream: the
// protobuf config.pb.go); core.Version_x/y/z are the constants below (upstream imports xray-core/core, which also links sing);
// tls.GetFingerprint is this package's copy (fingerprint.go); the Config.Show diagnostics, the MasterKeyLog key-log writer and the
// Mldsa65Verify branch are dropped (unset by every caller here: zero values, upstream takes the same path); Server, Conn and
// HandshakeAddress are not copied (no caller).
// DIVERGENCE (owner 2026-12-04, N-447): the cover spider is machines on one fsm.Loop (spider.go), not a goroutine with
// sleeps: each interval pause is a bound drawn from SpiderY[6..7], UClient's refusal is held by a bound drawn from
// SpiderY[8..9]. Requests, cookies, paths and draws are upstream's; a crawler ends at its last page (upstream sleeps
// once more before its goroutine returns), and a page's body is closed when read (upstream: when its get returns).

package xrayreality

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"reflect"
	"regexp"
	"sync"
	"time"
	"unsafe"

	utls "github.com/refraction-networking/utls"
	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"golang.org/x/crypto/hkdf"
)

// The client version stamped into SessionId[0..2] — xray-core v1.260327.0's core.Version_x/y/z (core/core.go). The REALITY server checks it
// against its MinClientVer/MaxClientVer; it moves only with a deliberate re-copy.
const (
	versionX byte = 26
	versionY byte = 3
	versionZ byte = 27
)

// Config — the fields of upstream's reality.Config (config.pb.go) that UClient reads.
type Config struct {
	ServerName  string
	Fingerprint string
	PublicKey   []byte
	ShortId     []byte
	SpiderX     string
	SpiderY     []int64
}

type UConn struct {
	*utls.UConn
	Config     *Config
	ServerName string
	AuthKey    []byte
	Verified   bool
}

func (c *UConn) VerifyPeerCertificate(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	p, _ := reflect.TypeOf(c.Conn).Elem().FieldByName("peerCertificates")
	certs := *(*([]*x509.Certificate))(unsafe.Pointer(uintptr(unsafe.Pointer(c.Conn)) + p.Offset))
	if pub, ok := certs[0].PublicKey.(ed25519.PublicKey); ok {
		h := hmac.New(sha512.New, c.AuthKey)
		h.Write(pub)
		if bytes.Equal(h.Sum(nil), certs[0].Signature) {
			c.Verified = true
			return nil
		}
	}
	opts := x509.VerifyOptions{
		DNSName:       c.ServerName,
		Intermediates: x509.NewCertPool(),
	}
	for _, cert := range certs[1:] {
		opts.Intermediates.AddCert(cert)
	}
	if _, err := certs[0].Verify(opts); err != nil {
		return err
	}
	return nil
}

func UClient(c net.Conn, config *Config, ctx context.Context, dest net.Destination) (net.Conn, error) {
	uConn := &UConn{
		Config: config,
	}
	utlsConfig := &utls.Config{
		VerifyPeerCertificate:  uConn.VerifyPeerCertificate,
		ServerName:             config.ServerName,
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
	}
	if utlsConfig.ServerName == "" {
		utlsConfig.ServerName = dest.Address.String()
	}
	uConn.ServerName = utlsConfig.ServerName
	fingerprint := GetFingerprint(config.Fingerprint)
	if fingerprint == nil {
		return nil, errors.New("REALITY: failed to get fingerprint").AtError()
	}
	uConn.UConn = utls.UClient(c, utlsConfig, *fingerprint)
	{
		uConn.BuildHandshakeState()
		hello := uConn.HandshakeState.Hello
		hello.SessionId = make([]byte, 32)
		copy(hello.Raw[39:], hello.SessionId) // the fixed location of `Session ID`
		hello.SessionId[0] = versionX
		hello.SessionId[1] = versionY
		hello.SessionId[2] = versionZ
		hello.SessionId[3] = 0 // reserved
		binary.BigEndian.PutUint32(hello.SessionId[4:], uint32(time.Now().Unix()))
		copy(hello.SessionId[8:], config.ShortId)
		publicKey, err := ecdh.X25519().NewPublicKey(config.PublicKey)
		if err != nil {
			return nil, errors.New("REALITY: publicKey == nil")
		}
		ecdhe := uConn.HandshakeState.State13.KeyShareKeys.Ecdhe
		if ecdhe == nil {
			ecdhe = uConn.HandshakeState.State13.KeyShareKeys.MlkemEcdhe
		}
		if ecdhe == nil {
			return nil, errors.New("Current fingerprint ", uConn.ClientHelloID.Client, uConn.ClientHelloID.Version, " does not support TLS 1.3, REALITY handshake cannot establish.")
		}
		uConn.AuthKey, _ = ecdhe.ECDH(publicKey)
		if uConn.AuthKey == nil {
			return nil, errors.New("REALITY: SharedKey == nil")
		}
		if _, err := hkdf.New(sha256.New, uConn.AuthKey, hello.Random[:20], []byte("REALITY")).Read(uConn.AuthKey); err != nil {
			return nil, err
		}
		aead := crypto.NewAesGcm(uConn.AuthKey)
		aead.Seal(hello.SessionId[:0], hello.Random[20:], hello.SessionId[:16], hello.Raw)
		copy(hello.Raw[39:], hello.SessionId)
	}
	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if !uConn.Verified {
		errors.LogError(ctx, "REALITY: received real certificate (potential MITM or redirection)")
		crawl(uConn, config) // the cover spider, and the refusal held for SpiderY[8..9] (spider.go)
		return nil, errors.New("REALITY: processed invalid connection").AtWarning()
	}
	return uConn, nil
}

var (
	href = regexp.MustCompile(`href="([/h].*?)"`)
	dot  = []byte(".")
)

var maps struct {
	sync.Mutex
	maps map[string]map[string]struct{}
}

func getPathLocked(paths map[string]struct{}) string {
	stopAt := int(crypto.RandBetween(0, int64(len(paths)-1)))
	i := 0
	for s := range paths {
		if i == stopAt {
			return s
		}
		i++
	}
	return "/"
}
