package checks

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"math/bits"
	"slices"
	"strconv"
	"sync"
	"time"
)

// A resPQ only says the proxy took the secret and reached a DC with one
// unencrypted message. The check goes on as a Telegram client does: it makes
// an auth key with the DC through the proxy (Diffie–Hellman, the DC's RSA
// key) and gets a pong to an encrypted ping in an MTProto 2.0 session. Only
// that proves a client gets a working connection through the proxy.
//
// The auth key is kept, as clients keep theirs, so a check every minute does
// not make a new key every minute: Telegram limits that per address, and the
// address is the proxy's, which its users share.

const (
	ctorReqDHParams      = 0xd712e4be
	ctorPQInnerDataDC    = 0xa9f55f95
	ctorServerDHOK       = 0xd0e8075c
	ctorServerDHFail     = 0x79cb045d
	ctorServerDHInner    = 0xb5890dba
	ctorClientDHInner    = 0x6643b654
	ctorSetClientDH      = 0xf5045f1f
	ctorDHGenOK          = 0x3bcbf734
	ctorDHGenRetry       = 0x46dc1fb9
	ctorDHGenFail        = 0xa69dae02
	ctorVector           = 0x1cb5c415
	ctorPing             = 0x7abe77ec
	ctorPong             = 0x347773c5
	ctorMsgContainer     = 0x73f1f8dc
	ctorNewSession       = 0x9ec20908
	ctorBadServerSalt    = 0xedab447b
	ctorBadMsgNotice     = 0xa7eff811
	ctorRPCResult        = 0xf35c6d01
	mtSessionTTL         = 6 * time.Hour
	mtSessionCacheSize   = 512
	mtSessionMaxMessages = 16
)

// mtprotoRSAPEM is Telegram's production server key, as in tdlib
// (td/telegram/net/PublicRsaKeySharedMain.cpp). resPQ names the keys a DC
// has by fingerprint; one the check does not know is a check failure.
const mtprotoRSAPEM = `-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEA6LszBcC1LGzyr992NzE0ieY+BSaOW622Aa9Bd4ZHLl+TuFQ4lo4g
5nKaMBwK/BIb9xUfg0Q29/2mgIR6Zr9krM7HjuIcCzFvDtr+L0GQjae9H0pRB2OO
62cECs5HKhT5DZ98K33vmWiLowc621dQuwKWSQKjWf50XYFw42h21P2KXUGyp2y/
+aEyZ+uVgLLQbRA1dEjSDZ2iGRy12Mk5gpYc397aYp438fsJoHIgJ2lgMv5h7WY9
t6N/byY9Nw9p21Og3AoXSL2q/2IJ1WRUhebgAdGVMlV1fkuOQoEzR7EdpqtQD9Cs
5+bfo3Nhmcyvk5ftB0WkJ9z6bNZ7yxrP8wIDAQAB
-----END RSA PUBLIC KEY-----`

type mtRSAKey struct {
	n  *big.Int
	e  int
	fp uint64
}

// mtprotoRSAKeys are the DC keys the check can use (tests add their own).
var mtprotoRSAKeys = []mtRSAKey{mustRSAKey(mtprotoRSAPEM)}

func mustRSAKey(s string) mtRSAKey {
	b, _ := pem.Decode([]byte(s))
	if b == nil {
		panic("mtproto: bad RSA PEM")
	}
	// PKCS#1 RSAPublicKey: SEQUENCE { INTEGER n, INTEGER e }.
	n, e, err := parsePKCS1Public(b.Bytes)
	if err != nil {
		panic("mtproto: " + err.Error())
	}
	return newRSAKey(n, e)
}

func newRSAKey(n *big.Int, e int) mtRSAKey {
	// The fingerprint is the low 64 bits of SHA1 over the TL strings n and e.
	h := sha1.Sum(append(tlBytes(n.Bytes()), tlBytes(big.NewInt(int64(e)).Bytes())...))
	return mtRSAKey{n: n, e: e, fp: binary.LittleEndian.Uint64(h[12:])}
}

func parsePKCS1Public(der []byte) (*big.Int, int, error) {
	seq, rest, ok := derTake(der, 0x30)
	if !ok || len(rest) != 0 {
		return nil, 0, errors.New("RSA key is not a DER sequence")
	}
	nb, seq, ok := derTake(seq, 0x02)
	if !ok {
		return nil, 0, errors.New("RSA key has no modulus")
	}
	eb, _, ok := derTake(seq, 0x02)
	if !ok || len(eb) > 4 {
		return nil, 0, errors.New("RSA key has no exponent")
	}
	return new(big.Int).SetBytes(nb), int(new(big.Int).SetBytes(eb).Int64()), nil
}

// derTake reads one DER element of the given tag: its content and the rest.
func derTake(b []byte, tag byte) (content, rest []byte, ok bool) {
	if len(b) < 2 || b[0] != tag {
		return nil, nil, false
	}
	n, off := int(b[1]), 2
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 3 || len(b) < 2+k {
			return nil, nil, false
		}
		n = 0
		for _, c := range b[2 : 2+k] {
			n = n<<8 | int(c)
		}
		off += k
	}
	if len(b) < off+n {
		return nil, nil, false
	}
	return b[off : off+n], b[off+n:], true
}

// mtSession is an auth key made through a proxy with one DC.
type mtSession struct {
	key     []byte // 256 bytes
	keyID   []byte // 8 bytes
	salt    []byte // 8 bytes
	offset  int64  // server time minus ours, seconds
	created time.Time
}

var mtSessions = struct {
	sync.Mutex
	m map[string]*mtSession
}{m: map[string]*mtSession{}}

func mtSessionKey(px *mtProxy, dc int) string {
	return px.addr + "|" + px.sec.Type + "|" + hex.EncodeToString(px.sec.Key) + "|" + px.sec.Domain + "|" + strconv.Itoa(dc)
}

func loadMTSession(k string) *mtSession {
	mtSessions.Lock()
	defer mtSessions.Unlock()
	s := mtSessions.m[k]
	if s != nil && time.Since(s.created) > mtSessionTTL {
		delete(mtSessions.m, k)
		return nil
	}
	return s
}

func storeMTSession(k string, s *mtSession) {
	mtSessions.Lock()
	defer mtSessions.Unlock()
	if len(mtSessions.m) >= mtSessionCacheSize {
		var oldest string
		for k2, s2 := range mtSessions.m {
			if oldest == "" || s2.created.Before(mtSessions.m[oldest].created) {
				oldest = k2
			}
		}
		delete(mtSessions.m, oldest)
	}
	mtSessions.m[k] = s
}

func dropMTSession(k string) {
	mtSessions.Lock()
	delete(mtSessions.m, k)
	mtSessions.Unlock()
}

// errAuthKeyUnknown is a DC that does not know a kept auth key (-404 to an
// encrypted message): the key is made again on a new connection.
var errAuthKeyUnknown = errors.New("DC does not know the auth key")

// mtMsgIDs hands out increasing message ids from the server's time.
type mtMsgIDs struct {
	offset int64
	last   uint64
}

func (m *mtMsgIDs) next() uint64 {
	now := time.Now().Add(time.Duration(m.offset) * time.Second)
	id := (uint64(now.Unix())<<32 | uint64(now.Nanosecond())<<32/1e9) &^ 3
	if id <= m.last {
		id = m.last + 4
	}
	m.last = id
	return id
}

// resPQInfo is what the DH exchange needs from resPQ.
type resPQInfo struct {
	nonce, serverNonce []byte
	pq                 uint64
	fps                []uint64
}

func parseResPQ(p []byte) (*resPQInfo, error) {
	body := p[20:]
	r := &tlReader{b: body[4:]}
	info := &resPQInfo{nonce: r.raw(16), serverNonce: r.raw(16)}
	pq := r.bytes()
	if r.err == nil && (len(pq) == 0 || len(pq) > 8) {
		return nil, fmt.Errorf("resPQ pq of %d bytes", len(pq))
	}
	for _, c := range pq {
		info.pq = info.pq<<8 | uint64(c)
	}
	if v := r.u32(); r.err == nil && v != ctorVector {
		return nil, fmt.Errorf("resPQ fingerprints: constructor %#08x", v)
	}
	n := r.u32()
	for i := uint32(0); i < n && i < 16 && r.err == nil; i++ {
		info.fps = append(info.fps, r.u64())
	}
	if r.err != nil {
		return nil, fmt.Errorf("resPQ: %w", r.err)
	}
	return info, nil
}

// createAuthKey makes an auth key with the DC that sent pq, on the same
// connection: req_DH_params, server_DH_params_ok, set_client_DH_params,
// dh_gen_ok.
func createAuthKey(ctx context.Context, mc *mtConn, ids *mtMsgIDs, pq *resPQInfo, dc int) (*mtSession, error) {
	var key *mtRSAKey
	for _, fp := range pq.fps {
		for i := range mtprotoRSAKeys {
			if mtprotoRSAKeys[i].fp == fp {
				key = &mtprotoRSAKeys[i]
				break
			}
		}
		if key != nil {
			break
		}
	}
	if key == nil {
		return nil, fmt.Errorf("DC offers no RSA key the check knows (fingerprints %x): not Telegram's DC", pq.fps)
	}
	p, q, ok := factorPQ(ctx, pq.pq)
	if !ok {
		return nil, fmt.Errorf("pq %#x is not two primes as a DC sends: not Telegram's DC", pq.pq)
	}
	newNonce := make([]byte, 32)
	rand.Read(newNonce)
	pb, qb := beUint(p), beUint(q)

	inner := u32le(ctorPQInnerDataDC)
	inner = append(inner, tlBytes(beUint(pq.pq))...)
	inner = append(inner, tlBytes(pb)...)
	inner = append(inner, tlBytes(qb)...)
	inner = append(inner, pq.nonce...)
	inner = append(inner, pq.serverNonce...)
	inner = append(inner, newNonce...)
	inner = binary.LittleEndian.AppendUint32(inner, uint32(int32(dc)))

	req := u32le(ctorReqDHParams)
	req = append(req, pq.nonce...)
	req = append(req, pq.serverNonce...)
	req = append(req, tlBytes(pb)...)
	req = append(req, tlBytes(qb)...)
	req = binary.LittleEndian.AppendUint64(req, key.fp)
	req = append(req, tlBytes(rsaPad(inner, key))...)
	resp, err := plainCall(mc, ids, req)
	if err != nil {
		return nil, fmt.Errorf("req_DH_params: %w", err)
	}

	r := &tlReader{b: resp}
	switch c := r.u32(); c {
	case ctorServerDHOK:
	case ctorServerDHFail:
		return nil, errors.New("DC refused the DH parameters (server_DH_params_fail)")
	default:
		return nil, fmt.Errorf("req_DH_params answered with constructor %#08x", c)
	}
	if !bytes.Equal(r.raw(16), pq.nonce) || !bytes.Equal(r.raw(16), pq.serverNonce) {
		return nil, errors.New("server_DH_params nonce mismatch")
	}
	enc := r.bytes()
	if r.err != nil || len(enc) < 20+16 || len(enc)%16 != 0 {
		return nil, errors.New("server_DH_params: bad encrypted answer")
	}
	tmpKey, tmpIV := tmpAESKey(newNonce, pq.serverNonce)
	answer := igeDecrypt(enc, tmpKey, tmpIV)
	ar := &tlReader{b: answer[20:]}
	if c := ar.u32(); c != ctorServerDHInner {
		return nil, fmt.Errorf("server_DH_inner_data: constructor %#08x (wrong RSA key or proxy garbled the stream)", c)
	}
	if !bytes.Equal(ar.raw(16), pq.nonce) || !bytes.Equal(ar.raw(16), pq.serverNonce) {
		return nil, errors.New("server_DH_inner_data nonce mismatch")
	}
	g := int(ar.u32())
	prime := new(big.Int).SetBytes(ar.bytes())
	ga := new(big.Int).SetBytes(ar.bytes())
	serverTime := int64(int32(ar.u32()))
	if ar.err != nil {
		return nil, fmt.Errorf("server_DH_inner_data: %w", ar.err)
	}
	if h := sha1.Sum(answer[20 : 20+ar.off]); !bytes.Equal(h[:], answer[:20]) {
		return nil, errors.New("server_DH_inner_data hash mismatch")
	}
	if prime.BitLen() != 2048 || g < 2 || g > 7 || !dhInRange(ga, prime) {
		return nil, errors.New("DC sent unusable DH parameters")
	}
	ids.offset = serverTime - time.Now().Unix()

	var authKey []byte
	for retry := uint64(0); retry < 3; retry++ {
		b, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 2048))
		gb := new(big.Int).Exp(big.NewInt(int64(g)), b, prime)
		if !dhInRange(gb, prime) {
			continue
		}
		cin := u32le(ctorClientDHInner)
		cin = append(cin, pq.nonce...)
		cin = append(cin, pq.serverNonce...)
		cin = binary.LittleEndian.AppendUint64(cin, retry)
		cin = append(cin, tlBytes(gb.Bytes())...)
		h := sha1.Sum(cin)
		data := append(h[:], cin...)
		data = append(data, randBytes((16-len(data)%16)%16)...)

		set := u32le(ctorSetClientDH)
		set = append(set, pq.nonce...)
		set = append(set, pq.serverNonce...)
		set = append(set, tlBytes(igeEncrypt(data, tmpKey, tmpIV))...)
		resp, err := plainCall(mc, ids, set)
		if err != nil {
			return nil, fmt.Errorf("set_client_DH_params: %w", err)
		}
		authKey = leftPad(new(big.Int).Exp(ga, b, prime).Bytes(), 256)
		akh := sha1.Sum(authKey)
		rr := &tlReader{b: resp}
		c := rr.u32()
		if !bytes.Equal(rr.raw(16), pq.nonce) || !bytes.Equal(rr.raw(16), pq.serverNonce) {
			return nil, errors.New("dh_gen nonce mismatch")
		}
		got := rr.raw(16)
		if rr.err != nil {
			return nil, fmt.Errorf("dh_gen: %w", rr.err)
		}
		want := func(n byte) []byte {
			s := sha1.Sum(append(append(slices.Clone(newNonce), n), akh[:8]...))
			return s[4:]
		}
		switch c {
		case ctorDHGenOK:
			if !bytes.Equal(got, want(1)) {
				return nil, errors.New("dh_gen_ok hash mismatch: the keys differ")
			}
			salt := make([]byte, 8)
			for i := range salt {
				salt[i] = newNonce[i] ^ pq.serverNonce[i]
			}
			return &mtSession{key: authKey, keyID: slices.Clone(akh[12:20]), salt: salt, offset: ids.offset, created: time.Now()}, nil
		case ctorDHGenRetry:
			continue
		case ctorDHGenFail:
			return nil, errors.New("DC refused the auth key (dh_gen_fail)")
		default:
			return nil, fmt.Errorf("set_client_DH_params answered with constructor %#08x", c)
		}
	}
	return nil, errors.New("DC asked to retry the auth key too often")
}

// plainCall sends an unencrypted message and returns the body of the
// unencrypted answer.
func plainCall(mc *mtConn, ids *mtMsgIDs, body []byte) ([]byte, error) {
	msg := make([]byte, 8, 20+len(body))
	msg = binary.LittleEndian.AppendUint64(msg, ids.next())
	msg = binary.LittleEndian.AppendUint32(msg, uint32(len(body)))
	if err := mc.send(append(msg, body...)); err != nil {
		return nil, err
	}
	p, err := mc.recv()
	if err != nil {
		return nil, err
	}
	if code, ok := transportError(p); ok {
		return nil, fmt.Errorf("DC answered with transport error %d", code)
	}
	if len(p) < 24 || binary.LittleEndian.Uint64(p) != 0 {
		return nil, fmt.Errorf("not an unencrypted MTProto message (%d bytes)", len(p))
	}
	n := int(binary.LittleEndian.Uint32(p[16:]))
	if n < 4 || n > len(p)-20 {
		return nil, fmt.Errorf("bad message length %d", n)
	}
	return p[20 : 20+n], nil
}

// pingSession sends an encrypted ping and waits for its pong, following the
// DC's corrections of salt and clock on the way.
func pingSession(mc *mtConn, s *mtSession) error {
	ids := &mtMsgIDs{offset: s.offset}
	sid := randBytes(8)
	pingID := binary.LittleEndian.Uint64(randBytes(8))
	seq := uint32(1)
	send := func() (uint64, error) {
		body := binary.LittleEndian.AppendUint64(u32le(ctorPing), pingID)
		id := ids.next()
		err := mc.send(encryptMT(s, sid, id, seq, body))
		seq += 2
		return id, err
	}
	sent, err := send()
	if err != nil {
		return err
	}
	resent := 0
	for range mtSessionMaxMessages {
		p, err := mc.recv()
		if err != nil {
			return fmt.Errorf("no pong: %w", err)
		}
		if code, ok := transportError(p); ok {
			if code == -404 {
				return errAuthKeyUnknown
			}
			return fmt.Errorf("DC answered the encrypted ping with transport error %d", code)
		}
		msgID, body, err := decryptMT(s, sid, p)
		if err != nil {
			return err
		}
		var again bool
		var pong bool
		err = walkMT(body, func(c uint32, r *tlReader) error {
			switch c {
			case ctorPong:
				r.u64()
				if r.u64() == pingID {
					pong = true
				}
			case ctorNewSession:
				r.u64()
				r.u64()
				s.salt = r.raw(8)
			case ctorBadServerSalt:
				if r.u64() == sent {
					r.u32()
					r.u32()
					s.salt, again = r.raw(8), true
				}
			case ctorBadMsgNotice:
				bad := r.u64()
				r.u32()
				code := r.u32()
				if bad != sent {
					return nil
				}
				if code != 16 && code != 17 {
					return fmt.Errorf("DC rejected the ping: bad_msg_notification %d", code)
				}
				// The DC's own message id carries its time.
				ids.offset = int64(msgID>>32) - time.Now().Unix()
				s.offset, again = ids.offset, true
			}
			return r.err
		})
		if err != nil {
			return err
		}
		if pong {
			return nil
		}
		if again {
			if resent++; resent > 2 {
				return errors.New("DC keeps rejecting the ping")
			}
			if sent, err = send(); err != nil {
				return err
			}
		}
	}
	return errors.New("no pong among the DC's messages")
}

// transportError reads a DC's transport error: a negative int32 alone in
// its packet, which padded transports may follow with up to 15 bytes.
func transportError(p []byte) (int32, bool) {
	if len(p) < 4 || len(p) >= 4+16 {
		return 0, false
	}
	code := int32(binary.LittleEndian.Uint32(p))
	return code, code < 0
}

// walkMT calls f on each message of body, inside containers and rpc_result
// (nested a few levels at most: DCs do not nest deeper).
func walkMT(body []byte, f func(uint32, *tlReader) error) error {
	return walkMTDepth(body, f, 0)
}

func walkMTDepth(body []byte, f func(uint32, *tlReader) error, depth int) error {
	if depth > 3 {
		return errors.New("DC message nested too deep")
	}
	r := &tlReader{b: body}
	switch c := r.u32(); c {
	case ctorMsgContainer:
		n := r.u32()
		for i := uint32(0); i < n && i < 64 && r.err == nil; i++ {
			r.u64()
			r.u32()
			l := int(r.u32())
			inner := r.raw(l)
			if r.err != nil {
				break
			}
			if err := walkMTDepth(inner, f, depth+1); err != nil {
				return err
			}
		}
		return r.err
	case ctorRPCResult:
		r.u64()
		return walkMTDepth(r.b[r.off:], f, depth+1)
	default:
		return f(c, r)
	}
}

func encryptMT(s *mtSession, sid []byte, msgID uint64, seq uint32, body []byte) []byte {
	plain := slices.Clone(s.salt)
	plain = append(plain, sid...)
	plain = binary.LittleEndian.AppendUint64(plain, msgID)
	plain = binary.LittleEndian.AppendUint32(plain, seq)
	plain = binary.LittleEndian.AppendUint32(plain, uint32(len(body)))
	plain = append(plain, body...)
	pad := 12 + (16-(len(plain)+12)%16)%16
	plain = append(plain, randBytes(pad)...)
	msgKey, key, iv := mtKeys(s.key, plain, 0)
	out := slices.Clone(s.keyID)
	out = append(out, msgKey...)
	return append(out, igeEncrypt(plain, key, iv)...)
}

// decryptMT opens a DC's encrypted message: its id and body.
func decryptMT(s *mtSession, sid, p []byte) (uint64, []byte, error) {
	if len(p) < 24+32 || !bytes.Equal(p[:8], s.keyID) {
		return 0, nil, errors.New("DC answered with a message not for this auth key")
	}
	enc := p[24:]
	enc = enc[:len(enc)-len(enc)%16] // padded transports add 0–15 bytes
	msgKey := p[8:24]
	_, key, iv := mtKeysFrom(s.key, msgKey, 8)
	plain := igeDecrypt(enc, key, iv)
	large := sha256.Sum256(append(slices.Clone(s.key[96:128]), plain...))
	if !bytes.Equal(large[8:24], msgKey) {
		return 0, nil, errors.New("DC message failed its msg_key check")
	}
	if !bytes.Equal(plain[8:16], sid) {
		return 0, nil, errors.New("DC message for another session")
	}
	n := int(binary.LittleEndian.Uint32(plain[28:]))
	if n < 4 || n > len(plain)-32 || n%4 != 0 {
		return 0, nil, fmt.Errorf("DC message of bad length %d", n)
	}
	return binary.LittleEndian.Uint64(plain[16:]), plain[32 : 32+n], nil
}

// mtKeys derives msg_key and the AES key and IV for plain sent with x (0
// from the client, 8 from the server).
func mtKeys(authKey, plain []byte, x int) (msgKey, key, iv []byte) {
	large := sha256.Sum256(append(slices.Clone(authKey[88+x:88+x+32]), plain...))
	return mtKeysFrom(authKey, large[8:24], x)
}

func mtKeysFrom(authKey, msgKey []byte, x int) (_, key, iv []byte) {
	a := sha256.Sum256(append(slices.Clone(msgKey), authKey[x:x+36]...))
	b := sha256.Sum256(append(slices.Clone(authKey[40+x:40+x+36]), msgKey...))
	key = slices.Concat(a[:8], b[8:24], a[24:32])
	iv = slices.Concat(b[:8], a[8:24], b[24:32])
	return msgKey, key, iv
}

func tmpAESKey(newNonce, serverNonce []byte) (key, iv []byte) {
	a := sha1.Sum(slices.Concat(newNonce, serverNonce))
	b := sha1.Sum(slices.Concat(serverNonce, newNonce))
	c := sha1.Sum(slices.Concat(newNonce, newNonce))
	key = slices.Concat(a[:], b[:12])
	iv = slices.Concat(b[12:], c[:], newNonce[:4])
	return key, iv
}

// rsaPad encrypts data (at most 144 bytes) for the DC as RSA_PAD does.
func rsaPad(data []byte, key *mtRSAKey) []byte {
	padded := append(slices.Clone(data), randBytes(192-len(data))...)
	reversed := slices.Clone(padded)
	slices.Reverse(reversed)
	for {
		tmp := randBytes(32)
		h := sha256.Sum256(slices.Concat(tmp, padded))
		enc := igeEncrypt(slices.Concat(reversed, h[:]), tmp, make([]byte, 32))
		eh := sha256.Sum256(enc)
		for i := range tmp {
			tmp[i] ^= eh[i]
		}
		x := new(big.Int).SetBytes(slices.Concat(tmp, enc))
		if x.Cmp(key.n) >= 0 {
			continue
		}
		return leftPad(new(big.Int).Exp(x, big.NewInt(int64(key.e)), key.n).Bytes(), 256)
	}
}

// dhInRange is 1 < x < p-1 with 2^(2048-64) <= x <= p - 2^(2048-64).
func dhInRange(x, p *big.Int) bool {
	lim := new(big.Int).Lsh(big.NewInt(1), 2048-64)
	return x.Cmp(lim) >= 0 && x.Cmp(new(big.Int).Sub(p, lim)) <= 0
}

func igeEncrypt(src, key, iv []byte) []byte {
	b, _ := aes.NewCipher(key)
	out := make([]byte, len(src))
	prevC, prevP := slices.Clone(iv[:16]), slices.Clone(iv[16:32])
	tmp := make([]byte, 16)
	for i := 0; i+16 <= len(src); i += 16 {
		p := src[i : i+16]
		for j := range tmp {
			tmp[j] = p[j] ^ prevC[j]
		}
		b.Encrypt(tmp, tmp)
		for j := range tmp {
			out[i+j] = tmp[j] ^ prevP[j]
		}
		prevC, prevP = out[i:i+16], p
	}
	return out
}

func igeDecrypt(src, key, iv []byte) []byte {
	b, _ := aes.NewCipher(key)
	out := make([]byte, len(src))
	prevC, prevP := slices.Clone(iv[:16]), slices.Clone(iv[16:32])
	tmp := make([]byte, 16)
	for i := 0; i+16 <= len(src); i += 16 {
		c := src[i : i+16]
		for j := range tmp {
			tmp[j] = c[j] ^ prevP[j]
		}
		b.Decrypt(tmp, tmp)
		for j := range tmp {
			out[i+j] = tmp[j] ^ prevC[j]
		}
		prevC, prevP = c, out[i:i+16]
	}
	return out
}

// factorPQ splits pq into p < q with Pollard's rho (Brent). A DC's pq is
// two primes of about 31 bits each; anything a DC would not send (small,
// prime) is refused before any work, and the work is bounded and stops with
// ctx, since the pq comes from whatever the target proxy relays.
func factorPQ(ctx context.Context, n uint64) (p, q uint64, ok bool) {
	if n < 1<<32 || n%2 == 0 || new(big.Int).SetUint64(n).ProbablyPrime(20) {
		return 0, 0, false
	}
	mul := func(a, b uint64) uint64 {
		hi, lo := bits.Mul64(a, b)
		return bits.Rem64(hi, lo, n)
	}
	gcd := func(a, b uint64) uint64 {
		for b != 0 {
			a, b = b, a%b
		}
		return a
	}
	dist := func(a, b uint64) uint64 {
		if a < b {
			return b - a
		}
		return a - b
	}
	// Factors near 2^32 take about 2^16 steps; 2^20 per start is plenty.
	const m, maxR = 128, 1 << 20
	for c := uint64(1); c <= 4; c++ {
		f := func(x uint64) uint64 { return (mul(x, x) + c) % n }
		y, r, g, acc := uint64(2), uint64(1), uint64(1), uint64(1)
		var x, ys uint64
		for g == 1 && r <= maxR && ctx.Err() == nil {
			x = y
			for range r {
				y = f(y)
			}
			for k := uint64(0); k < r && g == 1; k += m {
				ys = y
				for i := uint64(0); i < min(m, r-k); i++ {
					y = f(y)
					acc = mul(acc, dist(x, y))
				}
				g = gcd(acc, n)
			}
			r *= 2
		}
		if g == n { // overshot: step back one at a time, at most one block
			g = 1
			for range m {
				ys = f(ys)
				if g = gcd(dist(x, ys), n); g > 1 {
					break
				}
			}
		}
		if ctx.Err() != nil {
			return 0, 0, false
		}
		if g > 1 && g < n {
			p, q = g, n/g
			if p > q {
				p, q = q, p
			}
			return p, q, true
		}
	}
	return 0, 0, false
}

// tlBytes is a TL string: a length byte (or 254 and three bytes), the data,
// zero padding to 4.
func tlBytes(b []byte) []byte {
	var out []byte
	if len(b) < 254 {
		out = append(out, byte(len(b)))
	} else {
		out = append(out, 254, byte(len(b)), byte(len(b)>>8), byte(len(b)>>16))
	}
	out = append(out, b...)
	for len(out)%4 != 0 {
		out = append(out, 0)
	}
	return out
}

// tlReader reads TL values; the first short read sets err and the rest
// read zeroes.
type tlReader struct {
	b   []byte
	off int
	err error
}

func (r *tlReader) raw(n int) []byte {
	if r.err != nil || n < 0 || r.off+n > len(r.b) {
		r.err = errors.New("message too short")
		return make([]byte, max(n, 0))
	}
	v := r.b[r.off : r.off+n]
	r.off += n
	return v
}

func (r *tlReader) u32() uint32 { return binary.LittleEndian.Uint32(r.raw(4)) }
func (r *tlReader) u64() uint64 { return binary.LittleEndian.Uint64(r.raw(8)) }

func (r *tlReader) bytes() []byte {
	n, head := int(r.raw(1)[0]), 1
	if n == 254 {
		l := r.raw(3)
		n, head = int(l[0])|int(l[1])<<8|int(l[2])<<16, 4
	}
	v := r.raw(n)
	r.raw((4 - (head+n)%4) % 4)
	return v
}

func u32le(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

func beUint(v uint64) []byte {
	b := binary.BigEndian.AppendUint64(nil, v)
	for len(b) > 1 && b[0] == 0 {
		b = b[1:]
	}
	return b
}

func leftPad(b []byte, n int) []byte {
	if len(b) >= n {
		return b
	}
	return append(make([]byte, n-len(b)), b...)
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}
