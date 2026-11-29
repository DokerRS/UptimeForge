package checks

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The fake DC has its own RSA key, which the check is told about, and a
// 2048-bit DH modulus: the check does not test primality, and DH agrees
// modulo any number.
var testDC struct {
	once  sync.Once
	key   *rsa.PrivateKey
	rsa   mtRSAKey
	prime *big.Int
}

func init() { testRSA() }

func testRSA() mtRSAKey {
	testDC.once.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		testDC.key = k
		testDC.rsa = newRSAKey(k.N, k.E)
		mtprotoRSAKeys = append(mtprotoRSAKeys, testDC.rsa)
		p := new(big.Int).SetBytes(randBytes(256))
		p.SetBit(p, 2047, 1).SetBit(p, 0, 1)
		testDC.prime = p
	})
	return testDC.rsa
}

type dcKey struct {
	key, salt []byte
}

// dcConn is one client connection's exchange with the fake DC.
type dcConn struct {
	dc                           int
	nonce, serverNonce, newNonce []byte
	a                            *big.Int
	badSaltSent, badClockSent    bool
}

// session answers what follows resPQ; nil is no answer.
func (d *fakeDC) session(st *dcConn, pkt []byte) ([]byte, error) {
	if binary.LittleEndian.Uint64(pkt) == 0 {
		n := int(binary.LittleEndian.Uint32(pkt[16:]))
		if n > len(pkt)-20 {
			return nil, fmt.Errorf("unencrypted message of %d bytes in %d", n, len(pkt))
		}
		body := pkt[20 : 20+n]
		switch c := binary.LittleEndian.Uint32(body); c {
		case ctorReqDHParams:
			if d.mode == "dhfail" {
				return u32le(uint32(0xffffffff - 444 + 1)), nil // -444
			}
			return d.dhParams(st, body)
		case ctorSetClientDH:
			return d.setClientDH(st, body)
		default:
			return nil, fmt.Errorf("unexpected unencrypted constructor %#08x", c)
		}
	}
	d.mu.Lock()
	k := d.keys[string(pkt[:8])]
	d.mu.Unlock()
	if k == nil {
		return u32le(uint32(0xffffffff - 404 + 1)), nil // -404
	}
	enc := pkt[24:]
	enc = enc[:len(enc)-len(enc)%16]
	msgKey := pkt[8:24]
	_, key, iv := mtKeysFrom(k.key, msgKey, 0)
	plain := igeDecrypt(enc, key, iv)
	if large := sha256.Sum256(append(slices.Clone(k.key[88:120]), plain...)); !bytes.Equal(large[8:24], msgKey) {
		return nil, errors.New("client message fails msg_key")
	}
	salt, sid := plain[:8], plain[8:16]
	msgID := binary.LittleEndian.Uint64(plain[16:])
	seq := binary.LittleEndian.Uint32(plain[24:])
	n := int(binary.LittleEndian.Uint32(plain[28:]))
	if pad := len(plain) - 32 - n; pad < 12 || pad > 1024 || seq%2 != 1 || msgID%4 != 0 {
		return nil, fmt.Errorf("client message: padding %d, seq %d, id %#x", pad, seq, msgID)
	}
	body := plain[32 : 32+n]
	if binary.LittleEndian.Uint32(body) != ctorPing {
		return nil, fmt.Errorf("unexpected encrypted constructor %#08x", binary.LittleEndian.Uint32(body))
	}
	pingID := binary.LittleEndian.Uint64(body[4:])
	reply := func(b []byte) []byte { return encryptFromDC(k.key, salt, sid, b) }
	switch {
	case d.mode == "noping":
		return nil, nil
	case d.mode == "badclock" && !st.badClockSent:
		st.badClockSent = true
		b := binary.LittleEndian.AppendUint64(u32le(ctorBadMsgNotice), msgID)
		b = binary.LittleEndian.AppendUint32(b, seq)
		b = binary.LittleEndian.AppendUint32(b, 16)
		return reply(b), nil
	case !bytes.Equal(salt, k.salt) || d.mode == "badsalt" && !st.badSaltSent:
		st.badSaltSent = true
		k.salt = randBytes(8)
		b := binary.LittleEndian.AppendUint64(u32le(ctorBadServerSalt), msgID)
		b = binary.LittleEndian.AppendUint32(b, seq)
		b = binary.LittleEndian.AppendUint32(b, 48)
		return reply(append(b, k.salt...)), nil
	}
	// A container as DCs send it: new_session_created, then the pong.
	ns := binary.LittleEndian.AppendUint64(u32le(ctorNewSession), msgID)
	ns = append(ns, randBytes(8)...)
	ns = append(ns, k.salt...)
	pong := binary.LittleEndian.AppendUint64(u32le(ctorPong), msgID)
	pong = binary.LittleEndian.AppendUint64(pong, pingID)
	box := binary.LittleEndian.AppendUint32(u32le(ctorMsgContainer), 2)
	for i, m := range [][]byte{ns, pong} {
		box = binary.LittleEndian.AppendUint64(box, uint64(time.Now().Unix())<<32|uint64(i+1)*4+1)
		box = binary.LittleEndian.AppendUint32(box, uint32(2*i))
		box = binary.LittleEndian.AppendUint32(box, uint32(len(m)))
		box = append(box, m...)
	}
	d.mu.Lock()
	d.pings++
	d.mu.Unlock()
	return reply(box), nil
}

func encryptFromDC(authKey, salt, sid, body []byte) []byte {
	plain := slices.Concat(salt, sid)
	plain = binary.LittleEndian.AppendUint64(plain, uint64(time.Now().Unix())<<32|1)
	plain = binary.LittleEndian.AppendUint32(plain, 1)
	plain = binary.LittleEndian.AppendUint32(plain, uint32(len(body)))
	plain = append(plain, body...)
	plain = append(plain, randBytes(12+(16-(len(plain)+12)%16)%16)...)
	large := sha256.Sum256(append(slices.Clone(authKey[96:128]), plain...))
	msgKey := large[8:24]
	_, key, iv := mtKeysFrom(authKey, msgKey, 8)
	return slices.Concat(keyID(authKey), msgKey, igeEncrypt(plain, key, iv))
}

func keyID(authKey []byte) []byte {
	h := sha1.Sum(authKey)
	return slices.Clone(h[12:20])
}

func unencrypted(body []byte) []byte {
	msg := make([]byte, 8, 20+len(body))
	msg = binary.LittleEndian.AppendUint64(msg, uint64(time.Now().Unix())<<32|1)
	msg = binary.LittleEndian.AppendUint32(msg, uint32(len(body)))
	return append(msg, body...)
}

func (d *fakeDC) dhParams(st *dcConn, body []byte) ([]byte, error) {
	r := &tlReader{b: body[4:]}
	nonce, serverNonce := r.raw(16), r.raw(16)
	p, q := r.bytes(), r.bytes()
	fp := r.u64()
	enc := r.bytes()
	if r.err != nil || !bytes.Equal(nonce, st.nonce) || !bytes.Equal(serverNonce, st.serverNonce) || fp != testRSA().fp || len(enc) != 256 {
		return nil, fmt.Errorf("req_DH_params: bad fields (err %v, fp %x, %d bytes)", r.err, fp, len(enc))
	}
	if !bytes.Equal(p, []byte{0x49, 0x4c, 0x55, 0x3b}) || !bytes.Equal(q, []byte{0x53, 0x91, 0x10, 0x73}) {
		return nil, fmt.Errorf("req_DH_params: p %x q %x", p, q)
	}
	// RSA_PAD, undone.
	m := leftPad(new(big.Int).Exp(new(big.Int).SetBytes(enc), testDC.key.D, testDC.key.N).Bytes(), 256)
	aesEnc := m[32:]
	eh := sha256.Sum256(aesEnc)
	tmp := slices.Clone(m[:32])
	for i := range tmp {
		tmp[i] ^= eh[i]
	}
	withHash := igeDecrypt(aesEnc, tmp, make([]byte, 32))
	padded := slices.Clone(withHash[:192])
	slices.Reverse(padded)
	if h := sha256.Sum256(slices.Concat(tmp, padded)); !bytes.Equal(h[:], withHash[192:]) {
		return nil, errors.New("RSA_PAD hash mismatch")
	}
	ir := &tlReader{b: padded}
	if c := ir.u32(); c != ctorPQInnerDataDC {
		return nil, fmt.Errorf("p_q_inner_data constructor %#08x", c)
	}
	ir.bytes()
	ir.bytes()
	ir.bytes()
	if !bytes.Equal(ir.raw(16), nonce) || !bytes.Equal(ir.raw(16), serverNonce) {
		return nil, errors.New("p_q_inner_data nonces")
	}
	st.newNonce = slices.Clone(ir.raw(32))
	if dc := int(int32(ir.u32())); ir.err != nil || dc != st.dc {
		return nil, fmt.Errorf("p_q_inner_data dc %d, connected to %d (%v)", dc, st.dc, ir.err)
	}

	st.a = new(big.Int).SetBytes(randBytes(256))
	ga := new(big.Int).Exp(big.NewInt(3), st.a, testDC.prime)
	inner := slices.Concat(u32le(ctorServerDHInner), nonce, serverNonce, u32le(3), tlBytes(testDC.prime.Bytes()), tlBytes(ga.Bytes()))
	inner = binary.LittleEndian.AppendUint32(inner, uint32(time.Now().Unix()))
	h := sha1.Sum(inner)
	answer := append(h[:], inner...)
	answer = append(answer, randBytes((16-len(answer)%16)%16)...)
	key, iv := tmpAESKey(st.newNonce, serverNonce)
	out := slices.Concat(u32le(ctorServerDHOK), nonce, serverNonce, tlBytes(igeEncrypt(answer, key, iv)))
	return unencrypted(out), nil
}

func (d *fakeDC) setClientDH(st *dcConn, body []byte) ([]byte, error) {
	if st.a == nil {
		return nil, errors.New("set_client_DH_params before req_DH_params")
	}
	r := &tlReader{b: body[4:]}
	nonce, serverNonce := r.raw(16), r.raw(16)
	enc := r.bytes()
	if r.err != nil || len(enc)%16 != 0 {
		return nil, errors.New("set_client_DH_params: bad fields")
	}
	key, iv := tmpAESKey(st.newNonce, serverNonce)
	data := igeDecrypt(enc, key, iv)
	cr := &tlReader{b: data[20:]}
	if c := cr.u32(); c != ctorClientDHInner {
		return nil, fmt.Errorf("client_DH_inner_data constructor %#08x", c)
	}
	cr.raw(32)
	cr.u64()
	gb := new(big.Int).SetBytes(cr.bytes())
	if h := sha1.Sum(data[20 : 20+cr.off]); cr.err != nil || !bytes.Equal(h[:], data[:20]) {
		return nil, errors.New("client_DH_inner_data hash")
	}
	authKey := leftPad(new(big.Int).Exp(gb, st.a, testDC.prime).Bytes(), 256)
	akh := sha1.Sum(authKey)
	h1 := sha1.Sum(slices.Concat(st.newNonce, []byte{1}, akh[:8]))
	salt := make([]byte, 8)
	for i := range salt {
		salt[i] = st.newNonce[i] ^ serverNonce[i]
	}
	d.mu.Lock()
	if d.keys == nil {
		d.keys = map[string]*dcKey{}
	}
	d.keys[string(akh[12:20])] = &dcKey{key: authKey, salt: salt}
	d.dhs++
	d.mu.Unlock()
	return unencrypted(slices.Concat(u32le(ctorDHGenOK), nonce, serverNonce, h1[4:20])), nil
}

func (d *fakeDC) counts() (dhs, pings int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.dhs, d.pings
}

func (d *fakeDC) forget() {
	d.mu.Lock()
	clear(d.keys)
	d.mu.Unlock()
}

func TestFactorPQ(t *testing.T) {
	ctx := context.Background()
	for _, c := range [][3]uint64{
		{0x17ed48941a08f981, 0x494c553b, 0x53911073},
		{4294967291 * 4294967279, 4294967279, 4294967291},
		{2147483647 * 2147483629, 2147483629, 2147483647},
	} {
		p, q, ok := factorPQ(ctx, c[0])
		if !ok || p != c[1] || q != c[2] {
			t.Errorf("factor %#x: %d %d %v, want %d %d", c[0], p, q, ok, c[1], c[2])
		}
	}
}

// A pq no DC sends is refused at once; whatever the target relays, the
// work stops with the check's deadline.
func TestFactorPQBounded(t *testing.T) {
	for _, n := range []uint64{15, 1 << 40, 18446744073709551557 /* prime */, 4294967291 * 4294967291 * 0} {
		start := time.Now()
		if _, _, ok := factorPQ(context.Background(), n); ok || time.Since(start) > 100*time.Millisecond {
			t.Errorf("pq %d: ok %v after %s", n, ok, time.Since(start))
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, ok := factorPQ(ctx, 4294967291*4294967279); ok {
		t.Error("factored after the deadline")
	}
	// A semiprime with a small factor and a large one is beyond a DC's pq
	// but must still end quickly.
	start := time.Now()
	factorPQ(context.Background(), 3*6148914691236517199)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("lopsided pq took %s", d)
	}
}

// The production key is Telegram's: its fingerprint is the one DCs list in
// resPQ (tdlib's 0xd09d1d85de64fd85).
func TestTelegramRSAFingerprint(t *testing.T) {
	if fp := mtprotoRSAKeys[0].fp; fp != 0xd09d1d85de64fd85 || mtprotoRSAKeys[0].n.BitLen() != 2048 || mtprotoRSAKeys[0].e != 65537 {
		t.Fatalf("key fingerprint %#x, %d bits, e %d", fp, mtprotoRSAKeys[0].n.BitLen(), mtprotoRSAKeys[0].e)
	}
}

func TestIGERoundTrip(t *testing.T) {
	key, iv, msg := randBytes(32), randBytes(32), randBytes(160)
	enc := igeEncrypt(msg, key, iv)
	if bytes.Equal(enc, msg) || !bytes.Equal(igeDecrypt(enc, key, iv), msg) {
		t.Fatal("IGE does not round-trip")
	}
}

// A check makes an auth key through the proxy and gets a pong; the next one
// keeps the key, as a client does, and makes a new one only when the DC has
// forgotten it.
func TestMTProtoSessionKept(t *testing.T) {
	dc := startFakeDC(t, "")
	sec := newSecret(t, secretFakeTLS)
	px := startFakeProxy(t, sec, dc.addr, tlsSite(t))

	r := runMTProto(t, px.addr, sec, 2, 5*time.Second)
	expectUp(t, r, secretFakeTLS, 2)
	if dhs, pings := dc.counts(); r.Info["session"] != "new" || dhs != 1 || pings != 1 {
		t.Fatalf("first run: session %q, %d keys, %d pongs", r.Info["session"], dhs, pings)
	}
	r = runMTProto(t, px.addr, sec, 2, 5*time.Second)
	expectUp(t, r, secretFakeTLS, 2)
	if dhs, pings := dc.counts(); r.Info["session"] != "kept" || dhs != 1 || pings != 2 {
		t.Fatalf("second run: session %q, %d keys, %d pongs", r.Info["session"], dhs, pings)
	}
	dc.forget()
	r = runMTProto(t, px.addr, sec, 2, 5*time.Second)
	expectUp(t, r, secretFakeTLS, 2)
	if dhs, pings := dc.counts(); r.Info["session"] != "new" || dhs != 2 || pings != 3 {
		t.Fatalf("after the DC forgot the key: session %q, %d keys, %d pongs", r.Info["session"], dhs, pings)
	}
	if _, errs := dc.last(); len(errs) > 0 {
		t.Fatal(errs)
	}
}

// resPQ alone is not up: a DC that answers it but makes no key, a DC whose
// key the check does not know, or a session that never answers the ping is
// down. Salt and clock corrections are followed.
func TestMTProtoSessionFailures(t *testing.T) {
	for _, c := range []struct {
		mode, want string
	}{
		{"dhfail", "no auth key was made"},
		{"unknownfp", "no RSA key the check knows"},
		{"noping", "no pong to an encrypted ping"},
		{"badsalt", ""},
		{"badclock", ""},
	} {
		t.Run(c.mode, func(t *testing.T) {
			dc := startFakeDC(t, c.mode)
			sec := newSecret(t, secretDD)
			r := runMTProto(t, startFakeProxy(t, sec, dc.addr, "").addr, sec, 2, 2*time.Second)
			if c.want == "" {
				expectUp(t, r, secretDD, 2)
				return
			}
			expectDown(t, r, "handshake")
			if !strings.Contains(r.Error, c.want) || !strings.Contains(r.Error, "DC 2") {
				t.Fatalf("error %q, want %q", r.Error, c.want)
			}
		})
	}
}
