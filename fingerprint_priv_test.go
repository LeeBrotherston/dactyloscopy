package dactyloscopy

import (
	"math/rand"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/crypto/cryptobyte"
)

func TestSortNumeric(t *testing.T) {
	var (
		inU32 []uint32
		inU16 []uint16
		inU8  []uint8
	)
	// Create a random assortment of numbers in a slice
	for x := 0; x <= 32; x++ {
		inU32 = append(inU32, uint32(rand.Intn(4294967295)))
	}
	for x := 0; x <= 32; x++ {
		inU16 = append(inU16, uint16(rand.Intn(65535)))
	}
	for x := 0; x <= 32; x++ {
		inU8 = append(inU8, uint8(rand.Intn(255)))
	}

	checkSort(t, inU32)
	checkSort(t, inU16)
	checkSort(t, inU8)
}

func checkSort[T int | int8 | int16 | int32 | int64 | uint | uint8 | uint16 | uint32 | uint64 | float32 | float64](t *testing.T, in []T) {
	t.Helper()
	result := sortNumericDesc(in)
	t.Logf("Test Sort Numberic InType=%T OutType=%T In=%+v Out=%+v", in, result, in, result)
	var prev T
	for x, y := range result {
		if x == 0 {
			prev = y
		} else {
			if y > prev {
				t.Fail()
			}
		}
	}

	// Check that the in and out types match
	if reflect.TypeOf(in) != reflect.TypeOf(result) {
		t.Fail()
	}

	// Sort and check they are in the right order
	result = sortNumericAsc(in)
	t.Logf("Test Sort Numberic InType=%T OutType=%T In=%+v Out=%+v", in, result, in, result)
	for x, y := range result {
		if x == 0 {
			prev = y
		} else {
			if y < prev {
				t.Fail()
			}
		}
	}

	// Check that the in and out types match
	if reflect.TypeOf(in) != reflect.TypeOf(result) {
		t.Fail()
	}
}

func TestReadXLengthYVal(t *testing.T) {
	var (
		out8  []uint8
		out16 []uint16
	)
	in := cryptobyte.String([]byte{0x03, 0x05, 0x01, 0x02})
	err := readXLengthYVal(&in, &out8, 1)
	if err != nil {
		t.Errorf("readXLengthYVal() error = %v", err)
	}
	assert.Equal(t, out8, []uint8{0x05, 0x01, 0x02}, "readXLengthYVal() mismatch")

	out8 = []uint8{}
	in = cryptobyte.String([]byte{0x00, 0x03, 0x05, 0x01, 0x02})
	err = readXLengthYVal(&in, &out8, 2)
	if err != nil {
		t.Errorf("readXLengthYVal() error = %v", err)
	}
	assert.Equal(t, out8, []uint8{0x05, 0x01, 0x02}, "readXLengthYVal() mismatch")

	in = cryptobyte.String([]byte{0x00, 0x04, 0x05, 0x01, 0x02, 0x07})
	err = readXLengthYVal(&in, &out16, 2)
	if err != nil {
		t.Errorf("readXLengthYVal() error = %v", err)
	}
	assert.Equal(t, out16, []uint16{0x0501, 0x0207}, "readXLengthYVal() mismatch")
}

// buildExt packs a single extension (type + length-prefixed content).
func buildExt(extType uint16, content []byte) []byte {
	out := []byte{byte(extType >> 8), byte(extType & 0xff)}
	out = append(out, byte(len(content)>>8), byte(len(content)&0xff))
	return append(out, content...)
}

// buildClientHelloBody assembles the ClientHello handshake body (everything
// after the handshake header) for the given extension bytes.
func buildClientHelloBody(exts []byte) []byte {
	body := []byte{0x03, 0x03} // client_version
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0x00)                // session_id, empty
	suites := []byte{0x13, 0x01, 0xc0, 0x2f} // two suites
	body = append(body, 0x00, byte(len(suites)))
	body = append(body, suites...)
	body = append(body, 0x01, 0x00) // compression: null
	body = append(body, byte(len(exts)>>8), byte(len(exts)&0xff))
	body = append(body, exts...)
	return body
}

// buildHandshake wraps a ClientHello body in a handshake header (type +
// 3-byte length).
func buildHandshake(body []byte) []byte {
	hello := []byte{0x01, 0x00, 0x00, 0x00} // handshake type + 3-byte length
	hello[3] = byte(len(body))
	return append(hello, body...)
}

// buildClientHello assembles a synthetic TLS record containing a ClientHello
// with the given extension bytes, so we can exercise the parser without a pcap.
func buildClientHello(exts []byte) []byte {
	hello := buildHandshake(buildClientHelloBody(exts))

	record := []byte{0x16, 0x03, 0x01} // handshake record, TLS version
	record = append(record, byte(len(hello)>>8), byte(len(hello)&0xff))
	return append(record, hello...)
}

// buildDTLSClientHello assembles a synthetic DTLS record containing a
// ClientHello with the given extension bytes. The DTLS record header carries
// an epoch and a 48-bit sequence number that TLS does not.
func buildDTLSClientHello(exts []byte) []byte {
	hello := buildHandshake(buildClientHelloBody(exts))

	record := []byte{0x16, 0xfe, 0xfd}     // handshake record, DTLS 1.2 version
	record = append(record, 0x00, 0x00)    // epoch
	record = append(record, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01) // sequence number
	record = append(record, byte(len(hello)>>8), byte(len(hello)&0xff))
	return append(record, hello...)
}

func TestHandleExtensionFixedSize(t *testing.T) {
	tests := []struct {
		name    string
		extType uint16
		content []byte
		check   func(t *testing.T, f *Fingerprint)
	}{
		{
			name:    "max_fragment_length",
			extType: ExtMaxFragmentLength,
			content: []byte{0x01},
			check: func(t *testing.T, f *Fingerprint) {
				assert.Equal(t, uint8(1), f.MaxFragmentLength)
			},
		},
		{
			name:    "heartbeat",
			extType: ExtHeartbeat,
			content: []byte{0x02},
			check: func(t *testing.T, f *Fingerprint) {
				assert.Equal(t, uint8(2), f.Heartbeat)
			},
		},
		{
			name:    "record_size_limit",
			extType: ExtRecordSizeLimit,
			content: []byte{0x40, 0x00},
			check: func(t *testing.T, f *Fingerprint) {
				assert.Equal(t, uint16(0x4000), f.RecordSizeLimit)
			},
		},
		{
			name:    "compress_certificate",
			extType: ExtCompressCertificate,
			// RFC 8879: u8 byte-count, then u16 algorithms (zlib, brotli, zstd)
			content: []byte{0x06, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03},
			check: func(t *testing.T, f *Fingerprint) {
				assert.Equal(t, []uint16{0x01, 0x02, 0x03}, f.CompressCertificate)
			},
		},
		{
			name:    "certificate_authorities",
			extType: ExtCertificateAuthorities,
			content: []byte{0x00, 0x05, 0x00, 0x03, 'a', 'b', 'c'}, // one DN
			check: func(t *testing.T, f *Fingerprint) {
				assert.Equal(t, []string{"abc"}, f.CertificateAuthorities)
			},
		},
		{
			name:    "signature_algorithms_cert",
			extType: ExtSignatureAlgorithmsCert,
			content: []byte{0x00, 0x04, 0x05, 0x01, 0x04, 0x03},
			check: func(t *testing.T, f *Fingerprint) {
				assert.Equal(t, []uint16{0x0501, 0x0403}, f.SignatureAlgorithmsCert)
			},
		},
		{
			name:    "pre_shared_key",
			extType: ExtPreSharedKey,
			// identities list (one identity), binder list, obfuscated age
			content: []byte{
				0x00, 0x05, 0x00, 0x03, 'a', 'b', 'c',
				0x00, 0x06, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef,
				0x12, 0x34, 0x56, 0x78,
			},
			check: func(t *testing.T, f *Fingerprint) {
				assert.Equal(t, 1, f.PSKIdentities)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &Fingerprint{}
			err := f.handleExtension(tt.extType, cryptobyte.String(tt.content))
			assert.NoError(t, err)
			tt.check(t, f)
			assert.Equal(t, []uint16{tt.extType}, f.Extensions)
		})
	}
}

// TestHandleExtensionUnknownBogusLength is the regression test for the old
// default branch: it assumed every unknown extension body was a length
// prefix followed by a byte list, so a body whose first two bytes looked
// like a length larger than the remaining data aborted the whole parse.
func TestHandleExtensionUnknownBogusLength(t *testing.T) {
	f := &Fingerprint{}
	err := f.handleExtension(0xff02, cryptobyte.String([]byte{0xff, 0xff, 0x01}))
	assert.NoError(t, err)
	assert.Equal(t, []uint16{0xff02}, f.Extensions)
}

func TestProcessClientHelloWithFixedSizeExtensions(t *testing.T) {
	exts := buildExt(ExtMaxFragmentLength, []byte{0x01})
	exts = append(exts, buildExt(ExtRecordSizeLimit, []byte{0x40, 0x00})...)

	f := &Fingerprint{}
	err := f.ProcessClientHello(buildClientHello(exts))
	assert.NoError(t, err)
	assert.Equal(t, uint8(1), f.MaxFragmentLength)
	assert.Equal(t, uint16(0x4000), f.RecordSizeLimit)
	assert.Equal(t, []uint16{ExtMaxFragmentLength, ExtRecordSizeLimit}, f.Extensions)
}

// TestProcessClientHelloCompressCertificate is a regression test for the
// compress_certificate extension (RFC 8879). Its body is a u8 byte-count
// followed by u16 algorithm IDs; an earlier version misread it as a u16 length
// plus u8 algorithms, which made every real Chromium and Firefox ClientHello
// fail to parse. The old parser would read 0x0600 as the length here and fail.
func TestProcessClientHelloCompressCertificate(t *testing.T) {
	// u8 length 6, then zlib(1), brotli(2), zstd(3) each as u16.
	content := []byte{0x06, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03}
	exts := buildExt(ExtCompressCertificate, content)

	f := &Fingerprint{}
	err := f.ProcessClientHello(buildClientHello(exts))
	assert.NoError(t, err)
	assert.Equal(t, []uint16{0x01, 0x02, 0x03}, f.CompressCertificate)
	assert.Equal(t, []uint16{ExtCompressCertificate}, f.Extensions)
}

func TestProcessClientHelloDTLS(t *testing.T) {
	exts := buildExt(ExtMaxFragmentLength, []byte{0x01})

	f := &Fingerprint{}
	err := f.ProcessClientHello(buildDTLSClientHello(exts))
	assert.NoError(t, err)

	// The DTLS record header version is preserved, distinguishing it from TLS.
	assert.Equal(t, uint16(0xfefd), f.RecordTLSVersion)

	// The handshake body parses identically to the TLS case.
	assert.Equal(t, uint8(1), f.MaxFragmentLength)
	assert.Equal(t, []uint16{0x1301, 0xc02f}, f.Ciphersuite)
	assert.Equal(t, []uint16{ExtMaxFragmentLength}, f.Extensions)
}

func TestStripGrease(t *testing.T) {
	f := &Fingerprint{
		Ciphersuite:       []uint16{0x1301, 0x0A0A, 0xc02f},
		SupportedGroups:   []uint16{0x001d, 0x0A0A, 0x0017, 0x1A1A},
		KeyShareGroups:    []uint16{0x001d, 0x2A2A},
		SupportedVersions: []uint16{0x0304, 0xFAFA, 0x0303},
	}
	f.stripGrease()

	assert.True(t, f.Grease)
	assert.Equal(t, []uint16{0x1301, 0xc02f}, f.Ciphersuite)
	assert.Equal(t, []uint16{0x001d, 0x0017}, f.SupportedGroups)
	assert.Equal(t, []uint16{0x001d}, f.KeyShareGroups)
	assert.Equal(t, []uint16{0x0304, 0x0303}, f.SupportedVersions)
}

func TestNoGreaseUnchanged(t *testing.T) {
	f := &Fingerprint{
		SupportedGroups: []uint16{0x001d, 0x0017},
	}
	f.stripGrease()

	assert.False(t, f.Grease)
	assert.Equal(t, []uint16{0x001d, 0x0017}, f.SupportedGroups)
}

func TestHandleExtensionECH(t *testing.T) {
	f := &Fingerprint{}
	err := f.handleExtension(ExtEncryptedClientHello, cryptobyte.String([]byte{0x00, 0x00}))
	assert.NoError(t, err)
	assert.True(t, f.ECH)
	assert.Equal(t, []uint16{ExtEncryptedClientHello}, f.Extensions)
}

func TestReadQuicVarint(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want uint64
		ok   bool
	}{
		{name: "1 byte", in: []byte{0x3f}, want: 63, ok: true},
		{name: "2 byte", in: []byte{0x4b, 0xbf}, want: 3007, ok: true},
		{name: "4 byte", in: []byte{0x80, 0x00, 0x40, 0x00}, want: 16384, ok: true},
		{name: "8 byte", in: []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, want: 4611686018427387903, ok: true},
		{name: "empty", in: []byte{}, ok: false},
		{name: "truncated", in: []byte{0x40}, ok: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := cryptobyte.String(tt.in)
			got, ok := readQuicVarint(&data)
			assert.Equal(t, tt.ok, ok)
			if ok {
				assert.Equal(t, tt.want, got)
				assert.True(t, data.Empty())
			}
		})
	}
}

func TestHandleExtensionQuicTransportParameters(t *testing.T) {
	// Three parameters: initial_max_data (0x04, value 100),
	// initial_source_connection_id (0x0f, 2 bytes) and
	// max_idle_timeout (0x01, value 3000).
	content := []byte{
		0x04, 0x01, 0x64,
		0x0f, 0x02, 0xaa, 0xbb,
		0x01, 0x02, 0x4b, 0xb8,
	}
	f := &Fingerprint{}
	err := f.handleExtension(ExtQuicTransportParameters, cryptobyte.String(content))
	assert.NoError(t, err)
	assert.Equal(t, []uint64{0x04, 0x0f, 0x01}, f.QuicTransportParams)
	assert.Equal(t, []uint16{ExtQuicTransportParameters}, f.Extensions)
}
