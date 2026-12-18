package dactyloscopy

import (
	"fmt"

	"golang.org/x/crypto/cryptobyte"
)

// Fingerprint represents a TLS client fingerprint which can be used to extract
// various fingerprint formats
type Fingerprint struct {
	MessageType         uint8    `json:"message_type"`
	RecordTLSVersion    uint16   `json:"record_tls_version"`
	TLSVersion          uint16   `json:"tls_version"`
	Ciphersuite         []uint16 `json:"ciphersuite"`
	Compression         []uint8  `json:"compression"`
	Extensions          []uint16 `json:"extensions"`
	SupportedGroups     []uint16 `json:"supported_groups"`
	SigAlg              []uint16 `json:"sig_alg"`
	EcPointFmt          []uint8  `json:"ec_point_fmt"`
	Grease              bool     `json:"grease"`
	SessionID           bool     `json:"session_id"`
	ECH                 bool     `json:"ech,omitempty"`
	SupportedVersions   []uint16 `json:"supported_versions"`
	ALPNProtocols       []string `json:"alpn_protocols"`
	KeyShareGroups      []uint16 `json:"key_share_groups,omitempty"`
	PSKKeyExchangeModes []uint8  `json:"psk_key_exchange_modes,omitempty"`
	Cookie              string   `json:"cookie,omitempty"`
	RenegotiationInfo   string   `json:"renegotiation_info,omitempty"`
	SessionTicketLen    int      `json:"session_ticket_len,omitempty"`

	// Fields for extensions that carry fixed-size or list values beyond
	// mere presence. Presence-only extensions are covered by Extensions.
	MaxFragmentLength       uint8    `json:"max_fragment_length,omitempty"`
	Heartbeat               uint8    `json:"heartbeat,omitempty"`
	RecordSizeLimit         uint16   `json:"record_size_limit,omitempty"`
	CompressCertificate     []uint16 `json:"compress_certificate,omitempty"`
	CertificateAuthorities  []string `json:"certificate_authorities,omitempty"`
	SignatureAlgorithmsCert []uint16 `json:"signature_algorithms_cert,omitempty"`
	PSKIdentities           int      `json:"psk_identities,omitempty"`
	QuicTransportParams     []uint64 `json:"quic_transport_params,omitempty"`

	//LB1               string   `json:"lb1,omitempty"`
	JA3 string `json:"ja3,omitempty"`
	JA4 string `json:"ja4,omitempty"`
	SNI string `json:"sni,omitempty"`

	rawSuites     cryptobyte.String
	rawExtensions cryptobyte.String
	Err           error `json:"-"`
}

// Validate checks if the fingerprint data is valid
func (f *Fingerprint) Validate() error {
	// Check required fields
	if f.MessageType != HandshakeType {
		return fmt.Errorf("invalid message type: %d", f.MessageType)
	}

	if len(f.Ciphersuite) == 0 {
		return fmt.Errorf("no ciphersuites present")
	}

	if len(f.Extensions) == 0 {
		return fmt.Errorf("no extensions present")
	}

	// Check version numbers are valid
	if f.TLSVersion == 0 {
		return fmt.Errorf("invalid TLS version")
	}

	return nil
}
