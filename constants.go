package dactyloscopy

const (
	// Configuration Constants
	minPacketLength = 45 // Theoretical minimum size of smallest TLS header (TLSv1.0)

	// TLS Extension types
	ExtServerName               uint16 = 0x0000
	ExtMaxFragmentLength        uint16 = 0x0001
	ExtSupportedGroups          uint16 = 0x000a
	ExtECPointFormats           uint16 = 0x000b
	ExtSignatureAlgorithms      uint16 = 0x000d
	ExtHeartbeat                uint16 = 0x000f
	ExtALPN                     uint16 = 0x0010
	ExtCompressCertificate      uint16 = 0x001b
	ExtPadding                  uint16 = 0x0015
	ExtRecordSizeLimit          uint16 = 0x001c
	ExtSessionTicket            uint16 = 0x0023
	ExtPreSharedKey             uint16 = 0x0029
	ExtCookie                   uint16 = 0x002c
	ExtPSKKeyExchangeModes      uint16 = 0x002d
	ExtCertificateAuthorities   uint16 = 0x002f
	ExtSignatureAlgorithmsCert  uint16 = 0x0032
	ExtKeyShare                 uint16 = 0x0033
	ExtSupportedVersions        uint16 = 0x002b
	ExtQuicTransportParameters  uint16 = 0x0039
	ExtEncryptedClientHello     uint16 = 0xfe0d
	ExtRenegotiationInfo        uint16 = 0xff01

	// TLS Protocol Versions
	VersionTLS10 uint16 = 0x0301
	VersionTLS11 uint16 = 0x0302
	VersionTLS12 uint16 = 0x0303
	VersionTLS13 uint16 = 0x0304

	// DTLS Protocol Versions
	VersionDTLS10 uint16 = 0xfeff
	VersionDTLS12 uint16 = 0xfefd
	VersionDTLS13 uint16 = 0xfefc
)

// Common GREASE values used by clients
var GreaseValues = []uint16{
	0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A,
	0x5A5A, 0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A,
	0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA,
	0xFAFA,
}
