package dactyloscopy

import (
	"fmt"

	"golang.org/x/crypto/cryptobyte"
)

func (f *Fingerprint) handleExtension(extensionType uint16, extContent cryptobyte.String) error {

	// This is the extensionType again, but to add to the extensions var for fingerprinting
	switch extensionType {
	case ExtServerName:
		// SNI handling
		var (
			sni      cryptobyte.String
			hostname cryptobyte.String
			sniType  uint16
		)

		if !extContent.ReadUint16LengthPrefixed(&sni) {
			return fmt.Errorf("could not read SNI")
		}

		if !sni.ReadUint16(&sniType) {
			return fmt.Errorf("could not read SNI type, sni=[%X], context=[%X]", sni, extContent)
		}

		// Host Type, hopefully.... ever seen any other? :)
		if sniType == 0 {
			sni.ReadUint8LengthPrefixed(&hostname)
		} else {
			// Non-host_name SNI types (e.g. 1 = authentication identity) are
			// not used for fingerprinting; just consume the body.
			var other cryptobyte.String
			sni.ReadUint8LengthPrefixed(&other)
		}
		f.SNI = string(hostname)
		f.Extensions = append(f.Extensions, extensionType)

	case ExtPadding:
		// Padding handling
		err := skip16(extContent)
		if err != nil {
			return fmt.Errorf("could not read extension padding, err=[%w]", err)
		}
	case ExtSupportedGroups:
		// supported_groups (formerly elliptic_curves; TLS 1.3 reuses this
		// extension for finite-field groups and post-quantum key shares)
		err := read16Length16Pair(&extContent, &f.SupportedGroups)
		if err != nil {
			return fmt.Errorf("could not read supported_groups extension, err=[%w]", err)
		}
		f.Extensions = append(f.Extensions, extensionType)

	case ExtECPointFormats:
		// ecPoint formats
		err := readXLengthYVal(&extContent, &f.EcPointFmt, 1)
		if err != nil {
			return fmt.Errorf("could not read ecPoint extension, err=[%w]", err)
		}
		f.Extensions = append(f.Extensions, extensionType)

	case ExtSignatureAlgorithms:
		// S
		err := read16Length16Pair(&extContent, &f.SigAlg)
		if err != nil {
			return fmt.Errorf("could not read signature algorithms extension, err=[%w]", err)
		}
		f.Extensions = append(f.Extensions, extensionType)

	case ExtSupportedVersions:
		// Supported versions
		err := read8Length16Pair(&extContent, &f.SupportedVersions)
		if err != nil {
			return fmt.Errorf("could not read supported versions extension, err=[%w]", err)
		}
		f.Extensions = append(f.Extensions, extensionType)

	case ExtALPN:
		// ALPN (Application-Layer Protocol Negotiation)
		var alpnList cryptobyte.String
		if !extContent.ReadUint16LengthPrefixed(&alpnList) {
			return fmt.Errorf("could not read ALPN protocol list")
		}
		for !alpnList.Empty() {
			var proto cryptobyte.String
			if !alpnList.ReadUint8LengthPrefixed(&proto) {
				return fmt.Errorf("could not read ALPN protocol name")
			}
			f.ALPNProtocols = append(f.ALPNProtocols, string(proto))
		}
		f.Extensions = append(f.Extensions, extensionType)

	// KeyShare (0x0033)
	case ExtKeyShare:
		// TLS 1.3 KeyShare extension
		var keyShareList cryptobyte.String
		if !extContent.ReadUint16LengthPrefixed(&keyShareList) {
			return fmt.Errorf("could not read key share list")
		}
		for !keyShareList.Empty() {
			var group uint16
			if !keyShareList.ReadUint16(&group) {
				return fmt.Errorf("could not read key share group")
			}
			// Skip key_exchange length and value
			var keyEx cryptobyte.String
			if !keyShareList.ReadUint16LengthPrefixed(&keyEx) {
				return fmt.Errorf("could not read key exchange value")
			}
			f.KeyShareGroups = append(f.KeyShareGroups, group)
		}
		f.Extensions = append(f.Extensions, extensionType)

	// PSK Key Exchange Modes (0x002d)
	case ExtPSKKeyExchangeModes:
		var modes cryptobyte.String
		if !extContent.ReadUint8LengthPrefixed(&modes) {
			return fmt.Errorf("could not read PSK key exchange modes")
		}
		for !modes.Empty() {
			var mode uint8
			if !modes.ReadUint8(&mode) {
				return fmt.Errorf("could not read PSK key exchange mode")
			}
			f.PSKKeyExchangeModes = append(f.PSKKeyExchangeModes, mode)
		}
		f.Extensions = append(f.Extensions, extensionType)

	// Cookie (0x002c)
	case ExtCookie:
		var cookie cryptobyte.String
		if !extContent.ReadUint16LengthPrefixed(&cookie) {
			return fmt.Errorf("could not read cookie value")
		}
		f.Cookie = string(cookie)
		f.Extensions = append(f.Extensions, extensionType)

	// Renegotiation Info (0xff01)
	case ExtRenegotiationInfo:
		var reneg cryptobyte.String
		if !extContent.ReadUint8LengthPrefixed(&reneg) {
			return fmt.Errorf("could not read renegotiation info")
		}
		f.RenegotiationInfo = string(reneg)
		f.Extensions = append(f.Extensions, extensionType)

	// EncryptedClientHello (0xfe0d) - the real ClientHello is encrypted
	// inside; flag that this fingerprint describes the outer decoy hello
	// only, rather than silently treating it as the real thing.
	case ExtEncryptedClientHello:
		f.ECH = true
		f.Extensions = append(f.Extensions, extensionType)

	// QuicTransportParameters (0x0039) - the client's QUIC transport
	// parameters (RFC 9000 section 18): a sequence of (ID, length, value)
	// tuples with variable-length integer IDs and lengths. We record the
	// ordered IDs, which are the stable fingerprinting signal; values are
	// largely ephemeral.
	case ExtQuicTransportParameters:
		for !extContent.Empty() {
			id, ok := readQuicVarint(&extContent)
			if !ok {
				return fmt.Errorf("could not read quic_transport_parameters ID")
			}
			length, ok := readQuicVarint(&extContent)
			if !ok {
				return fmt.Errorf("could not read quic_transport_parameters length")
			}
			if length > uint64(len(extContent)) {
				return fmt.Errorf("quic_transport_parameters value overruns extension")
			}
			if !extContent.Skip(int(length)) {
				return fmt.Errorf("could not skip quic_transport_parameters value")
			}
			f.QuicTransportParams = append(f.QuicTransportParams, id)
		}
		f.Extensions = append(f.Extensions, extensionType)

	// SessionTicket (0x0023)
	case ExtSessionTicket:
		// SessionTicket is just a length-prefixed blob
		f.SessionTicketLen = len(extContent)
		f.Extensions = append(f.Extensions, extensionType)

	// MaxFragmentLength (0x0001) - single fixed-size byte, no inner length
	case ExtMaxFragmentLength:
		var mfl uint8
		if !extContent.ReadUint8(&mfl) {
			return fmt.Errorf("could not read max_fragment_length")
		}
		f.MaxFragmentLength = mfl
		f.Extensions = append(f.Extensions, extensionType)

	// Heartbeat (0x000f) - single fixed-size byte mode
	case ExtHeartbeat:
		var mode uint8
		if !extContent.ReadUint8(&mode) {
			return fmt.Errorf("could not read heartbeat mode")
		}
		f.Heartbeat = mode
		f.Extensions = append(f.Extensions, extensionType)

	// RecordSizeLimit (0x001c) - single fixed-size uint16, no inner length
	case ExtRecordSizeLimit:
		var rsl uint16
		if !extContent.ReadUint16(&rsl) {
			return fmt.Errorf("could not read record_size_limit")
		}
		f.RecordSizeLimit = rsl
		f.Extensions = append(f.Extensions, extensionType)

	// CompressCertificate (0x001b) - RFC 8879. The extension body is a u8
	// length (the byte count of the algorithm list) followed by that many
	// bytes, each algorithm encoded as a u16 (the enum allows values up to
	// 65535, so the field is []uint16). Note the length prefix is u8, not
	// u16, and the algorithms are u16, not u8.
	case ExtCompressCertificate:
		var algos cryptobyte.String
		if !extContent.ReadUint8LengthPrefixed(&algos) {
			return fmt.Errorf("could not read compress_certificate algorithm list")
		}
		for !algos.Empty() {
			var algo uint16
			if !algos.ReadUint16(&algo) {
				return fmt.Errorf("could not read compress_certificate algorithm")
			}
			f.CompressCertificate = append(f.CompressCertificate, algo)
		}
		f.Extensions = append(f.Extensions, extensionType)

	// CertificateAuthorities (0x002f) - length-prefixed list of DNs
	case ExtCertificateAuthorities:
		var caList cryptobyte.String
		if !extContent.ReadUint16LengthPrefixed(&caList) {
			return fmt.Errorf("could not read certificate_authorities list")
		}
		for !caList.Empty() {
			var dn cryptobyte.String
			if !caList.ReadUint16LengthPrefixed(&dn) {
				return fmt.Errorf("could not read certificate_authority DN")
			}
			f.CertificateAuthorities = append(f.CertificateAuthorities, string(dn))
		}
		f.Extensions = append(f.Extensions, extensionType)

	// SignatureAlgorithmsCert (0x0032) - same shape as signature_algorithms
	case ExtSignatureAlgorithmsCert:
		err := read16Length16Pair(&extContent, &f.SignatureAlgorithmsCert)
		if err != nil {
			return fmt.Errorf("could not read signature_algorithms_cert extension, err=[%w]", err)
		}
		f.Extensions = append(f.Extensions, extensionType)

	// PreSharedKey (0x0029) - identities, binders and obfuscated ticket age
	// are ephemeral; we only record how many identities were offered, which
	// is a useful resumption signal.
	case ExtPreSharedKey:
		var idList cryptobyte.String
		if !extContent.ReadUint16LengthPrefixed(&idList) {
			return fmt.Errorf("could not read pre_shared_key identity list")
		}
		for !idList.Empty() {
			var id cryptobyte.String
			if !idList.ReadUint16LengthPrefixed(&id) {
				return fmt.Errorf("could not read pre_shared_key identity")
			}
			f.PSKIdentities++
		}
		f.Extensions = append(f.Extensions, extensionType)

	default:
		// For anything we don't parse specially, just record that the
		// extension was present. The body is already length-delimited by
		// the caller, and we can't safely reinterpret structure we don't
		// recognise (e.g. fixed-size values like record_size_limit have no
		// inner length prefix), so leave the bytes alone.
		f.Extensions = append(f.Extensions, extensionType)
	}
	return nil
}
