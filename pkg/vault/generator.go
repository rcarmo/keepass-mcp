package vault

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	lowerChars     = "abcdefghijklmnopqrstuvwxyz"
	upperChars     = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digitChars     = "0123456789"
	symbolChars    = "!@#$%^&*()-_=+[]{};:,.<>?"
	ambiguousChars = "0O1lI|"
)

// GenerateOptions configures CSPRNG secret generation.
type GenerateOptions struct {
	Kind             string `json:"kind"` // password, passphrase, token, hex, base64url
	Length           int    `json:"length,omitempty"`
	Words            int    `json:"words,omitempty"`
	Bytes            int    `json:"bytes,omitempty"`
	Separator        string `json:"separator,omitempty"`
	Capitalize       bool   `json:"capitalize,omitempty"`
	IncludeNumber    bool   `json:"include_number,omitempty"`
	Lowercase        *bool  `json:"lowercase,omitempty"`
	Uppercase        *bool  `json:"uppercase,omitempty"`
	Digits           *bool  `json:"digits,omitempty"`
	Symbols          *bool  `json:"symbols,omitempty"`
	ExcludeAmbiguous bool   `json:"exclude_ambiguous,omitempty"`
	Prefix           string `json:"prefix,omitempty"`
}

// GeneratedSecret holds a newly generated CSPRNG secret and its calculated entropy.
type GeneratedSecret struct {
	Kind        string  `json:"kind"`
	Value       string  `json:"value"`
	Length      int     `json:"length"`
	EntropyBits float64 `json:"entropy_bits"`
}

// GenerateSecret produces a cryptographically random password, passphrase, or token.
func GenerateSecret(opts GenerateOptions) (*GeneratedSecret, error) {
	kind := strings.ToLower(strings.TrimSpace(opts.Kind))
	if kind == "" {
		kind = "password"
	}

	switch kind {
	case "password":
		return generatePassword(opts)
	case "passphrase":
		return generatePassphrase(opts)
	case "token", "base64url":
		return generateTokenBytes(opts, "base64url")
	case "hex":
		return generateTokenBytes(opts, "hex")
	default:
		return nil, fmt.Errorf("unsupported generator kind %q (expected password, passphrase, token, base64url, or hex)", opts.Kind)
	}
}

func generatePassword(opts GenerateOptions) (*GeneratedSecret, error) {
	length := opts.Length
	if length == 0 {
		length = 24
	}
	if length < 8 || length > 512 {
		return nil, fmt.Errorf("password length must be between 8 and 512 (got %d)", length)
	}

	useLower := opts.Lowercase == nil || *opts.Lowercase
	useUpper := opts.Uppercase == nil || *opts.Uppercase
	useDigits := opts.Digits == nil || *opts.Digits
	useSymbols := opts.Symbols == nil || *opts.Symbols

	var classes []string
	if useLower {
		classes = append(classes, filterChars(lowerChars, opts.ExcludeAmbiguous))
	}
	if useUpper {
		classes = append(classes, filterChars(upperChars, opts.ExcludeAmbiguous))
	}
	if useDigits {
		classes = append(classes, filterChars(digitChars, opts.ExcludeAmbiguous))
	}
	if useSymbols {
		classes = append(classes, filterChars(symbolChars, opts.ExcludeAmbiguous))
	}
	if len(classes) == 0 {
		return nil, errors.New("at least one character class (lowercase, uppercase, digits, symbols) must be enabled")
	}

	pool := strings.Join(classes, "")
	if len(pool) == 0 {
		return nil, errors.New("character pool is empty")
	}

	buf := make([]byte, length)
	// Guarantee at least one character from each enabled class
	for i, cls := range classes {
		if i >= length {
			break
		}
		idx, err := cryptoRandInt(len(cls))
		if err != nil {
			return nil, err
		}
		buf[i] = cls[idx]
	}
	for i := len(classes); i < length; i++ {
		idx, err := cryptoRandInt(len(pool))
		if err != nil {
			return nil, err
		}
		buf[i] = pool[idx]
	}
	// Fisher-Yates CSPRNG shuffle so guaranteed characters are uniformly distributed
	for i := length - 1; i > 0; i-- {
		j, err := cryptoRandInt(i + 1)
		if err != nil {
			return nil, err
		}
		buf[i], buf[j] = buf[j], buf[i]
	}

	val := opts.Prefix + string(buf)
	entropy := math.Round(float64(length)*math.Log2(float64(len(pool)))*10) / 10
	return &GeneratedSecret{
		Kind:        "password",
		Value:       val,
		Length:      len(val),
		EntropyBits: entropy,
	}, nil
}

func generatePassphrase(opts GenerateOptions) (*GeneratedSecret, error) {
	words := opts.Words
	if words == 0 {
		words = 6
	}
	if words < 4 || words > 24 {
		return nil, fmt.Errorf("passphrase words must be between 4 and 24 (got %d)", words)
	}
	sep := opts.Separator
	if sep == "" {
		sep = "-"
	}

	dictLen := len(passphraseWordlist)
	picked := make([]string, words)
	for i := 0; i < words; i++ {
		idx, err := cryptoRandInt(dictLen)
		if err != nil {
			return nil, err
		}
		w := passphraseWordlist[idx]
		if opts.Capitalize && len(w) > 0 {
			w = strings.ToUpper(w[:1]) + w[1:]
		}
		picked[i] = w
	}

	entropy := float64(words) * math.Log2(float64(dictLen))
	if opts.IncludeNumber {
		num, err := cryptoRandInt(1000)
		if err != nil {
			return nil, err
		}
		pos, err := cryptoRandInt(words)
		if err != nil {
			return nil, err
		}
		picked[pos] = fmt.Sprintf("%s%d", picked[pos], num)
		entropy += math.Log2(1000)
	}

	val := opts.Prefix + strings.Join(picked, sep)
	return &GeneratedSecret{
		Kind:        "passphrase",
		Value:       val,
		Length:      len(val),
		EntropyBits: math.Round(entropy*10) / 10,
	}, nil
}

func generateTokenBytes(opts GenerateOptions, encoding string) (*GeneratedSecret, error) {
	numBytes := opts.Bytes
	if numBytes == 0 {
		numBytes = 32
	}
	if numBytes < 16 || numBytes > 256 {
		return nil, fmt.Errorf("token bytes must be between 16 and 256 (got %d)", numBytes)
	}
	raw := make([]byte, numBytes)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	var body string
	if encoding == "hex" {
		body = hex.EncodeToString(raw)
	} else {
		body = base64.RawURLEncoding.EncodeToString(raw)
	}
	val := opts.Prefix + body
	return &GeneratedSecret{
		Kind:        encoding,
		Value:       val,
		Length:      len(val),
		EntropyBits: float64(numBytes * 8),
	}, nil
}

func filterChars(chars string, excludeAmbiguous bool) string {
	if !excludeAmbiguous {
		return chars
	}
	var b strings.Builder
	for _, r := range chars {
		if !strings.ContainsRune(ambiguousChars, r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func cryptoRandInt(max int) (int, error) {
	if max <= 0 {
		return 0, errors.New("invalid random bound")
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0, err
	}
	return int(n.Int64()), nil
}

// SSHKeyPair holds generated OpenSSH private/public key material and fingerprint.
type SSHKeyPair struct {
	Algorithm     string `json:"algorithm"`
	Bits          int    `json:"bits"`
	PrivateKeyPEM string `json:"private_key_pem"`
	PublicKey     string `json:"public_key"`
	Fingerprint   string `json:"fingerprint"`
	Comment       string `json:"comment,omitempty"`
}

// GenerateSSHKeyPair generates an OpenSSH Ed25519 or RSA keypair.
func GenerateSSHKeyPair(algorithm string, bits int, comment, passphrase string) (*SSHKeyPair, error) {
	algo := strings.ToLower(strings.TrimSpace(algorithm))
	if algo == "" {
		algo = "ed25519"
	}

	var privKey any
	var sshPub ssh.PublicKey
	var actualBits int

	switch algo {
	case "ed25519":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ed25519 key: %w", err)
		}
		sp, err := ssh.NewPublicKey(pub)
		if err != nil {
			return nil, err
		}
		privKey = priv
		sshPub = sp
		actualBits = 256
	case "rsa":
		if bits == 0 {
			bits = 4096
		}
		if bits != 2048 && bits != 3072 && bits != 4096 {
			return nil, fmt.Errorf("RSA key bits must be 2048, 3072, or 4096 (got %d)", bits)
		}
		priv, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			return nil, fmt.Errorf("generate rsa key: %w", err)
		}
		sp, err := ssh.NewPublicKey(&priv.PublicKey)
		if err != nil {
			return nil, err
		}
		privKey = priv
		sshPub = sp
		actualBits = bits
	default:
		return nil, fmt.Errorf("unsupported SSH key algorithm %q (expected ed25519 or rsa)", algorithm)
	}

	var pemBlock *pem.Block
	var err error
	if passphrase != "" {
		pemBlock, err = ssh.MarshalPrivateKeyWithPassphrase(privKey, comment, []byte(passphrase))
	} else {
		pemBlock, err = ssh.MarshalPrivateKey(privKey, comment)
	}
	if err != nil {
		return nil, fmt.Errorf("marshal OpenSSH private key: %w", err)
	}

	privPEM := string(pem.EncodeToMemory(pemBlock))
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if strings.TrimSpace(comment) != "" {
		pubLine += " " + strings.TrimSpace(comment)
	}

	return &SSHKeyPair{
		Algorithm:     algo,
		Bits:          actualBits,
		PrivateKeyPEM: privPEM,
		PublicKey:     pubLine,
		Fingerprint:   ssh.FingerprintSHA256(sshPub),
		Comment:       comment,
	}, nil
}

// KeyInspection summarizes non-secret cryptographic identity details for SSH keys and X.509 certificates.
type KeyInspection struct {
	HasPrivateKey     bool     `json:"has_private_key"`
	EncryptedKey      bool     `json:"encrypted_private_key,omitempty"`
	KeyAlgorithm      string   `json:"key_algorithm,omitempty"`
	PublicKey         string   `json:"public_key,omitempty"`
	FingerprintSHA256 string   `json:"fingerprint_sha256,omitempty"`
	Comment           string   `json:"comment,omitempty"`
	CertSubject       string   `json:"cert_subject,omitempty"`
	CertIssuer        string   `json:"cert_issuer,omitempty"`
	CertDNSNames      []string `json:"cert_dns_names,omitempty"`
	CertNotBefore     string   `json:"cert_not_before,omitempty"`
	CertNotAfter      string   `json:"cert_not_after,omitempty"`
	CertExpired       *bool    `json:"cert_expired,omitempty"`
	CertSerial        string   `json:"cert_serial,omitempty"`
	ParseNotes        []string `json:"parse_notes,omitempty"`
}

// InspectKeyMaterial extracts public keys, SHA256 fingerprints, and X.509 metadata without exposing private keys.
func InspectKeyMaterial(privateKeyPEM, publicKeyText, certPEM, passphrase string) KeyInspection {
	var out KeyInspection
	privTrimmed := strings.TrimSpace(privateKeyPEM)
	pubTrimmed := strings.TrimSpace(publicKeyText)
	certTrimmed := strings.TrimSpace(certPEM)

	if privTrimmed != "" {
		out.HasPrivateKey = true
		var signer ssh.Signer
		var err error
		if passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(privTrimmed), []byte(passphrase))
			if err == nil {
				out.EncryptedKey = true
			}
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(privTrimmed))
			var passErr *ssh.PassphraseMissingError
			if errors.As(err, &passErr) {
				out.EncryptedKey = true
				if passErr.PublicKey != nil {
					out.KeyAlgorithm = passErr.PublicKey.Type()
					out.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(passErr.PublicKey)))
					out.FingerprintSHA256 = ssh.FingerprintSHA256(passErr.PublicKey)
				} else {
					out.ParseNotes = append(out.ParseNotes, "Private key is passphrase-protected; public key embedded header unavailable without passphrase.")
				}
			}
		}
		if signer != nil {
			pk := signer.PublicKey()
			out.KeyAlgorithm = pk.Type()
			out.FingerprintSHA256 = ssh.FingerprintSHA256(pk)
			if pubTrimmed == "" {
				out.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
			}
		} else if err != nil && !out.EncryptedKey {
			out.ParseNotes = append(out.ParseNotes, "Private key is present (non-OpenSSH or custom format).")
		}
	}

	if pubTrimmed != "" {
		parsedPub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(pubTrimmed))
		if err == nil {
			out.KeyAlgorithm = parsedPub.Type()
			out.FingerprintSHA256 = ssh.FingerprintSHA256(parsedPub)
			out.PublicKey = pubTrimmed
			if comment != "" {
				out.Comment = comment
			}
		} else {
			// Check if publicKeyText is PEM public key or X.509 cert
			if block, _ := pem.Decode([]byte(pubTrimmed)); block != nil {
				if block.Type == "CERTIFICATE" && certTrimmed == "" {
					certTrimmed = pubTrimmed
				} else if pubIfc, pErr := x509.ParsePKIXPublicKey(block.Bytes); pErr == nil {
					if sp, sErr := ssh.NewPublicKey(pubIfc); sErr == nil {
						out.KeyAlgorithm = sp.Type()
						out.FingerprintSHA256 = ssh.FingerprintSHA256(sp)
					}
					out.PublicKey = pubTrimmed
				} else {
					out.PublicKey = pubTrimmed
				}
			} else {
				out.PublicKey = pubTrimmed
			}
		}
	}

	if certTrimmed == "" && strings.Contains(privTrimmed, "BEGIN CERTIFICATE") {
		certTrimmed = privTrimmed
	}
	if certTrimmed != "" {
		rest := []byte(certTrimmed)
		for {
			block, rem := pem.Decode(rest)
			if block == nil {
				break
			}
			rest = rem
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				out.ParseNotes = append(out.ParseNotes, "Failed to parse X.509 certificate: "+err.Error())
				break
			}
			out.CertSubject = cert.Subject.String()
			out.CertIssuer = cert.Issuer.String()
			out.CertDNSNames = cert.DNSNames
			out.CertNotBefore = cert.NotBefore.UTC().Format(time.RFC3339)
			out.CertNotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
			expired := time.Now().UTC().After(cert.NotAfter)
			out.CertExpired = &expired
			out.CertSerial = cert.SerialNumber.Text(16)
			if out.FingerprintSHA256 == "" && cert.PublicKey != nil {
				if sp, sErr := ssh.NewPublicKey(cert.PublicKey); sErr == nil {
					out.KeyAlgorithm = sp.Type()
					out.FingerprintSHA256 = ssh.FingerprintSHA256(sp)
				}
			}
			break
		}
	}

	return out
}
