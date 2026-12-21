package vault

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tobischo/gokeepasslib/v3"
)

// OTPConfig holds parsed TOTP parameters from an entry.
type OTPConfig struct {
	SecretBytes []byte
	SecretB32   string
	Issuer      string
	Account     string
	Algorithm   string // SHA1, SHA256, SHA512
	Digits      int    // 6, 7, 8
	Period      int    // seconds, default 30
	SourceField string // e.g. "otp", "TimeOtp-Secret-Base32", "TOTP Seed"
	RawURI      string
}

// OTPCodeResult is the response returned when computing a live TOTP code.
type OTPCodeResult struct {
	UUID             string `json:"uuid"`
	Path             string `json:"path"`
	Code             string `json:"code"`
	Digits           int    `json:"digits"`
	Period           int    `json:"period"`
	RemainingSeconds int    `json:"remaining_seconds"`
	Algorithm        string `json:"algorithm"`
	Issuer           string `json:"issuer,omitempty"`
	Account          string `json:"account,omitempty"`
	IssuedAt         string `json:"issued_at"`
	ExpiresAt        string `json:"expires_at"`
	OTPAuthURI       string `json:"otpauth_uri,omitempty"`
}

// ExtractOTPConfig inspects an entry for KeePassXC ('otp'), KeePass 2 ('TimeOtp-*'),
// or TrayTOTP ('TOTP Seed') OTP definitions.
func ExtractOTPConfig(entry *gokeepasslib.Entry) (*OTPConfig, error) {
	if entry == nil {
		return nil, nil
	}

	// 1. KeePassXC / KDBX canonical 'otp' field (or 'TOTP' / 'totp')
	for _, key := range []string{"otp", "OTP", "totp", "TOTP"} {
		raw := strings.TrimSpace(entry.GetContent(key))
		if raw == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(raw), "otpauth://") {
			cfg, err := ParseOTPAuthURI(raw)
			if err != nil {
				return nil, err
			}
			cfg.SourceField = key
			return cfg, nil
		}
		// Raw Base32 seed stored in 'otp'/'TOTP'
		secBytes, cleanB32, err := decodeBase32Secret(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid Base32 secret in field %q: %w", key, err)
		}
		return &OTPConfig{
			SecretBytes: secBytes,
			SecretB32:   cleanB32,
			Account:     entry.GetContent("UserName"),
			Algorithm:   "SHA1",
			Digits:      6,
			Period:      30,
			SourceField: key,
		}, nil
	}

	// 2. KeePass 2 native TimeOtp-* fields
	var secBytes []byte
	var secB32 string
	var srcField string
	if b32 := strings.TrimSpace(entry.GetContent("TimeOtp-Secret-Base32")); b32 != "" {
		var err error
		secBytes, secB32, err = decodeBase32Secret(b32)
		if err != nil {
			return nil, fmt.Errorf("invalid TimeOtp-Secret-Base32: %w", err)
		}
		srcField = "TimeOtp-Secret-Base32"
	} else if hx := strings.TrimSpace(entry.GetContent("TimeOtp-Secret-Hex")); hx != "" {
		decoded, err := hex.DecodeString(strings.ReplaceAll(hx, " ", ""))
		if err != nil || len(decoded) == 0 {
			return nil, errors.New("invalid TimeOtp-Secret-Hex")
		}
		secBytes = decoded
		secB32 = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(decoded)
		srcField = "TimeOtp-Secret-Hex"
	} else if utf := entry.GetContent("TimeOtp-Secret-UTF8"); utf != "" {
		secBytes = []byte(utf)
		secB32 = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secBytes)
		srcField = "TimeOtp-Secret-UTF8"
	}

	if len(secBytes) > 0 {
		digits := 6
		if dStr := strings.TrimSpace(entry.GetContent("TimeOtp-Length")); dStr != "" {
			if d, err := strconv.Atoi(dStr); err == nil && d >= 6 && d <= 10 {
				digits = d
			}
		}
		period := 30
		if pStr := strings.TrimSpace(entry.GetContent("TimeOtp-Period")); pStr != "" {
			if p, err := strconv.Atoi(pStr); err == nil && p > 0 {
				period = p
			}
		}
		algo := normalizeOTPAlgo(entry.GetContent("TimeOtp-Algorithm"))
		return &OTPConfig{
			SecretBytes: secBytes,
			SecretB32:   secB32,
			Account:     entry.GetContent("UserName"),
			Algorithm:   algo,
			Digits:      digits,
			Period:      period,
			SourceField: srcField,
		}, nil
	}

	// 3. TrayTOTP / KeeOtp ('TOTP Seed' + optional 'TOTP Settings' = '30;6')
	if seed := strings.TrimSpace(entry.GetContent("TOTP Seed")); seed != "" {
		sb, cb32, err := decodeBase32Secret(seed)
		if err != nil {
			return nil, fmt.Errorf("invalid TOTP Seed: %w", err)
		}
		period := 30
		digits := 6
		if settings := strings.TrimSpace(entry.GetContent("TOTP Settings")); settings != "" {
			parts := strings.Split(settings, ";")
			if len(parts) >= 1 {
				if p, err := strconv.Atoi(strings.TrimSpace(parts[0])); err == nil && p > 0 {
					period = p
				}
			}
			if len(parts) >= 2 {
				if d, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil && d >= 6 && d <= 10 {
					digits = d
				}
			}
		}
		return &OTPConfig{
			SecretBytes: sb,
			SecretB32:   cb32,
			Account:     entry.GetContent("UserName"),
			Algorithm:   "SHA1",
			Digits:      digits,
			Period:      period,
			SourceField: "TOTP Seed",
		}, nil
	}

	return nil, nil
}

// EntryHasOTP quickly reports whether an entry has OTP fields configured.
func EntryHasOTP(entry *gokeepasslib.Entry) bool {
	if entry == nil {
		return false
	}
	for _, k := range []string{
		"otp", "OTP", "totp", "TOTP",
		"TimeOtp-Secret-Base32", "TimeOtp-Secret-Hex", "TimeOtp-Secret-UTF8",
		"TOTP Seed",
	} {
		if strings.TrimSpace(entry.GetContent(k)) != "" {
			return true
		}
	}
	return false
}

// ParseOTPAuthURI parses an otpauth://totp/... URI.
func ParseOTPAuthURI(rawURI string) (*OTPConfig, error) {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return nil, fmt.Errorf("invalid otpauth URI: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "otpauth") {
		return nil, fmt.Errorf("unsupported OTP URI scheme %q (expected otpauth)", u.Scheme)
	}
	if !strings.EqualFold(u.Host, "totp") {
		return nil, fmt.Errorf("unsupported OTP type %q (only totp is supported)", u.Host)
	}

	label, _ := url.PathUnescape(strings.TrimPrefix(u.Path, "/"))
	var issuer, account string
	if before, after, hasColon := strings.Cut(label, ":"); hasColon {
		issuer = strings.TrimSpace(before)
		account = strings.TrimSpace(after)
	} else {
		account = strings.TrimSpace(label)
	}

	q := u.Query()
	if qIssuer := strings.TrimSpace(q.Get("issuer")); qIssuer != "" {
		issuer = qIssuer
	}
	secretParam := q.Get("secret")
	if strings.TrimSpace(secretParam) == "" {
		return nil, errors.New("otpauth URI is missing required 'secret' parameter")
	}
	secBytes, cleanB32, err := decodeBase32Secret(secretParam)
	if err != nil {
		return nil, fmt.Errorf("invalid otpauth Base32 secret: %w", err)
	}

	algo := normalizeOTPAlgo(q.Get("algorithm"))
	if algo == "" {
		algo = "SHA1"
	}

	digits := 6
	if dStr := strings.TrimSpace(q.Get("digits")); dStr != "" {
		d, err := strconv.Atoi(dStr)
		if err != nil || d < 6 || d > 10 {
			return nil, fmt.Errorf("invalid otpauth digits %q (must be 6..10)", dStr)
		}
		digits = d
	}

	period := 30
	if pStr := strings.TrimSpace(q.Get("period")); pStr != "" {
		p, err := strconv.Atoi(pStr)
		if err != nil || p <= 0 || p > 3600 {
			return nil, fmt.Errorf("invalid otpauth period %q", pStr)
		}
		period = p
	}

	return &OTPConfig{
		SecretBytes: secBytes,
		SecretB32:   cleanB32,
		Issuer:      issuer,
		Account:     account,
		Algorithm:   algo,
		Digits:      digits,
		Period:      period,
		RawURI:      rawURI,
	}, nil
}

// BuildOTPAuthURI validates a raw Base32 secret or existing otpauth:// URI and produces a canonical otpauth://totp/... URI.
func BuildOTPAuthURI(secretOrURI, issuer, account string, digits, period int, algorithm string) (string, *OTPConfig, error) {
	trimmed := strings.TrimSpace(secretOrURI)
	if trimmed == "" {
		return "", nil, errors.New("OTP secret or otpauth:// URI is required")
	}

	var cfg *OTPConfig
	if strings.HasPrefix(strings.ToLower(trimmed), "otpauth://") {
		parsed, err := ParseOTPAuthURI(trimmed)
		if err != nil {
			return "", nil, err
		}
		cfg = parsed
		if issuer != "" {
			cfg.Issuer = issuer
		}
		if account != "" {
			cfg.Account = account
		}
		if digits > 0 {
			cfg.Digits = digits
		}
		if period > 0 {
			cfg.Period = period
		}
		if algorithm != "" {
			cfg.Algorithm = normalizeOTPAlgo(algorithm)
		}
	} else {
		secBytes, cleanB32, err := decodeBase32Secret(trimmed)
		if err != nil {
			return "", nil, fmt.Errorf("invalid Base32 OTP secret: %w", err)
		}
		if digits == 0 {
			digits = 6
		}
		if digits < 6 || digits > 10 {
			return "", nil, fmt.Errorf("invalid digits %d (must be 6..10)", digits)
		}
		if period == 0 {
			period = 30
		}
		if period < 5 || period > 3600 {
			return "", nil, fmt.Errorf("invalid period %d", period)
		}
		algo := "SHA1"
		if algorithm != "" {
			algo = normalizeOTPAlgo(algorithm)
			if algo == "" {
				return "", nil, fmt.Errorf("unsupported OTP algorithm %q (expected SHA1, SHA256, or SHA512)", algorithm)
			}
		}
		cfg = &OTPConfig{
			SecretBytes: secBytes,
			SecretB32:   cleanB32,
			Issuer:      strings.TrimSpace(issuer),
			Account:     strings.TrimSpace(account),
			Algorithm:   algo,
			Digits:      digits,
			Period:      period,
		}
	}

	label := cfg.Account
	if label == "" {
		label = "account"
	}
	if cfg.Issuer != "" {
		label = cfg.Issuer + ":" + label
	}

	q := url.Values{}
	q.Set("secret", cfg.SecretB32)
	if cfg.Issuer != "" {
		q.Set("issuer", cfg.Issuer)
	}
	q.Set("algorithm", cfg.Algorithm)
	q.Set("digits", strconv.Itoa(cfg.Digits))
	q.Set("period", strconv.Itoa(cfg.Period))

	built := fmt.Sprintf("otpauth://totp/%s?%s", url.PathEscape(label), q.Encode())
	cfg.RawURI = built
	return built, cfg, nil
}

// ComputeTOTP generates the RFC 6238 TOTP code at timestamp now.
func ComputeTOTP(cfg *OTPConfig, now time.Time) (code string, remaining int, issuedAt, expiresAt time.Time, err error) {
	if cfg == nil || len(cfg.SecretBytes) == 0 {
		return "", 0, time.Time{}, time.Time{}, errors.New("missing OTP secret")
	}
	period := cfg.Period
	if period <= 0 {
		period = 30
	}
	digits := cfg.Digits
	if digits < 6 || digits > 10 {
		digits = 6
	}

	var hashFn func() hash.Hash
	switch strings.ToUpper(cfg.Algorithm) {
	case "", "SHA1", "HMAC-SHA-1":
		hashFn = sha1.New
	case "SHA256", "HMAC-SHA-256":
		hashFn = sha256.New
	case "SHA512", "HMAC-SHA-512":
		hashFn = sha512.New
	default:
		return "", 0, time.Time{}, time.Time{}, fmt.Errorf("unsupported OTP hash algorithm %q", cfg.Algorithm)
	}

	unixSec := now.UTC().Unix()
	counter := uint64(unixSec / int64(period))
	windowStart := int64(counter) * int64(period)
	windowEnd := windowStart + int64(period)
	rem := int(windowEnd - unixSec)

	var counterBuf [8]byte
	binary.BigEndian.PutUint64(counterBuf[:], counter)

	mac := hmac.New(hashFn, cfg.SecretBytes)
	mac.Write(counterBuf[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	mod := uint32(math.Pow10(digits))
	otpVal := binCode % mod
	formatted := fmt.Sprintf("%0*d", digits, otpVal)

	return formatted, rem, time.Unix(windowStart, 0).UTC(), time.Unix(windowEnd, 0).UTC(), nil
}

func decodeBase32Secret(raw string) ([]byte, string, error) {
	var cleaned strings.Builder
	for _, r := range strings.ToUpper(raw) {
		if r == ' ' || r == '-' || r == '\t' || r == '\n' || r == '\r' || r == '=' {
			continue
		}
		cleaned.WriteRune(r)
	}
	cleanStr := cleaned.String()
	if cleanStr == "" {
		return nil, "", errors.New("empty Base32 secret")
	}
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(cleanStr)
	if err != nil {
		return nil, "", err
	}
	if len(decoded) == 0 {
		return nil, "", errors.New("decoded Base32 secret is empty")
	}
	return decoded, cleanStr, nil
}

func normalizeOTPAlgo(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "SHA1", "SHA-1", "HMAC-SHA-1":
		if raw == "" {
			return "SHA1"
		}
		return "SHA1"
	case "SHA256", "SHA-256", "HMAC-SHA-256":
		return "SHA256"
	case "SHA512", "SHA-512", "HMAC-SHA-512":
		return "SHA512"
	default:
		return ""
	}
}
