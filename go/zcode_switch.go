package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// zcode-switch persists one stable virtual_device_mid per account under
// ~/.zcode-switch/accounts/<id>.json. Claim eligibility is bound to that MID:
// a plugin that invents its own MID looks like a different device and gets an
// empty preview even with the same JWT. These helpers read the very same MID
// so the plugin shares the desktop tool's device identity.

type zcodeSwitchAccount struct {
	ID               string                     `json:"id"`
	Name             string                     `json:"name"`
	VirtualDeviceMID string                     `json:"virtual_device_mid"`
	Credentials      map[string]json.RawMessage `json:"credentials"`
}

func zcodeSwitchHome() string {
	if s := strings.TrimSpace(os.Getenv("ZCODE_SWITCH_HOME")); s != "" {
		return s
	}
	return strings.TrimSpace(os.Getenv("HOME"))
}

func zcodeSwitchDataRoot(home string) string {
	if s := strings.TrimSpace(os.Getenv("ZCODE_SWITCH_DATA_ROOT")); s != "" {
		return s
	}
	// ZCode 3.x lets the user move its data directory in setting.json; the
	// live credentials and telemetry files follow dataBaseDir when it is set.
	if s := zcodeBootstrapDataBaseDir(home); s != "" {
		return s
	}
	if s := strings.TrimSpace(os.Getenv("ZCODE_DATA_BASE_DIR")); s != "" {
		return s
	}
	return home
}

func zcodeBootstrapDataBaseDir(home string) string {
	if home == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(home, ".zcode", "v2", "setting.json"))
	if err != nil {
		return ""
	}
	var doc struct {
		DataBaseDir string `json:"dataBaseDir"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return ""
	}
	dir := strings.TrimSpace(doc.DataBaseDir)
	if dir == "" || !filepath.IsAbs(dir) {
		return ""
	}
	return dir
}

func zcodeCredentialSecret(home string) string {
	if s := os.Getenv("ZCODE_CREDENTIAL_SECRET"); s != "" {
		return s
	}
	username := strings.TrimSpace(os.Getenv("USER"))
	if username == "" {
		username = strings.TrimSpace(os.Getenv("LOGNAME"))
	}
	if username == "" {
		if out, err := exec.Command("id", "-un").Output(); err == nil {
			username = strings.TrimSpace(string(out))
		}
	}
	if username == "" {
		username = "unknown"
	}
	return "zcode-credential-fallback:linux:" + home + ":" + username
}

// zcodeDecrypt mirrors zcrypto.decrypt_with_secret: enc:v1:<nonce>.<tag>.<ct>
// with AES-256-GCM, key = sha256(secret), base64url without padding.
//
// ZCode 3.18 introduced enc:v2:{source}:{fingerprint}:{payload}. Source "env"
// keeps the v1 key derivation; source "os" stores a random 32-byte key in the
// OS keyring under service "ZCode Credential Encryption" and user
// sha256(absolute credentials.json path), base64url encoded. The fingerprint is
// the first 12 bytes of sha256(key) in hex and self-checks the key.
func zcodeDecrypt(value, secret string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "enc:v1:") {
		key := sha256.Sum256([]byte(secret))
		return zcodeDecryptWithKey(value, "enc:v1:", key[:], "")
	}
	if strings.HasPrefix(value, "enc:v2:env:") {
		key := sha256.Sum256([]byte(secret))
		return zcodeDecryptWithKey(value, "enc:v2:env:", key[:], "")
	}
	if strings.HasPrefix(value, "enc:v2:os:") {
		credPath := filepath.Join(zcodeSwitchDataRoot(zcodeSwitchHome()), ".zcode", "v2", "credentials.json")
		return zcodeDecryptOS(value, credPath)
	}
	return value
}

func zcodeDecryptOS(value, credentialsPath string) string {
	abs, err := filepath.Abs(credentialsPath)
	if err != nil {
		return ""
	}
	userSum := sha256.Sum256([]byte(abs))
	keyB64 := zcodeKeyringLookup("ZCode Credential Encryption", hex.EncodeToString(userSum[:]))
	if keyB64 == "" {
		return ""
	}
	key, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(keyB64))
	if err != nil {
		key, err = base64.URLEncoding.DecodeString(strings.TrimSpace(keyB64))
	}
	if err != nil || len(key) != 32 {
		return ""
	}
	return zcodeDecryptWithKey(value, "enc:v2:os:", key, "")
}

func zcodeKeyringLookup(service, user string) string {
	switch runtime.GOOS {
	case "linux":
		if _, err := exec.LookPath("secret-tool"); err != nil {
			return ""
		}
		out, err := exec.Command("secret-tool", "lookup", "service", service, "username", user).Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	case "darwin":
		if _, err := exec.LookPath("security"); err != nil {
			return ""
		}
		out, err := exec.Command("security", "find-generic-password", "-s", service, "-a", user, "-w").Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	default:
		return ""
	}
}

// zcodeDecryptWithKey decrypts an enc:v1 or enc:v2 payload. prefix is the
// literal prefix up to the payload; for enc:v2 the source and fingerprint sit
// between the prefix and the nonce.tag.ct payload.
func zcodeDecryptWithKey(value, prefix string, key []byte, _ string) string {
	rest := strings.TrimPrefix(value, prefix)
	if strings.HasPrefix(prefix, "enc:v2:") {
		// value is enc:v2:{source}:{fingerprint}:{payload}; after trimming the
		// "enc:v2:{source}:" prefix, rest starts with {fingerprint}:{payload}.
		fp, payload, ok := strings.Cut(rest, ":")
		if !ok {
			return ""
		}
		if want := hex.EncodeToString(sha256Sum(key)[:12]); fp != want {
			return ""
		}
		rest = payload
	}
	parts := strings.Split(rest, ".")
	if len(parts) != 3 {
		return ""
	}
	nonce, e1 := base64.RawURLEncoding.DecodeString(parts[0])
	tag, e2 := base64.RawURLEncoding.DecodeString(parts[1])
	ct, e3 := base64.RawURLEncoding.DecodeString(parts[2])
	if e1 != nil || e2 != nil || e3 != nil || len(nonce) != 12 || len(key) != 32 {
		return ""
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return ""
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return ""
	}
	sealed := append(append([]byte{}, ct...), tag...)
	plain, err := gcm.Open(nil, nonce, sealed, nil)
	if err != nil {
		return ""
	}
	return string(plain)
}

func sha256Sum(key []byte) []byte {
	sum := sha256.Sum256(key)
	return sum[:]
}

func jwtUserID(jwt string) string {
	parts := strings.Split(strings.TrimSpace(jwt), ".")
	if len(parts) < 2 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var p struct {
		UserID string `json:"user_id"`
		Sub    string `json:"sub"`
		ID     string `json:"id"`
	}
	if json.Unmarshal(b, &p) != nil {
		return ""
	}
	for _, s := range []string{p.UserID, p.Sub, p.ID} {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}

// zcodeSwitchMIDForJWT finds the zcode-switch account whose JWT matches the
// credential (or whose user id matches), then returns its virtual_device_mid.
func zcodeSwitchMIDForJWT(jwt string) string {
	jwt = strings.TrimSpace(jwt)
	if jwt == "" {
		return ""
	}
	home := zcodeSwitchHome()
	if home == "" {
		return ""
	}
	dir := filepath.Join(home, ".zcode-switch", "accounts")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	juid := jwtUserID(jwt)
	secret := zcodeCredentialSecret(home)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var acc zcodeSwitchAccount
		if json.Unmarshal(raw, &acc) != nil || strings.TrimSpace(acc.VirtualDeviceMID) == "" {
			continue
		}
		token := zcodeDecrypt(rawString(acc.Credentials["zcodejwttoken"]), secret)
		if token == jwt {
			return acc.VirtualDeviceMID
		}
		if juid != "" && jwtUserID(token) == juid {
			return acc.VirtualDeviceMID
		}
	}
	return ""
}

// zcodeSwitchTelemetryMID is the deviceMid written by zcode-switch when it
// switches to an account. It is a fallback when no per-account match exists.
func zcodeSwitchTelemetryMID() string {
	home := zcodeSwitchHome()
	if home == "" {
		return ""
	}
	p := filepath.Join(zcodeSwitchDataRoot(home), ".zcode", "v2", "telemetry-state.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	var v struct {
		DeviceMID string `json:"deviceMid"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return ""
	}
	return strings.TrimSpace(v.DeviceMID)
}
