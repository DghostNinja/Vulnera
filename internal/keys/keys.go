package keys

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"vulnera/internal/model"
	"vulnera/internal/store"
)

const (
	masterKeyEnv  = "VULNERA_MASTER_KEY"
	masterKeyFile = "master.key"
	cipherPrefix  = "v1:"
)

// Manager encrypts provider keys at rest with AES-256-GCM and resolves keys in
// the order: user key, workspace key, environment variable.
type Manager struct {
	Store   *store.Store
	DataDir string
	aead    cipher.AEAD
}

// New loads the master key from VULNERA_MASTER_KEY or <dataDir>/master.key,
// generating the file with 0600 permissions when it does not exist.
func New(st *store.Store, dataDir string) (*Manager, error) {
	if dataDir == "" {
		return nil, fmt.Errorf("data directory required for key manager")
	}
	master, err := loadMasterKey(dataDir)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(master)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm: %w", err)
	}
	return &Manager{Store: st, DataDir: dataDir, aead: aead}, nil
}

func loadMasterKey(dataDir string) ([]byte, error) {
	if env := strings.TrimSpace(os.Getenv(masterKeyEnv)); env != "" {
		key, err := parseMasterKey(env)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", masterKeyEnv, err)
		}
		return key, nil
	}
	path := filepath.Join(dataDir, masterKeyFile)
	if data, err := os.ReadFile(path); err == nil {
		key, perr := parseMasterKey(strings.TrimSpace(string(data)))
		if perr != nil {
			return nil, fmt.Errorf("master key file %s: %w", path, perr)
		}
		return key, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read master key: %w", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate master key: %w", err)
	}
	content := hex.EncodeToString(key) + "\n"
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			data, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil, rerr
			}
			return parseMasterKey(strings.TrimSpace(string(data)))
		}
		return nil, fmt.Errorf("create master key: %w", err)
	}
	if _, err := f.WriteString(content); err != nil {
		f.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("write master key: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	return key, nil
}

func parseMasterKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("empty master key")
	}
	if len(raw) == 64 {
		if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}
	if len(raw) == 32 {
		return []byte(raw), nil
	}
	// Treat any other configured value as a passphrase and derive a 32 byte key.
	sum := sha256.Sum256([]byte(raw))
	return sum[:], nil
}

func (m *Manager) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", fmt.Errorf("secret value is empty")
	}
	nonce := make([]byte, m.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := m.aead.Seal(nil, nonce, []byte(plaintext), nil)
	buf := append(nonce, sealed...)
	return cipherPrefix + base64.StdEncoding.EncodeToString(buf), nil
}

func (m *Manager) Decrypt(ciphertext string) (string, error) {
	if !strings.HasPrefix(ciphertext, cipherPrefix) {
		return "", fmt.Errorf("unsupported ciphertext format")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ciphertext, cipherPrefix))
	if err != nil {
		return "", fmt.Errorf("decode ciphertext: %w", err)
	}
	ns := m.aead.NonceSize()
	if len(raw) < ns {
		return "", fmt.Errorf("ciphertext too short")
	}
	plain, err := m.aead.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", fmt.Errorf("decrypt: %w", err)
	}
	return string(plain), nil
}

func (m *Manager) audit(actor, action, resource, detail string) {
	if m.Store == nil {
		return
	}
	_ = m.Store.InsertAudit(&model.AuditEntry{
		Actor: actor, Action: action, Resource: resource, Detail: detail,
	})
}

func last4(secret string) string {
	r := []rune(secret)
	if len(r) <= 4 {
		return "****"
	}
	return string(r[len(r)-4:])
}

// Add encrypts and stores a provider key. The plaintext is never persisted or
// audited.
func (m *Manager) Add(actor, owner, provider, label, secret string) (*model.APIKey, error) {
	if m.Store == nil {
		return nil, fmt.Errorf("store not configured")
	}
	if strings.TrimSpace(provider) == "" {
		return nil, fmt.Errorf("provider required")
	}
	if secret == "" {
		return nil, fmt.Errorf("key value required")
	}
	if owner == "" {
		owner = "workspace"
	}
	ct, err := m.Encrypt(secret)
	if err != nil {
		return nil, err
	}
	k := &model.APIKey{
		Owner: owner, Provider: strings.ToLower(provider), Label: label,
		Ciphertext: ct, Last4: last4(secret),
	}
	if err := m.Store.CreateAPIKey(k); err != nil {
		return nil, err
	}
	m.audit(actor, "key.add", k.ID, fmt.Sprintf("provider=%s owner=%s last4=%s", k.Provider, k.Owner, k.Last4))
	return k, nil
}

func (m *Manager) List(owner string) ([]model.APIKey, error) {
	if m.Store == nil {
		return nil, fmt.Errorf("store not configured")
	}
	return m.Store.ListAPIKeys(owner)
}

func (m *Manager) Get(id string) (*model.APIKey, error) {
	if m.Store == nil {
		return nil, fmt.Errorf("store not configured")
	}
	return m.Store.GetAPIKey(id)
}

func (m *Manager) Remove(actor, id string) error {
	if m.Store == nil {
		return fmt.Errorf("store not configured")
	}
	k, err := m.Store.GetAPIKey(id)
	if err != nil {
		return err
	}
	if err := m.Store.DeleteAPIKey(id); err != nil {
		return err
	}
	m.audit(actor, "key.remove", id, fmt.Sprintf("provider=%s last4=%s", k.Provider, k.Last4))
	return nil
}

// Rotate replaces the encrypted value for an existing key and audits the
// rotation without logging either value.
func (m *Manager) Rotate(actor, id, secret string) (*model.APIKey, error) {
	if m.Store == nil {
		return nil, fmt.Errorf("store not configured")
	}
	if secret == "" {
		return nil, fmt.Errorf("key value required")
	}
	k, err := m.Store.GetAPIKey(id)
	if err != nil {
		return nil, err
	}
	ct, err := m.Encrypt(secret)
	if err != nil {
		return nil, err
	}
	l4 := last4(secret)
	if err := m.Store.UpdateAPIKeyCiphertext(id, ct, l4); err != nil {
		return nil, err
	}
	k.Ciphertext = ct
	k.Last4 = l4
	m.audit(actor, "key.rotate", id, fmt.Sprintf("provider=%s last4=%s", k.Provider, l4))
	return k, nil
}

// DecryptKey decrypts a stored key and audits the access.
func (m *Manager) DecryptKey(actor string, k *model.APIKey) (string, error) {
	if k == nil {
		return "", fmt.Errorf("key not found")
	}
	plain, err := m.Decrypt(k.Ciphertext)
	if err != nil {
		return "", err
	}
	if m.Store != nil {
		_ = m.Store.TouchAPIKey(k.ID, model.Now())
	}
	m.audit(actor, "key.use", k.ID, fmt.Sprintf("provider=%s source=stored last4=%s", k.Provider, k.Last4))
	return plain, nil
}

// Resolve returns the provider key using the resolution order user key ->
// workspace key -> environment variable. Every resolution is audited; the
// secret value is never written to the audit detail.
func (m *Manager) Resolve(provider, userID, envName string) (secret string, source string, keyID string, err error) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if m.Store != nil && provider != "" {
		if userID != "" && userID != "workspace" {
			if k, kerr := m.Store.FindAPIKey(userID, provider); kerr == nil && k != nil {
				if plain, derr := m.Decrypt(k.Ciphertext); derr == nil {
					_ = m.Store.TouchAPIKey(k.ID, model.Now())
					m.audit(userID, "key.use", k.ID, fmt.Sprintf("provider=%s source=user last4=%s", provider, k.Last4))
					return plain, "user:" + k.ID, k.ID, nil
				}
			}
		}
		if k, kerr := m.Store.FindAPIKey("workspace", provider); kerr == nil && k != nil {
			if plain, derr := m.Decrypt(k.Ciphertext); derr == nil {
				_ = m.Store.TouchAPIKey(k.ID, model.Now())
				actor := userID
				if actor == "" {
					actor = "workspace"
				}
				m.audit(actor, "key.use", k.ID, fmt.Sprintf("provider=%s source=workspace last4=%s", provider, k.Last4))
				return plain, "workspace:" + k.ID, k.ID, nil
			}
		}
	}
	if envName != "" {
		if v := os.Getenv(envName); v != "" {
			actor := userID
			if actor == "" {
				actor = "system"
			}
			m.audit(actor, "key.use", "env:"+envName, fmt.Sprintf("provider=%s source=env", provider))
			return v, "env:" + envName, "", nil
		}
	}
	return "", "", "", nil
}

// HashToken returns the sha256 hex digest used to store personal access tokens.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// NewPersonalToken returns the plaintext token, its stored hash, and a display
// prefix. The plaintext is shown once and never stored.
func NewPersonalToken() (token, hash, prefix string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", "", err
	}
	token = hex.EncodeToString(b)
	hash = HashToken(token)
	prefix = token[:8]
	return token, hash, prefix, nil
}
