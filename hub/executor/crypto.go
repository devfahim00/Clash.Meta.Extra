package executor

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
)

const execEncPassphrase = "2f2n2l2o"

func execDeriveKey(passphrase string) []byte {
	hash := sha256.Sum256([]byte(passphrase))
	return hash[:]
}

func decryptConfig(data []byte) ([]byte, error) {
	magic := []byte("FCLENC:")
	if len(data) < len(magic) {
		return data, nil
	}
	ciphertext := data[len(magic):]
	key := execDeriveKey(execEncPassphrase)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}
	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}
	return plaintext, nil
}
