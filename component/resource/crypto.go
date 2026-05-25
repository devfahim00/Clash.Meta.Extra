package resource

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
)

const resEncPassphrase = "2f2n2l2o"

var resMagic = []byte("FCLENC:")

func resDeriveKey(passphrase string) []byte {
	hash := sha256.Sum256([]byte(passphrase))
	return hash[:]
}

func resEncryptData(plaintext []byte) ([]byte, error) {
	key := resDeriveKey(resEncPassphrase)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	result := make([]byte, 0, len(resMagic)+len(ciphertext))
	result = append(result, resMagic...)
	result = append(result, ciphertext...)
	return result, nil
}

func resDecryptData(data []byte) ([]byte, error) {
	if len(data) < len(resMagic) || string(data[:len(resMagic)]) != string(resMagic) {
		return data, nil
	}
	ciphertext := data[len(resMagic):]
	key := resDeriveKey(resEncPassphrase)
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
