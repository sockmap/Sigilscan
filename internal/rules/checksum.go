package rules

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"math/big"
	"strings"
)

const base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
const bech32Alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func CRC32Base62(body string) string {
	sum := crc32.ChecksumIEEE([]byte(body))
	var digits [6]byte
	for i := len(digits) - 1; i >= 0; i-- {
		digits[i] = base62Alphabet[sum%62]
		sum /= 62
	}
	return string(digits[:])
}

func CRC32LittleEndianHex(body string) string {
	var raw [4]byte
	binary.LittleEndian.PutUint32(raw[:], crc32.ChecksumIEEE([]byte(body)))
	return hex.EncodeToString(raw[:])
}

func Base58CheckEncode(payload []byte) string {
	sum := doubleSHA256(payload)
	full := append(append([]byte{}, payload...), sum[:4]...)
	value := new(big.Int).SetBytes(full)
	base := big.NewInt(58)
	digit := new(big.Int)
	var reversed []byte
	for value.Sign() > 0 {
		value.DivMod(value, base, digit)
		reversed = append(reversed, base58Alphabet[digit.Int64()])
	}
	for _, b := range full {
		if b != 0 {
			break
		}
		reversed = append(reversed, base58Alphabet[0])
	}
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	return string(reversed)
}

func Base58CheckDecode(text string) ([]byte, bool) {
	value := new(big.Int)
	base := big.NewInt(58)
	leading := 0
	counting := true
	for i := 0; i < len(text); i++ {
		digit := strings.IndexByte(base58Alphabet, text[i])
		if digit < 0 {
			return nil, false
		}
		if counting && digit == 0 {
			leading++
		} else {
			counting = false
		}
		value.Mul(value, base)
		value.Add(value, big.NewInt(int64(digit)))
	}
	full := append(make([]byte, leading), value.Bytes()...)
	if len(full) < 5 {
		return nil, false
	}
	payload := full[:len(full)-4]
	sum := doubleSHA256(payload)
	return payload, bytes.Equal(sum[:4], full[len(full)-4:])
}

func doubleSHA256(data []byte) [32]byte {
	first := sha256.Sum256(data)
	return sha256.Sum256(first[:])
}

func Bech32Encode(prefix string, values []byte) string {
	padded := append(expandPrefix(prefix), values...)
	padded = append(padded, make([]byte, 6)...)
	mod := bech32Polymod(padded) ^ 1
	var out strings.Builder
	out.WriteString(prefix)
	out.WriteByte('1')
	for _, value := range values {
		out.WriteByte(bech32Alphabet[value])
	}
	for i := range 6 {
		out.WriteByte(bech32Alphabet[(mod>>(5*(5-i)))&31])
	}
	return out.String()
}

func Bech32Valid(text string) bool {
	lower := strings.ToLower(text)
	if lower != text && strings.ToUpper(text) != text {
		return false
	}
	split := strings.LastIndexByte(lower, '1')
	if split < 1 || len(lower)-split-1 < 6 {
		return false
	}
	values := expandPrefix(lower[:split])
	for i := split + 1; i < len(lower); i++ {
		value := strings.IndexByte(bech32Alphabet, lower[i])
		if value < 0 {
			return false
		}
		values = append(values, byte(value))
	}
	return bech32Polymod(values) == 1
}

func expandPrefix(prefix string) []byte {
	expanded := make([]byte, 0, len(prefix)*2+1)
	for i := 0; i < len(prefix); i++ {
		expanded = append(expanded, prefix[i]>>5)
	}
	expanded = append(expanded, 0)
	for i := 0; i < len(prefix); i++ {
		expanded = append(expanded, prefix[i]&31)
	}
	return expanded
}

func bech32Polymod(values []byte) uint32 {
	generators := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	sum := uint32(1)
	for _, value := range values {
		top := sum >> 25
		sum = (sum&0x1ffffff)<<5 ^ uint32(value)
		for i, generator := range generators {
			if top>>i&1 == 1 {
				sum ^= generator
			}
		}
	}
	return sum
}
