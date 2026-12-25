package detect

import (
	"bytes"
	"encoding/binary"
	"unicode/utf16"
)

const sniffBytes = 8000

func DecodeText(raw []byte) ([]byte, bool) {
	switch {
	case bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}):
		raw = raw[3:]
	case bytes.HasPrefix(raw, []byte{0xFF, 0xFE}):
		return decodeUTF16(raw[2:], binary.LittleEndian), true
	case bytes.HasPrefix(raw, []byte{0xFE, 0xFF}):
		return decodeUTF16(raw[2:], binary.BigEndian), true
	}
	if bytes.IndexByte(raw[:min(len(raw), sniffBytes)], 0) >= 0 {
		return nil, false
	}
	return raw, true
}

func decodeUTF16(raw []byte, order binary.ByteOrder) []byte {
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = order.Uint16(raw[i*2:])
	}
	return []byte(string(utf16.Decode(units)))
}
