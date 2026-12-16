package p2p

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Wire constants matching Metafile caddy-aran/aran/udpresolver and blockserver/internal/p2p byte-for-byte.
const (
	MagicByte0 = 0xAD
	MagicByte1 = 0xAD
	PeerVer    = 0x01

	MsgPING          uint8 = 0x01
	MsgPONG          uint8 = 0x02
	MsgBlockRequest  uint8 = 0x03
	MsgBlockResponse uint8 = 0x04
	MsgBlockNotFound uint8 = 0x05
	MsgControl       uint8 = 0x10

	STUNMagic    uint16 = 0xADAD
	STUNVersion  uint8  = 0x02
	STUNTypeReq  uint8  = 0x06
	STUNTypeResp uint8  = 0x07

	MaxFragmentDataSize      = 1400
	FragmentAll              = uint16(0xFFFF)
	MaxTransferableBlockSize = 65535 * MaxFragmentDataSize

	blockResponseHeaderSize = 12 + 44
	maxBlockResponseWireLen = blockResponseHeaderSize + MaxFragmentDataSize
)

// Packet is the wire-format envelope for Metafile / BlockServer UDP peer packets.
type Packet struct {
	Type      uint8
	RequestID uint32
	Group     string
	Payload   []byte
}

func (p *Packet) hasGroup() bool {
	return p.Type == MsgPING || p.Type == MsgPONG || p.Type == MsgControl
}

func (p *Packet) MarshalBinary() ([]byte, error) {
	groupLen := 0
	if p.hasGroup() {
		groupLen = len(p.Group)
		if groupLen > 255 {
			return nil, errors.New("group exceeds 255 bytes")
		}
	}
	total := 8 + 4 + len(p.Payload)
	if p.hasGroup() {
		total += 1 + groupLen
	}
	buf := make([]byte, total)
	off := 0
	buf[off], buf[off+1], buf[off+2], buf[off+3] = MagicByte0, MagicByte1, PeerVer, p.Type
	off += 4
	binary.LittleEndian.PutUint32(buf[off:], p.RequestID)
	off += 4
	if p.hasGroup() {
		buf[off] = uint8(groupLen)
		off++
		copy(buf[off:], p.Group)
		off += groupLen
	}
	binary.LittleEndian.PutUint32(buf[off:], uint32(len(p.Payload)))
	off += 4
	copy(buf[off:], p.Payload)
	return buf, nil
}

func UnmarshalPacket(data []byte) (*Packet, error) {
	if len(data) < 8 {
		return nil, errors.New("packet too short")
	}
	if data[0] != MagicByte0 || data[1] != MagicByte1 {
		return nil, fmt.Errorf("bad magic: %02x %02x", data[0], data[1])
	}
	if data[2] != PeerVer {
		return nil, fmt.Errorf("unsupported version: %d", data[2])
	}
	p := &Packet{
		Type:      data[3],
		RequestID: binary.LittleEndian.Uint32(data[4:8]),
	}
	off := 8
	if p.hasGroup() {
		if len(data) < off+1 {
			return nil, errors.New("truncated group length")
		}
		gl := int(data[off])
		off++
		if len(data) < off+gl {
			return nil, errors.New("truncated group body")
		}
		p.Group = string(data[off : off+gl])
		off += gl
	}
	if len(data) < off+4 {
		return nil, errors.New("truncated payload length")
	}
	plU32 := binary.LittleEndian.Uint32(data[off : off+4])
	off += 4
	if uint64(plU32) > uint64(len(data)-off) {
		return nil, errors.New("truncated payload")
	}
	pl := int(plU32)
	p.Payload = append([]byte(nil), data[off:off+pl]...)
	return p, nil
}

func EncodeBlockRequestPayload(hash string, fragIdx uint16) []byte {
	buf := make([]byte, 42)
	copy(buf, strings.ToUpper(hash))
	binary.LittleEndian.PutUint16(buf[40:], fragIdx)
	return buf
}

func DecodeBlockRequestPayload(data []byte) (hash string, fragIdx uint16, ok bool) {
	if len(data) < 42 {
		return "", 0, false
	}
	return strings.ToUpper(string(data[:40])), binary.LittleEndian.Uint16(data[40:42]), true
}

func EncodeBlockResponsePayload(hash string, fragIdx, totalFrags uint16, fragData []byte) []byte {
	buf := make([]byte, 44+len(fragData))
	copy(buf, strings.ToUpper(hash))
	binary.LittleEndian.PutUint16(buf[40:], fragIdx)
	binary.LittleEndian.PutUint16(buf[42:], totalFrags)
	copy(buf[44:], fragData)
	return buf
}

// MarshalBlockResponseTo writes a MsgBlockResponse wire packet directly into dst
// (length >= 56+len(fragData)) without heap allocations. hashUpper must be 40-char uppercase hex.
func MarshalBlockResponseTo(dst []byte, reqID uint32, hashUpper string, fragIdx, totalFrags uint16, fragData []byte) ([]byte, error) {
	if len(hashUpper) != 40 {
		return nil, errors.New("invalid hash length")
	}
	payloadLen := 44 + len(fragData)
	totalLen := 12 + payloadLen
	if len(dst) < totalLen {
		return nil, errors.New("destination buffer too small")
	}
	dst[0], dst[1], dst[2], dst[3] = MagicByte0, MagicByte1, PeerVer, MsgBlockResponse
	binary.LittleEndian.PutUint32(dst[4:8], reqID)
	binary.LittleEndian.PutUint32(dst[8:12], uint32(payloadLen))
	copy(dst[12:52], hashUpper)
	binary.LittleEndian.PutUint16(dst[52:54], fragIdx)
	binary.LittleEndian.PutUint16(dst[54:56], totalFrags)
	copy(dst[56:totalLen], fragData)
	return dst[:totalLen], nil
}

func DecodeBlockResponsePayload(data []byte) (hash string, fragIdx, totalFrags uint16, fragData []byte, ok bool) {
	if len(data) < 44 {
		return "", 0, 0, nil, false
	}
	return strings.ToUpper(string(data[:40])),
		binary.LittleEndian.Uint16(data[40:42]),
		binary.LittleEndian.Uint16(data[42:44]),
		data[44:], true
}

func EncodeBlockNotFoundPayload(hash string) []byte {
	return []byte(strings.ToUpper(hash))
}

func DecodeBlockNotFoundPayload(data []byte) (string, bool) {
	if len(data) < 40 {
		return "", false
	}
	return strings.ToUpper(string(data[:40])), true
}

// EncodeSTUNReq builds an aran-discovery v2 UDP STUN packet.
func EncodeSTUNReq(group, token, peerIDHex string) ([]byte, error) {
	id, err := hex.DecodeString(peerIDHex)
	if err != nil || len(id) != 16 {
		return nil, errors.New("invalid 32-hex peer id")
	}
	if len(group) == 0 || len(group) > 255 || len(token) > 255 {
		return nil, errors.New("invalid group or token length")
	}
	buf := make([]byte, 0, 4+1+len(group)+1+len(token)+1+16)
	buf = binary.LittleEndian.AppendUint16(buf, STUNMagic)
	buf = append(buf, STUNVersion, STUNTypeReq)
	buf = append(buf, byte(len(group)))
	buf = append(buf, group...)
	buf = append(buf, byte(len(token)))
	buf = append(buf, token...)
	buf = append(buf, byte(len(id)))
	buf = append(buf, id...)
	return buf, nil
}
