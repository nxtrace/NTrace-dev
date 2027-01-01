package util

import (
	"encoding/binary"
	"errors"
)

func GetIPHeaderLength(data []byte) (int, error) {
	if len(data) < 1 {
		return 0, errors.New("received invalid IP header")
	}
	version := data[0] >> 4
	switch version {
	case 4:
		ihl := int(data[0] & 0x0F)
		if ihl < 5 {
			return 0, errors.New("invalid IPv4 header length")
		}
		return ihl * 4, nil
	case 6:
		return 40, nil
	default:
		return 0, errors.New("unknown IP version")
	}
}

func extractIPv4Payload(data []byte, hdrLen int, protocol byte) ([]byte, error) {
	if len(data) < hdrLen {
		return nil, errors.New("inner IPv4 header too short")
	}
	if protocol != 0 && (data[9] != protocol || binary.BigEndian.Uint16(data[6:8])&0x1fff != 0) {
		return nil, errors.New("unexpected IPv4 protocol or non-initial fragment")
	}
	return data[hdrLen:], nil
}

func nextIPv6PayloadOffset(data []byte, offset int, next byte) (int, byte, error) {
	switch next {
	case 0, 43, 60:
		if offset+2 > len(data) {
			return 0, 0, errors.New("IPv6 ext too short")
		}
		hdrExtLen := int(data[offset+1])
		extLen := (hdrExtLen + 1) * 8
		if offset+extLen > len(data) {
			return 0, 0, errors.New("IPv6 ext overflow")
		}
		return offset + extLen, data[offset], nil
	case 44:
		if offset+8 > len(data) {
			return 0, 0, errors.New("IPv6 frag too short")
		}
		return offset + 8, data[offset], nil
	case 51:
		if offset+2 > len(data) {
			return 0, 0, errors.New("IPv6 AH too short")
		}
		ahLen := int(data[offset+1])
		extLen := (ahLen + 2) * 4
		if offset+extLen > len(data) {
			return 0, 0, errors.New("IPv6 AH overflow")
		}
		return offset + extLen, data[offset], nil
	case 50:
		return 0, 0, errors.New("IPv6 ESP encountered; cannot locate upper-layer")
	default:
		return offset, next, nil
	}
}

func extractIPv6Payload(data []byte, hdrLen int, protocol byte) ([]byte, error) {
	if len(data) < hdrLen {
		return nil, errors.New("inner IPv6 header too short")
	}

	offset := hdrLen
	next := data[6]
	for {
		nextOffset, nextHeader, err := nextIPv6PayloadOffset(data, offset, next)
		if err != nil {
			return nil, err
		}
		if protocol != 0 && next == 44 && binary.BigEndian.Uint16(data[offset+2:offset+4])&0xfff8 != 0 {
			return nil, errors.New("non-initial IPv6 fragment")
		}
		if nextOffset == offset {
			if protocol != 0 && next != protocol {
				return nil, errors.New("unexpected IPv6 protocol")
			}
			if offset > len(data) {
				return nil, errors.New("IPv6 offset out of range")
			}
			return data[offset:], nil
		}
		offset = nextOffset
		next = nextHeader
	}
}

func GetICMPResponsePayload(data []byte) ([]byte, error) {
	return GetICMPResponsePayloadForProtocol(data, 0)
}

// GetICMPResponsePayloadForProtocol verifies the quoted packet before matching
// probe IDs or ports. A zero protocol preserves the generic payload parser.
func GetICMPResponsePayloadForProtocol(data []byte, protocol byte) ([]byte, error) {
	if len(data) < 1 {
		return nil, errors.New("received invalid IP header")
	}
	version := data[0] >> 4
	hdrLen, err := GetIPHeaderLength(data)
	if err != nil {
		return nil, err
	}
	switch version {
	case 4:
		return extractIPv4Payload(data, hdrLen, protocol)
	case 6:
		return extractIPv6Payload(data, hdrLen, protocol)
	default:
		return nil, errors.New("unknown IP version")
	}
}

func GetICMPID(data []byte) (int, error) {
	if len(data) < 6 {
		return 0, errors.New("length of icmp header too short for ID")
	}
	seqBytes := data[4:6]
	return int(binary.BigEndian.Uint16(seqBytes)), nil
}

func GetICMPSeq(data []byte) (int, error) {
	if len(data) < 8 {
		return 0, errors.New("length of icmp header too short for seq")
	}
	seqBytes := data[6:8]
	return int(binary.BigEndian.Uint16(seqBytes)), nil
}

func GetTCPPorts(data []byte) (int, int, error) {
	if len(data) < 4 {
		return 0, 0, errors.New("length of tcp header too short for ports")
	}
	srcPort := int(binary.BigEndian.Uint16(data[0:2]))
	dstPort := int(binary.BigEndian.Uint16(data[2:4]))
	return srcPort, dstPort, nil
}

func GetTCPSeq(data []byte) (int, error) {
	if len(data) < 8 {
		return 0, errors.New("length of tcp header too short for seq")
	}
	seqBytes := data[4:8]
	return int(binary.BigEndian.Uint32(seqBytes)), nil
}

func GetUDPPorts(data []byte) (int, int, error) {
	if len(data) < 4 {
		return 0, 0, errors.New("length of udp header too short for ports")
	}
	srcPort := int(binary.BigEndian.Uint16(data[0:2]))
	dstPort := int(binary.BigEndian.Uint16(data[2:4]))
	return srcPort, dstPort, nil
}

func GetUDPSeq(data []byte) (int, error) {
	if len(data) < 1 {
		return 0, errors.New("received invalid IPv4 header")
	}
	hdrLen, err := GetIPHeaderLength(data)
	if err != nil {
		return 0, err
	}
	if len(data) < hdrLen {
		return 0, errors.New("length of IPv4 header too short for seq")
	}
	seqBytes := data[4:6]
	return int(binary.BigEndian.Uint16(seqBytes)), nil
}

func GetUDPSeqv6(data []byte) (int, error) {
	if len(data) < 8 {
		return 0, errors.New("length of udp header too short for seq")
	}
	seqBytes := data[6:8]
	return int(binary.BigEndian.Uint16(seqBytes)), nil
}
