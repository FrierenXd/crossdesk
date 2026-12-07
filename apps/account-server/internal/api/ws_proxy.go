package api

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const (
	wsOpcodeContinuation = 0x0
	wsOpcodeText         = 0x1
	wsOpcodeBinary       = 0x2
	wsOpcodeClose        = 0x8
	wsOpcodePing         = 0x9
	wsOpcodePong         = 0xA

	maxWSMessageBytes = 4 * 1024 * 1024
)

var errWSMessageTooLarge = errors.New("websocket message exceeds limit")

type wsFrame struct {
	fin     bool
	rsv     byte
	opcode  byte
	masked  bool
	maskKey [4]byte
	payload []byte
}

func readHTTPUpgradeResponse(r *bufio.Reader) (statusCode int, rawHeader []byte, err error) {
	var raw bytes.Buffer
	statusLine, err := r.ReadString('\n')
	if err != nil {
		return 0, nil, err
	}
	raw.WriteString(statusLine)
	parts := strings.SplitN(strings.TrimSpace(statusLine), " ", 3)
	if len(parts) < 2 {
		return 0, nil, fmt.Errorf("malformed upstream status line: %q", statusLine)
	}
	statusCode, err = strconv.Atoi(parts[1])
	if err != nil {
		return 0, nil, fmt.Errorf("invalid upstream status code: %w", err)
	}

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return 0, nil, err
		}
		raw.WriteString(line)
		if line == "\r\n" || line == "\n" {
			break
		}
		if raw.Len() > 64*1024 {
			return 0, nil, errors.New("upstream upgrade headers too large")
		}
	}
	return statusCode, raw.Bytes(), nil
}

func readWSFrame(r io.Reader) (*wsFrame, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	f := &wsFrame{
		fin:    (hdr[0] & 0x80) != 0,
		rsv:    hdr[0] & 0x70,
		opcode: hdr[0] & 0x0F,
		masked: (hdr[1] & 0x80) != 0,
	}
	payloadLen := uint64(hdr[1] & 0x7F)
	switch payloadLen {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return nil, err
		}
		payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return nil, err
		}
		payloadLen = binary.BigEndian.Uint64(ext[:])
	}
	if payloadLen > maxWSMessageBytes {
		return nil, errWSMessageTooLarge
	}
	if f.masked {
		if _, err := io.ReadFull(r, f.maskKey[:]); err != nil {
			return nil, err
		}
	}
	if payloadLen > 0 {
		f.payload = make([]byte, payloadLen)
		if _, err := io.ReadFull(r, f.payload); err != nil {
			return nil, err
		}
		if f.masked {
			applyWSMask(f.payload, f.maskKey)
		}
	}
	return f, nil
}

func writeWSFrame(w io.Writer, fin bool, rsv, opcode byte, mask bool, payload []byte) error {
	var hdr [14]byte
	hdrLen := 2
	b0 := (rsv & 0x70) | (opcode & 0x0F)
	if fin {
		b0 |= 0x80
	}
	hdr[0] = b0

	n := uint64(len(payload))
	var b1 byte
	if mask {
		b1 |= 0x80
	}
	switch {
	case n <= 125:
		b1 |= byte(n)
		hdr[1] = b1
	case n <= 65535:
		b1 |= 126
		hdr[1] = b1
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		b1 |= 127
		hdr[1] = b1
		binary.BigEndian.PutUint64(hdr[2:10], n)
		hdrLen = 10
	}

	var outPayload []byte
	if mask {
		var maskKey [4]byte
		if _, err := rand.Read(maskKey[:]); err != nil {
			return err
		}
		copy(hdr[hdrLen:hdrLen+4], maskKey[:])
		hdrLen += 4
		if len(payload) > 0 {
			outPayload = make([]byte, len(payload))
			copy(outPayload, payload)
			applyWSMask(outPayload, maskKey)
		}
	} else {
		outPayload = payload
	}

	if _, err := w.Write(hdr[:hdrLen]); err != nil {
		return err
	}
	if len(outPayload) > 0 {
		if _, err := w.Write(outPayload); err != nil {
			return err
		}
	}
	return nil
}

func applyWSMask(data []byte, key [4]byte) {
	for i := range data {
		data[i] ^= key[i&3]
	}
}

func isWSControlOpcode(opcode byte) bool {
	return (opcode & 0x08) != 0
}

// relayWSFrames copies RFC 6455 frames from src to dst.
// Complete text messages (including fragmented ones) are passed through onText
// when non-nil; the returned slice is sent as a single text frame.
// Control frames are forwarded immediately without disturbing ongoing fragmentation.
func relayWSFrames(src io.Reader, dst io.Writer, maskOut bool, onText func([]byte) []byte) error {
	var (
		inFragmentedText bool
		fragBuf          bytes.Buffer
		fragRSV          byte
	)
	for {
		f, err := readWSFrame(src)
		if err != nil {
			return err
		}
		// Control frames (ping/pong/close) can be interleaved mid-message per RFC 6455.
		if isWSControlOpcode(f.opcode) {
			if err := writeWSFrame(dst, f.fin, f.rsv, f.opcode, maskOut, f.payload); err != nil {
				return err
			}
			if f.opcode == wsOpcodeClose {
				return nil
			}
			continue
		}

		if onText == nil {
			if err := writeWSFrame(dst, f.fin, f.rsv, f.opcode, maskOut, f.payload); err != nil {
				return err
			}
			continue
		}

		switch f.opcode {
		case wsOpcodeText:
			if f.fin {
				out := onText(f.payload)
				if err := writeWSFrame(dst, true, f.rsv, wsOpcodeText, maskOut, out); err != nil {
					return err
				}
			} else {
				inFragmentedText = true
				fragRSV = f.rsv
				fragBuf.Reset()
				fragBuf.Write(f.payload)
			}
		case wsOpcodeContinuation:
			if inFragmentedText {
				if fragBuf.Len()+len(f.payload) > maxWSMessageBytes {
					return errWSMessageTooLarge
				}
				fragBuf.Write(f.payload)
				if f.fin {
					inFragmentedText = false
					out := onText(fragBuf.Bytes())
					fragBuf.Reset()
					if err := writeWSFrame(dst, true, fragRSV, wsOpcodeText, maskOut, out); err != nil {
						return err
					}
				}
			} else {
				if err := writeWSFrame(dst, f.fin, f.rsv, f.opcode, maskOut, f.payload); err != nil {
					return err
				}
			}
		default:
			// Binary or extension frames: pass through untouched.
			if err := writeWSFrame(dst, f.fin, f.rsv, f.opcode, maskOut, f.payload); err != nil {
				return err
			}
		}
	}
}
