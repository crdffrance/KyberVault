package ultra

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"

	"github.com/cloudflare/circl/cipher/ascon"
)

func TestEnvelopeRoundTripAndAuthentication(t *testing.T) {
	const phrase = "generated fixture passphrase with independent words"
	for _, size := range []int{0, 1, chunkSize - 1, chunkSize, chunkSize + 1, 2*chunkSize + 17} {
		plain := bytes.Repeat([]byte{0, 1, 2, 255}, (size+3)/4)[:size]
		var output bytes.Buffer
		writer, err := NewWriter(&output, phrase)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < len(plain); i += 7919 {
			end := min(i+7919, len(plain))
			if n, err := writer.Write(plain[i:end]); err != nil || n != end-i {
				t.Fatalf("write = %d, %v", n, err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		if err := ValidateHeader(bytes.NewReader(output.Bytes())); err != nil {
			t.Fatal(err)
		}
		reader, err := NewReader(bytes.NewReader(output.Bytes()), phrase)
		if err != nil {
			t.Fatal(err)
		}
		restored, err := io.ReadAll(reader)
		if err != nil || !bytes.Equal(restored, plain) {
			t.Fatalf("size %d: round trip failed: %v", size, err)
		}
		if err := reader.Finish(); err != nil {
			t.Fatalf("size %d: finish failed: %v", size, err)
		}
	}
}

func TestEnvelopeRejectsWrongPhraseAndDamagedFrames(t *testing.T) {
	var output bytes.Buffer
	writer, err := NewWriter(&output, "correct phrase")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(bytes.Repeat([]byte("data"), chunkSize/4)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	valid := output.Bytes()
	dataStart := headerSize + 4
	finalStart := dataStart + chunkSize + ascon.TagSize
	for name, mutate := range map[string]func([]byte) []byte{
		"wrong phrase":    func(b []byte) []byte { return b },
		"damaged header":  func(b []byte) []byte { b[0] ^= 1; return b },
		"changed salt":    func(b []byte) []byte { b[8] ^= 1; return b },
		"changed nonce":   func(b []byte) []byte { b[24] ^= 1; return b },
		"damaged data":    func(b []byte) []byte { b[dataStart+50] ^= 1; return b },
		"oversized frame": func(b []byte) []byte { binary.BigEndian.PutUint32(b[headerSize:], chunkSize+1); return b },
		"missing final":   func(b []byte) []byte { return b[:finalStart] },
		"damaged final":   func(b []byte) []byte { b[len(b)-1] ^= 1; return b },
		"trailing data":   func(b []byte) []byte { return append(b, 1) },
	} {
		t.Run(name, func(t *testing.T) {
			data := mutate(bytes.Clone(valid))
			phrase := "correct phrase"
			if name == "wrong phrase" {
				phrase = "incorrect phrase"
			}
			reader, err := NewReader(bytes.NewReader(data), phrase)
			if err == nil {
				_, err = io.Copy(io.Discard, reader)
			}
			if err == nil {
				t.Fatal("altered envelope was accepted")
			}
			if reader != nil && !reader.closed {
				t.Fatal("reader kept its plaintext buffer locked after an error")
			}
		})
	}
}

func TestPlaintextBuffersAreWipedAfterUse(t *testing.T) {
	var output bytes.Buffer
	writer, err := NewWriter(&output, "memory fixture phrase")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("secret frame contents")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(writer.buffer[:], []byte("secret")) {
		t.Fatal("writer retained plaintext after Close")
	}
	reader, err := NewReader(bytes.NewReader(output.Bytes()), "memory fixture phrase")
	if err != nil {
		t.Fatal(err)
	}
	var part [6]byte
	if _, err := io.ReadFull(reader, part[:]); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reader.buffer[:len(part)], make([]byte, len(part))) {
		t.Fatal("reader retained consumed plaintext")
	}
	if err := reader.Finish(); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(reader.buffer[:], []byte("contents")) || !reader.closed {
		t.Fatal("reader retained plaintext after Finish")
	}
}

func FuzzUltraHeader(f *testing.F) {
	f.Add([]byte("KVULTRA1"))
	f.Add(bytes.Repeat([]byte{0}, headerSize))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = ValidateHeader(bytes.NewReader(data))
	})
}
