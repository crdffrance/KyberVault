package parano

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/go-crypto/openpgp/s2k"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

const testPhrase = "a fixture passphrase for the Parano envelope"

func makeEnvelope(t *testing.T, data []byte) []byte {
	t.Helper()
	var ciphertext bytes.Buffer
	w, err := NewWriter(&ciphertext, testPhrase)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return ciphertext.Bytes()
}

func TestEnvelopeRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{name: "empty"},
		{name: "multiple chunks", data: bytes.Repeat([]byte{0x00, 0x11, 0xff}, 60_000)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ciphertext := makeEnvelope(t, c.data)
			if !IsHeader(ciphertext) {
				t.Fatal("output was not recognized as a Parano envelope")
			}
			r, err := NewReader(bytes.NewReader(ciphertext), testPhrase)
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(data, c.data) {
				t.Fatalf("retrieved %d bytes, want %d unchanged bytes", len(data), len(c.data))
			}
			if err := r.Finish(); err != nil {
				t.Fatal(err)
			}
			if err := r.Finish(); err != nil {
				t.Fatalf("Finish called twice: %v", err)
			}
		})
	}
}

func TestEnvelopeIsReadableByOpenPGPMessageAPI(t *testing.T) {
	want := bytes.Repeat([]byte("interoperable Parano data"), 5000)
	ciphertext := makeEnvelope(t, want)
	message, err := openpgp.ReadMessage(bytes.NewReader(ciphertext), nil,
		func(_ []openpgp.Key, symmetric bool) ([]byte, error) {
			if !symmetric {
				return nil, errors.New("expected a symmetric-key message")
			}
			return []byte(testPhrase), nil
		}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(message.UnverifiedBody)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("an independent OpenPGP message parser returned different data")
	}
}

func minimalHeader() []byte {
	header := make([]byte, skeskPacketSize+2+seipdHeaderSize)
	copy(header, []byte{0xc3, 85, 6, 35, 9, 3, 20, 4})
	copy(header[24:], []byte{3, 4, 16})
	copy(header[87:], []byte{0xd2, 100, 2, 9, 3, 10})
	return header
}

func TestRejectAlternateProfilesBeforeKDF(t *testing.T) {
	if err := ValidateHeader(bytes.NewReader(minimalHeader())); err != nil {
		t.Fatalf("valid fixture header was rejected: %v", err)
	}
	cases := []struct {
		name   string
		offset int
		value  byte
	}{
		{"legacy SKESK", 2, 4},
		{"wrong key wrap cipher", 4, byte(packet.CipherAES128)},
		{"wrong key wrap AEAD", 5, byte(packet.AEADModeOCB)},
		{"wrong S2K length", 6, 21},
		{"legacy KDF", 7, byte(s2k.IteratedSaltedS2K)},
		{"too many passes", argonCostOffset, 4},
		{"too many lanes", argonCostOffset + 1, 5},
		{"too much memory", argonCostOffset + 2, 17},
		{"second SKESK", skeskPacketSize, skeskTag},
		{"short first partial segment", skeskPacketSize + 1, 224},
		{"legacy data packet", skeskPacketSize + 2, 1},
		{"wrong data cipher", skeskPacketSize + 3, byte(packet.CipherAES128)},
		{"wrong data AEAD", skeskPacketSize + 4, byte(packet.AEADModeOCB)},
		{"wrong data chunk size", skeskPacketSize + 5, 11},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			malformed := minimalHeader()
			malformed[c.offset] = c.value
			if _, err := NewReader(bytes.NewReader(malformed), testPhrase); !errors.Is(err, ErrUnsupportedProfile) {
				t.Fatalf("NewReader returned %v, want a profile rejection", err)
			}
		})
	}
}

func TestFinishRejectsCorruptFinalTagAndSuffix(t *testing.T) {
	ciphertext := makeEnvelope(t, []byte("test fixture"))
	badTag := bytes.Clone(ciphertext)
	badTag[len(badTag)-1] ^= 0x01
	extraBytes := append(bytes.Clone(ciphertext), 0xaa)
	for _, c := range []struct {
		name string
		data []byte
	}{
		{"corrupt final tag", badTag},
		{"unframed suffix", extraBytes},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, err := NewReader(bytes.NewReader(c.data), testPhrase)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.Copy(io.Discard, r); err != nil {
				t.Fatal(err)
			}
			firstErr := r.Finish()
			if firstErr == nil {
				t.Fatal("Finish accepted an invalid envelope")
			}
			if r.Finish() != firstErr {
				t.Fatal("Finish did not retain the failure")
			}
		})
	}
}

type leaveOpenWriter struct{ io.Writer }

func (leaveOpenWriter) Close() error { return nil }

func TestFinishRejectsAdditionalInnerPacket(t *testing.T) {
	var ciphertext bytes.Buffer
	config := &packet.Config{
		DefaultCipher: packet.CipherAES256,
		AEADConfig: &packet.AEADConfig{
			DefaultMode: packet.AEADModeGCM,
			ChunkSize:   64 * 1024,
		},
		S2KConfig: &s2k.Config{
			S2KMode: s2k.Argon2S2K,
			Argon2Config: &s2k.Argon2Config{
				NumberOfPasses:      3,
				DegreeOfParallelism: 4,
				Memory:              64 * 1024,
			},
		},
	}
	key, err := packet.SerializeSymmetricKeyEncrypted(&ciphertext, []byte(testPhrase), config)
	if err != nil {
		t.Fatal(err)
	}
	suite := packet.CipherSuite{Cipher: packet.CipherAES256, Mode: packet.AEADModeGCM}
	seipd, err := packet.SerializeSymmetricallyEncrypted(&ciphertext, packet.CipherAES256, true, suite, key, config)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		literal, err := packet.SerializeLiteral(leaveOpenWriter{seipd}, true, "", 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := literal.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := seipd.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := NewReader(&ciphertext, testPhrase)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, r); err != nil {
		t.Fatal(err)
	}
	if err := r.Finish(); err == nil {
		t.Fatal("Finish accepted a second Literal Data packet")
	}
}

func TestInvalidPhraseAndTruncation(t *testing.T) {
	ciphertext := makeEnvelope(t, []byte("test fixture"))
	if _, err := NewReader(bytes.NewReader(ciphertext), "wrong"); err == nil {
		t.Fatal("NewReader accepted the wrong phrase")
	}
	r, err := NewReader(bytes.NewReader(ciphertext[:len(ciphertext)-1]), testPhrase)
	if err != nil {
		return
	}
	_, err = io.Copy(io.Discard, r)
	if err == nil && r.Finish() == nil {
		t.Fatal("reader accepted a truncated envelope")
	}
}

func TestFinishRejectsUnreadLiteralData(t *testing.T) {
	ciphertext := makeEnvelope(t, []byte("test fixture"))
	r, err := NewReader(bytes.NewReader(ciphertext), testPhrase)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Finish(); err == nil {
		t.Fatal("Finish reported success before consuming the literal data")
	}
}

func FuzzOpenPGPHeader(f *testing.F) {
	f.Add([]byte{})
	f.Add(minimalHeader())
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := ValidateHeader(bytes.NewReader(data)); err == nil && !IsHeader(data) {
			t.Fatal("validated header cannot be recognized")
		}
	})
}
