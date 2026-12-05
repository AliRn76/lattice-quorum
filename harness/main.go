// Command harness produces threshold ML-DSA signatures with the Mithril
// reference code and writes them to disk, so that an independent FIPS 204
// implementation (OpenSSL) can verify them.
//
// For every parameter set and (T, N) pair it generates a fresh key, picks a
// random signer subset of size T, signs a random message under a random
// context string, and writes pk.pem, msg.bin, ctx.hex and sig.bin.
package main

import (
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"

	"github.com/cloudflare/circl/sign/thmldsa/thmldsa44"
	"github.com/cloudflare/circl/sign/thmldsa/thmldsa65"
	"github.com/cloudflare/circl/sign/thmldsa/thmldsa87"
)

// maxAttempts bounds the restart loop caused by rejection sampling; the
// reference benchmark uses the same bound.
const maxAttempts = 570

// oids are the NIST object identifiers for ML-DSA (FIPS 204 / RFC 9881).
var oids = map[int]asn1.ObjectIdentifier{
	44: {2, 16, 840, 1, 101, 3, 4, 3, 17},
	65: {2, 16, 840, 1, 101, 3, 4, 3, 18},
	87: {2, 16, 840, 1, 101, 3, 4, 3, 19},
}

// result is one threshold signature together with what is needed to check it.
type result struct {
	pk, msg, ctx, sig []byte
	signers         []int
	attempts        int
}

// scheme hides the per-parameter-set packages behind one signature.
type scheme func(t, n int, signers []int, msg, ctx []byte) (result, error)

func main() {
	out := flag.String("out", "out", "output directory")
	reps := flag.Int("reps", 3, "signatures per (param, T, N)")
	flag.Parse()

	schemes := map[int]scheme{44: sign44, 65: sign65, 87: sign87}
	pairs := [][2]int{{2, 2}, {2, 3}, {3, 4}, {3, 5}, {4, 6}, {5, 6}, {6, 6}}

	for _, p := range []int{44, 65, 87} {
		for _, tn := range pairs {
			t, n := tn[0], tn[1]
			for r := 0; r < *reps; r++ {
				msg := randBytes(32)
				ctx := randBytes(8)
				signers := randomSubset(n, t)
				res, err := schemes[p](t, n, signers, msg, ctx)
				if err != nil {
					fmt.Printf("SKIP p=%d t=%d n=%d: %v\n", p, t, n, err)
					break
				}
				dir := filepath.Join(*out, fmt.Sprintf("p%d_t%d_n%d_r%d", p, t, n, r))
				if err := write(dir, p, res); err != nil {
					log.Fatal(err)
				}
				fmt.Printf("OK   p=%d t=%d n=%d r=%d signers=%v attempts=%d sig=%dB\n",
					p, t, n, r, res.signers, res.attempts, len(res.sig))
			}
		}
	}
}

func sign44(t, n int, signers []int, msg, ctx []byte) (result, error) {
	params, err := thmldsa44.GetThresholdParams(uint8(t), uint8(n))
	if err != nil {
		return result{}, err
	}
	pk, sks, err := thmldsa44.GenerateThresholdKey(rand.Reader, params)
	if err != nil {
		return result{}, err
	}
	act := mask(signers)
	sig := make([]byte, thmldsa44.SignatureSize)
	for a := 1; a <= maxAttempts; a++ {
		st1 := make([]thmldsa44.StRound1, t)
		m1 := make([][]byte, t)
		for j, id := range signers {
			if m1[j], st1[j], err = thmldsa44.Round1(&sks[id], params); err != nil {
				return result{}, err
			}
		}
		st2 := make([]thmldsa44.StRound2, t)
		m2 := make([][]byte, t)
		for j, id := range signers {
			if m2[j], st2[j], err = thmldsa44.Round2(&sks[id], act, msg, ctx, m1, &st1[j], params); err != nil {
				return result{}, err
			}
		}
		m3 := make([][]byte, t)
		for j, id := range signers {
			if m3[j], err = thmldsa44.Round3(&sks[id], m2, &st1[j], &st2[j], params); err != nil {
				return result{}, err
			}
		}
		if thmldsa44.Combine(pk, msg, ctx, m2, m3, sig, params) {
			var buf [thmldsa44.PublicKeySize]byte
			pk.Pack(&buf)
			return result{buf[:], msg, ctx, sig, signers, a}, nil
		}
	}
	return result{}, fmt.Errorf("no valid signature after %d attempts", maxAttempts)
}

func sign65(t, n int, signers []int, msg, ctx []byte) (result, error) {
	params, err := thmldsa65.GetThresholdParams(uint8(t), uint8(n))
	if err != nil {
		return result{}, err
	}
	pk, sks, err := thmldsa65.GenerateThresholdKey(rand.Reader, params)
	if err != nil {
		return result{}, err
	}
	act := mask(signers)
	sig := make([]byte, thmldsa65.SignatureSize)
	for a := 1; a <= maxAttempts; a++ {
		st1 := make([]thmldsa65.StRound1, t)
		m1 := make([][]byte, t)
		for j, id := range signers {
			if m1[j], st1[j], err = thmldsa65.Round1(&sks[id], params); err != nil {
				return result{}, err
			}
		}
		st2 := make([]thmldsa65.StRound2, t)
		m2 := make([][]byte, t)
		for j, id := range signers {
			if m2[j], st2[j], err = thmldsa65.Round2(&sks[id], act, msg, ctx, m1, &st1[j], params); err != nil {
				return result{}, err
			}
		}
		m3 := make([][]byte, t)
		for j, id := range signers {
			if m3[j], err = thmldsa65.Round3(&sks[id], m2, &st1[j], &st2[j], params); err != nil {
				return result{}, err
			}
		}
		if thmldsa65.Combine(pk, msg, ctx, m2, m3, sig, params) {
			var buf [thmldsa65.PublicKeySize]byte
			pk.Pack(&buf)
			return result{buf[:], msg, ctx, sig, signers, a}, nil
		}
	}
	return result{}, fmt.Errorf("no valid signature after %d attempts", maxAttempts)
}

func sign87(t, n int, signers []int, msg, ctx []byte) (result, error) {
	params, err := thmldsa87.GetThresholdParams(uint8(t), uint8(n))
	if err != nil {
		return result{}, err
	}
	pk, sks, err := thmldsa87.GenerateThresholdKey(rand.Reader, params)
	if err != nil {
		return result{}, err
	}
	act := mask(signers)
	sig := make([]byte, thmldsa87.SignatureSize)
	for a := 1; a <= maxAttempts; a++ {
		st1 := make([]thmldsa87.StRound1, t)
		m1 := make([][]byte, t)
		for j, id := range signers {
			if m1[j], st1[j], err = thmldsa87.Round1(&sks[id], params); err != nil {
				return result{}, err
			}
		}
		st2 := make([]thmldsa87.StRound2, t)
		m2 := make([][]byte, t)
		for j, id := range signers {
			if m2[j], st2[j], err = thmldsa87.Round2(&sks[id], act, msg, ctx, m1, &st1[j], params); err != nil {
				return result{}, err
			}
		}
		m3 := make([][]byte, t)
		for j, id := range signers {
			if m3[j], err = thmldsa87.Round3(&sks[id], m2, &st1[j], &st2[j], params); err != nil {
				return result{}, err
			}
		}
		if thmldsa87.Combine(pk, msg, ctx, m2, m3, sig, params) {
			var buf [thmldsa87.PublicKeySize]byte
			pk.Pack(&buf)
			return result{buf[:], msg, ctx, sig, signers, a}, nil
		}
	}
	return result{}, fmt.Errorf("no valid signature after %d attempts", maxAttempts)
}

// write stores the public key as a SubjectPublicKeyInfo PEM, plus the raw
// message, hex context string and raw signature.
func write(dir string, p int, r result) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	spki, err := asn1.Marshal(struct {
		Algo pkix.AlgorithmIdentifier
		Key  asn1.BitString
	}{
		Algo: pkix.AlgorithmIdentifier{Algorithm: oids[p]},
		Key:  asn1.BitString{Bytes: r.pk, BitLength: 8 * len(r.pk)},
	})
	if err != nil {
		return err
	}
	files := map[string][]byte{
		"pk.pem":  pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}),
		"msg.bin": r.msg,
		"ctx.hex": []byte(hex.EncodeToString(r.ctx)),
		"sig.bin": r.sig,
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// mask turns signer indices into the bitmask the protocol expects.
func mask(signers []int) uint8 {
	var m uint8
	for _, id := range signers {
		m |= 1 << id
	}
	return m
}

// randomSubset returns t distinct party indices from [0, n), in increasing order.
func randomSubset(n, t int) []int {
	chosen := make([]bool, n)
	for k := 0; k < t; {
		i := randInt(n)
		if !chosen[i] {
			chosen[i] = true
			k++
		}
	}
	var out []int
	for i, c := range chosen {
		if c {
			out = append(out, i)
		}
	}
	return out
}

func randInt(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		log.Fatal(err)
	}
	return int(v.Int64())
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		log.Fatal(err)
	}
	return b
}
