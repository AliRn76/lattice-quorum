// Command leakdump signs many messages with Mithril threshold ML-DSA-44 and
// dumps everything the Rust leakcheck tool needs to test for secret leakage:
//
//	s1.bin   the full secret s1, 1024 signed bytes (from the local test hook)
//	pk.bin   the packed public key
//	msgs.bin 32-byte messages, one per signature
//	sigs.bin 2420-byte signatures, in the same order
//
// Signatures use an empty context string. With -norej the hyperball
// rejection check is switched off (a deliberately broken positive control).
package main

import (
	"crypto/rand"
	"flag"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/cloudflare/circl/sign/thmldsa/thmldsa44"
)

const maxAttempts = 570

func main() {
	out := flag.String("out", "dump", "output directory")
	count := flag.Int("count", 1000, "number of signatures")
	t := flag.Int("t", 2, "threshold T")
	n := flag.Int("n", 2, "number of parties N")
	noRej := flag.Bool("norej", false, "disable rejection (broken positive control)")
	flag.Parse()

	thmldsa44.SetRejectionDisabledForTesting(*noRej)
	params, err := thmldsa44.GetThresholdParams(uint8(*t), uint8(*n))
	if err != nil {
		log.Fatal(err)
	}
	pk, sks, err := thmldsa44.GenerateThresholdKey(rand.Reader, params)
	if err != nil {
		log.Fatal(err)
	}

	// Mithril's s1 is a sum of one short share (each coefficient in [-2, 2])
	// per subset of N-T+1 parties, so its coefficients lie in [-2S, 2S].
	bound := int64(2 * binomial(*n, *n-*t+1))
	s1 := thmldsa44.FullS1ForTesting(sks)
	s1b := make([]byte, len(s1))
	for i, v := range s1 {
		if v < -bound || v > bound || v < -128 || v > 127 {
			log.Fatalf("s1[%d] = %d is outside [-%d, %d]: hook or key is wrong", i, v, bound, bound)
		}
		s1b[i] = byte(int8(v))
	}
	var pkb [thmldsa44.PublicKeySize]byte
	pk.Pack(&pkb)

	msgs := make([]byte, 0, 32**count)
	sigs := make([]byte, 0, thmldsa44.SignatureSize**count)
	start := time.Now()
	for i := 0; i < *count; i++ {
		msg := make([]byte, 32)
		if _, err := rand.Read(msg); err != nil {
			log.Fatal(err)
		}
		sig, err := sign(pk, sks, params, *t, *n, msg)
		if err != nil {
			log.Fatal(err)
		}
		msgs = append(msgs, msg...)
		sigs = append(sigs, sig...)
	}

	if err := os.MkdirAll(*out, 0o755); err != nil {
		log.Fatal(err)
	}
	for name, data := range map[string][]byte{"s1.bin": s1b, "pk.bin": pkb[:], "msgs.bin": msgs, "sigs.bin": sigs} {
		if err := os.WriteFile(filepath.Join(*out, name), data, 0o644); err != nil {
			log.Fatal(err)
		}
	}
	fmt.Printf("mithril t=%d n=%d norej=%v: %d signatures in %s -> %s\n", *t, *n, *noRej, *count, time.Since(start).Round(time.Millisecond), *out)
}

// sign runs the 3-round protocol with a random signer subset until Combine
// yields a valid signature.
func sign(pk *thmldsa44.PublicKey, sks []thmldsa44.PrivateKey, params *thmldsa44.ThresholdParams, t, n int, msg []byte) ([]byte, error) {
	signers := randomSubset(n, t)
	var act uint8
	for _, id := range signers {
		act |= 1 << id
	}
	sig := make([]byte, thmldsa44.SignatureSize)
	var err error
	for a := 0; a < maxAttempts; a++ {
		st1 := make([]thmldsa44.StRound1, t)
		m1 := make([][]byte, t)
		for j, id := range signers {
			if m1[j], st1[j], err = thmldsa44.Round1(&sks[id], params); err != nil {
				return nil, err
			}
		}
		st2 := make([]thmldsa44.StRound2, t)
		m2 := make([][]byte, t)
		for j, id := range signers {
			if m2[j], st2[j], err = thmldsa44.Round2(&sks[id], act, msg, nil, m1, &st1[j], params); err != nil {
				return nil, err
			}
		}
		m3 := make([][]byte, t)
		for j, id := range signers {
			if m3[j], err = thmldsa44.Round3(&sks[id], m2, &st1[j], &st2[j], params); err != nil {
				return nil, err
			}
		}
		if thmldsa44.Combine(pk, msg, nil, m2, m3, sig, params) {
			return sig, nil
		}
	}
	return nil, fmt.Errorf("no signature after %d attempts", maxAttempts)
}

func binomial(n, k int) int {
	r := 1
	for i := 1; i <= k; i++ {
		r = r * (n - k + i) / i
	}
	return r
}

func randomSubset(n, t int) []int {
	chosen := make([]bool, n)
	for k := 0; k < t; {
		v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
		if err != nil {
			log.Fatal(err)
		}
		if i := int(v.Int64()); !chosen[i] {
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
