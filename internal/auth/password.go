// Package auth handles password hashing, policy and login with lockout.
package auth

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"unicode"

	"github.com/alexedwards/argon2id"
)

func HashPassword(pw string) (string, error) {
	return argon2id.CreateHash(pw, argon2id.DefaultParams)
}

func VerifyPassword(pw, hash string) bool {
	ok, err := argon2id.ComparePasswordAndHash(pw, hash)
	return err == nil && ok
}

var (
	dummyOnce sync.Once
	dummyHash string
)

// burnDummyHash spends the same time as a real verify so unknown usernames are not distinguishable by timing.
func burnDummyHash(pw string) {
	dummyOnce.Do(func() { dummyHash, _ = HashPassword("timing-equaliser-not-a-real-password") })
	VerifyPassword(pw, dummyHash)
}

var ErrWeakPassword = errors.New("weak password")

// CheckPolicy enforces minimum length plus upper, lower and digit characters.
func CheckPolicy(pw string, minLen int) error {
	if len([]rune(pw)) < minLen {
		return fmt.Errorf("%w: must be at least %d characters", ErrWeakPassword, minLen)
	}
	if len(pw) > 256 {
		return fmt.Errorf("%w: must be at most 256 characters", ErrWeakPassword)
	}
	var up, lo, dig bool
	for _, r := range pw {
		switch {
		case unicode.IsUpper(r):
			up = true
		case unicode.IsLower(r):
			lo = true
		case unicode.IsDigit(r):
			dig = true
		}
	}
	if !up || !lo || !dig {
		return fmt.Errorf("%w: must contain upper-case, lower-case and a digit", ErrWeakPassword)
	}
	return nil
}

// TempPassword returns a random password that satisfies CheckPolicy for minLen <= n.
func TempPassword(n int) (string, error) {
	const (
		upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
		lower = "abcdefghijkmnopqrstuvwxyz"
		digit = "23456789"
		all   = upper + lower + digit
	)
	pick := func(set string) (byte, error) {
		i, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			return 0, err
		}
		return set[i.Int64()], nil
	}
	out := make([]byte, n)
	for i := range out {
		set := all
		switch i { // guarantee one of each class
		case 0:
			set = upper
		case 1:
			set = lower
		case 2:
			set = digit
		}
		c, err := pick(set)
		if err != nil {
			return "", err
		}
		out[i] = c
	}
	// shuffle so the guaranteed classes are not always first
	for i := len(out) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		out[i], out[j.Int64()] = out[j.Int64()], out[i]
	}
	return string(out), nil
}
