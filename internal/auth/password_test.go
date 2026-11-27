package auth

import (
	"errors"
	"testing"
)

func TestCheckPolicy(t *testing.T) {
	cases := map[string]bool{
		"Short1":            false,
		"alllowercase1234":  false,
		"ALLUPPERCASE1234":  false,
		"NoDigitsHereAtAll": false,
		"GoodPassword123":   true,
	}
	for pw, want := range cases {
		err := CheckPolicy(pw, 12)
		if (err == nil) != want {
			t.Errorf("%q: got %v, want ok=%v", pw, err, want)
		}
		if err != nil && !errors.Is(err, ErrWeakPassword) {
			t.Errorf("%q: error should wrap ErrWeakPassword", pw)
		}
	}
}

func TestTempPasswordMeetsPolicy(t *testing.T) {
	for i := 0; i < 200; i++ {
		pw, err := TempPassword(16)
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckPolicy(pw, 16); err != nil {
			t.Fatalf("%q: %v", pw, err)
		}
	}
}

func TestHashVerify(t *testing.T) {
	h, err := HashPassword("GoodPassword123")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword("GoodPassword123", h) || VerifyPassword("WrongPassword123", h) {
		t.Fatal("verify mismatch")
	}
	if VerifyPassword("x", "not-a-hash") {
		t.Fatal("garbage hash must not verify")
	}
}
