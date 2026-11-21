package devicekey_test

import (
	"math/big"
	"slices"
)

// Affine Edwards25519 arithmetic over math/big, enough to build signatures
// crypto/ed25519 cannot produce. Slow and not constant time; tests only.

var (
	edP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	edL = func() *big.Int {
		l, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
		return l
	}()
	// edD is -121665/121666 mod p.
	edD = func() *big.Int {
		n := new(big.Int).Sub(edP, big.NewInt(121665))
		return n.Mul(n, new(big.Int).ModInverse(big.NewInt(121666), edP)).Mod(n, edP)
	}()
	// edSqrtM1 is a square root of -1 mod p: 2^((p-1)/4).
	edSqrtM1 = new(big.Int).Exp(big.NewInt(2), new(big.Int).Rsh(new(big.Int).Sub(edP, big.NewInt(1)), 2), edP)
)

type edPoint struct{ x, y *big.Int }

func edIdentity() edPoint { return edPoint{big.NewInt(0), big.NewInt(1)} }

func edMod(v *big.Int) *big.Int { return v.Mod(v, edP) }

// edAdd adds two points: x3 = (x1y2 + y1x2) / (1 + d x1x2y1y2) and
// y3 = (y1y2 + x1x2) / (1 - d x1x2y1y2), for the curve -x^2 + y^2 = 1 + d x^2 y^2.
func edAdd(p, q edPoint) edPoint {
	t := edMod(new(big.Int).Mul(edD, edMod(new(big.Int).Mul(edMod(new(big.Int).Mul(p.x, q.x)), edMod(new(big.Int).Mul(p.y, q.y))))))
	xn := edMod(new(big.Int).Add(new(big.Int).Mul(p.x, q.y), new(big.Int).Mul(p.y, q.x)))
	yn := edMod(new(big.Int).Add(new(big.Int).Mul(p.y, q.y), new(big.Int).Mul(p.x, q.x)))
	xd := new(big.Int).ModInverse(edMod(new(big.Int).Add(big.NewInt(1), t)), edP)
	yd := new(big.Int).ModInverse(edMod(new(big.Int).Sub(big.NewInt(1), t)), edP)
	return edPoint{edMod(xn.Mul(xn, xd)), edMod(yn.Mul(yn, yd))}
}

// edMul returns [k]p by double and add.
func edMul(k *big.Int, p edPoint) edPoint {
	r := edIdentity()
	for i := k.BitLen() - 1; i >= 0; i-- {
		r = edAdd(r, r)
		if k.Bit(i) == 1 {
			r = edAdd(r, p)
		}
	}
	return r
}

func edEqual(p, q edPoint) bool { return p.x.Cmp(q.x) == 0 && p.y.Cmp(q.y) == 0 }

// leInt reads b as a little-endian integer.
func leInt(b []byte) *big.Int {
	be := slices.Clone(b)
	slices.Reverse(be)
	return new(big.Int).SetBytes(be)
}

// leBytes writes v as 32 little-endian bytes.
func leBytes(v *big.Int) []byte {
	b := v.FillBytes(make([]byte, 32))
	slices.Reverse(b)
	return b
}

// edEncode is the RFC 8032 encoding: y little-endian, the low bit of x in
// the top bit.
func edEncode(p edPoint) []byte {
	b := leBytes(p.y)
	b[31] |= byte(p.x.Bit(0)) << 7
	return b
}

// edDecode decodes a canonical encoding, or reports false.
func edDecode(b []byte) (edPoint, bool) {
	enc := slices.Clone(b)
	sign := uint(enc[31] >> 7)
	enc[31] &= 0x7f
	y := leInt(enc)
	if y.Cmp(edP) >= 0 {
		return edPoint{}, false
	}
	// x^2 = (y^2 - 1) / (d y^2 + 1); p = 5 mod 8, so a root candidate is
	// u^((p+3)/8), fixed up by sqrt(-1) when it squares to -u.
	y2 := edMod(new(big.Int).Mul(y, y))
	u := edMod(new(big.Int).Sub(y2, big.NewInt(1)))
	v := edMod(new(big.Int).Add(new(big.Int).Mul(edD, y2), big.NewInt(1)))
	u = edMod(u.Mul(u, new(big.Int).ModInverse(v, edP)))
	x := new(big.Int).Exp(u, new(big.Int).Rsh(new(big.Int).Add(edP, big.NewInt(3)), 3), edP)
	if edMod(new(big.Int).Mul(x, x)).Cmp(u) != 0 {
		x = edMod(x.Mul(x, edSqrtM1))
	}
	if edMod(new(big.Int).Mul(x, x)).Cmp(u) != 0 {
		return edPoint{}, false
	}
	if x.Sign() == 0 && sign == 1 {
		return edPoint{}, false
	}
	if x.Bit(0) != sign {
		x.Sub(edP, x)
	}
	return edPoint{x, y}, true
}
