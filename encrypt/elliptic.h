#ifndef __ELLIPTIC__
#define __ELLIPTIC__

#include "..\number.h"
#include <type_traits>
#include <iostream>

template<uint32_t size>
struct elliptic_curve {
	number<size> p, A, B; // y^2 = x^3 + Ax + B  (mod p)
	Barrett<size> brt;
	constexpr elliptic_curve(const number<size>& mod, const number<size>& a, 
		const number<size>& b): p(mod), A(a), B(b), brt(mod)
	{ }
};

const elliptic_curve<192> __p192 = {
	(number<192>)0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF_cppi256,
	(number<192>)0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFC_cppi256,
	(number<192>)0x64210519E59C80E70FA7E9AB72243049FEB8DEECC146B9B1_cppi256
};

const elliptic_curve<224> __p224 = {
	(number<224>)0xffffffffffffffffffffffffffffffff000000000000000000000001_cppi256,
	(number<224>)0xfffffffffffffffffffffffffffffffefffffffffffffffffffffffe_cppi256,
	(number<224>)0xb4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4_cppi256
};

const elliptic_curve<256> __p256 = {
	0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff_cppi256,
	0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc_cppi256,
	0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b_cppi256
};

const elliptic_curve<384> __p384 = {
	(number<384>)0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff_cppi512,
	(number<384>)0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc_cppi512,
	(number<384>)0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef_cppi512
};

const elliptic_curve<521> __p521 = {
	(number<521>)0x1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_cppi1024,
	(number<521>)0x1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc_cppi1024,
	(number<521>)0x051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00_cppi1024
};

const elliptic_curve<448> __w448 = {
	(number<448>)0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffffff_cppi512,
	(number<448>)0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa9fffffffffffffffffffffffffffffffffffffffffffffffe1a76d41f_cppi512,
	(number<448>)0x5ed097b425ed097b425ed097b425ed097b425ed097b425ed097b425e71c71c71c71c71c71c71c71c71c71c71c71c71c71c72c87b7cc69f70_cppi512
};

const elliptic_curve<256> __w25519 = {
	0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed_cppi256,
	0x2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa984914a144_cppi256,
	0x7b425ed097b425ed097b425ed097b425ed097b425ed097b4260b5e9c7710c864_cppi256
};

template<uint32_t size, const elliptic_curve<size>& ec>
class elliptic_point {
public:
	using bigtp = number<size * 2>; 
	using numtp = number<size>;
private:
	numtp x, y, z;
	constexpr elliptic_point(): x(0), y(1), z(0) {} // infinite point
	constexpr static elliptic_point make_point(numtp x, numtp y, numtp z = 1) {
		elliptic_point ans;
		ans.x = x % ec.brt;
		ans.y = y % ec.brt;
		ans.z = z % ec.brt;
		if (!ans.x && !ans.y && !ans.z)
			error("incorrect projective point: (0,0,0)");
		return ans;
	}
public:
	constexpr static elliptic_point infinite() {
		return elliptic_point();
	}
	constexpr bool isinf() const {
		return !z;
	}
	constexpr elliptic_point(numtp _x, numtp _y) : x(_x % ec.brt), y(_y % ec.brt), z(1) {
		if (((bigtp(bigtp(x) * x % ec.brt) * x % ec.brt +
			bigtp(x) * ec.A % ec.brt + ec.B
			- bigtp(y) * y % ec.brt) % ec.brt))
			error("the point is not on the elliptic curve");
		
	}
	constexpr bool operator==(const elliptic_point<size, ec>& oth) const {
		return (bigtp(x) * oth.z % ec.brt - bigtp(z) * oth.x % ec.brt) % ec.brt == 0 &&
			(bigtp(y) * oth.z % ec.brt - bigtp(z) * oth.y % ec.brt) % ec.brt == 0;
	}
	constexpr elliptic_point operator-() const {
		return make_point(x, -y, z);
	}
	constexpr elliptic_point __x2() const {
		if (isinf())return *this;
		bigtp dy = (bigtp(x) * x % ec.brt * 3 % ec.brt + bigtp(ec.A) * z % ec.brt * z % ec.brt) % ec.brt;
		bigtp zy2 = bigtp(z) * y % ec.brt * y % ec.brt;
		bigtp z2y3 = zy2 * z % ec.brt * y % ec.brt;
		return make_point(
			numtp((dy * dy % ec.brt * y % ec.brt * z % ec.brt * 2 % ec.brt - z2y3 * x % ec.brt * 16 % ec.brt) % ec.brt),
			numtp(((zy2 * 12 % ec.brt * x % ec.brt - dy * dy % ec.brt) * dy % ec.brt - z2y3 * y % ec.brt * 8 % ec.brt) % ec.brt),
			numtp(z2y3 * z % ec.brt * 8 % ec.brt)
		);
	}
	constexpr elliptic_point operator+(const elliptic_point& oth) const {
		if (oth == *this) {
			return __x2();
		}
		else {
			if (isinf())return oth;
			if (oth.isinf())return *this;
			/*
			* dx = Z1*X2 - X1*Z2
			* dx3 = dx^3
			* sx = Z1*X2 + X1*Z2
			* dy = Z1*Y2 - Y1*Z2
			* Z3 = dx^3 * Z1 * Z2
			* X3 = dy^2*dx*Z1*Z2 - sx*dx^3
			* Y3 = dy*dx^2*Z1*Z2 - dy^3*Z1*Z2 + sx*dx^2*dy - Y1*Z2*dx^3
			*/
			bigtp dx = (bigtp(z) * oth.x - bigtp(x) * oth.z) % ec.brt;
			bigtp dx3 = dx * dx % ec.brt * dx % ec.brt;
			bigtp dy = (bigtp(z) * oth.y - bigtp(y) * oth.z) % ec.brt;
			bigtp sx = (bigtp(z) * oth.x % ec.brt + bigtp(x) * oth.z % ec.brt) % ec.brt;
			bigtp prod = bigtp(oth.z) * z % ec.brt;
			bigtp g = (dy * dy % ec.brt * prod % ec.brt - sx * dx % ec.brt * dx % ec.brt) % ec.brt;
			return make_point(
				numtp(g * dx % ec.brt),
				numtp(((dy * dx % ec.brt * dx % ec.brt * x % ec.brt * oth.z % ec.brt - dx3 * oth.z % ec.brt * y % ec.brt) % ec.brt - g * dy % ec.brt) % ec.brt),
				numtp(dx3 * prod % ec.brt)
			);
		}
	}
	constexpr elliptic_point operator+=(const elliptic_point& oth) {
		*this = *this + oth;
		return *this;
	}
	template<class _Number>
	constexpr elliptic_point operator*(_Number n) const {
		elliptic_point mult = *this;
		if (n < 0) {
			n = -n;
			mult = -mult;
		}
		elliptic_point pt;
		while (n > 0) {
			if (n & 1) {
				pt += mult;
			}
			n >>= 1;
			mult = mult.__x2();
		}
		return pt;
	}
	constexpr elliptic_point operator*(const elliptic_point& oth) const {
		return *this + oth; // for compatibility with some notations
	}
	number<size> get_x() const { return x; }
	number<size> get_y() const { return y; }
	number<size> get_z() const { return z; }
};

const elliptic_point<224, __p224> G224(
	(number<224>)0xb70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21_cppi256,
	(number<224>)0xbd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34_cppi256
);

const elliptic_point<256, __p256> G256(
	0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296_cppi256,
	0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5_cppi256
);

const elliptic_point<384, __p384> G384(
	(number<384>)0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7_cppi512,
	(number<384>)0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f_cppi512
);

const elliptic_point<521, __p521> G521(
	(number<521>)0xc6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66_cppi1024,
	(number<521>)0x11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650_cppi1024
);

const elliptic_point<448, __w448> G448(
	(number<448>)0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0000000000000000000000000000000000000000000000000000cb91_cppi512,
	(number<448>)0x7d235d1295f5b1f66c98ab6e58326fcecbae5d34f55545d060f75dc28df3f6edb8027e2346430d211312c4b150677af76fd7223d457b5b1a_cppi512
);

const elliptic_point<256, __w25519> G25519(
	0x2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad245a_cppi256,
	0x5f51e65e475f794b1fe122d388b72eb36dc2b28192839e4dd6163a5d81312c14_cppi256
);

template<uint32_t size, const elliptic_curve<size>& crv>
static std::ostream& operator<<(std::ostream& out, elliptic_point<size, crv> pt) {
	if (pt == elliptic_point<size, crv>::infinite()) {
		out << "O";
	}
	else {
		number<size> X = pt.get_x(), Y = pt.get_y(), Z = pt.get_z();
		number<size * 2> inv = fpowm(Z, crv.p - 2, crv.brt);
		out << "(" << (X * inv) % crv.brt << ", " << (Y * inv) % crv.brt << ")";
	}
	return out;
}


#endif // __ELLIPTIC__
