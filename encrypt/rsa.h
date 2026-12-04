//#define _USE_USUAL_RANDOM
#ifndef __RSA__
#define __RSA__
#include "..\number.h"
#include <utility>

template<uint32_t k>
bool miller_rabin(number<k>& p) {
	if (p == 1)return false;
	uint32_t s = lsb(p - 1);
	number<k> d = p >> s;
	number<k> a;
	for (uint32_t _ = 0; _ < k; ++_) {
		reset_below(a, number<k>(p - 1));
		++a;
		if (fpowm(a, d, p) != 1) {
			bool _check = false;
			uint32_t __off = s;
			for (uint32_t r = 0; r < s; ++r) {
				if (fpowm(a, d, p) == p - 1) {
					_check = true;
					__off = r;
					break;
				}
				d <<= 1;
			}
			d >>= __off;
			if (!_check) 
				return false;
		}
	}
	return true;
}

template<uint32_t k>
void rand_prime(number<k>& n) {
	random_reset(n);
	n |= 1;
	n |= number<k>(1) << k - 1;
	while (true) {
		n += 2;
		bool b = true;
		for (int j = 3; j < 256; j += 2)
			if (!(n % j)) {
				b = false;
				break;
			}
		if (!b)continue;
		if (miller_rabin(n)) {
			return;
		}
	}
}

template<uint32_t k>
void diofant(const number<k>& a, const number<k>& b, number<k>& x, number<k>& y) {
	if (!b) {
		x = 1;
		y = 0;
		return;
	}
	number<k> tmp = a % b;
	diofant(b, tmp, y, x);
	y -= x * (a / b);
}


template<uint32_t size>
class RSA {
	number<size> n, e, d, ord;
	number<size / 2> p, q;
	static_assert(size > 16, "Key length must be greater than 16");
public:
	RSA() {
		rand_prime(p);
		do {
			rand_prime(q);
		} while (q == p);
		n = number<size>(p) * q;
		ord = number<size>(p - 1) * (q - 1) / gcd(p - 1, q - 1);
		do {
			reset_below(e, ord);
		} while (gcd(e, ord) != 1);
		//e = 65537;
		number<size> __unused;
		diofant(e, ord, d, __unused);
		d %= ord;
		if (d < 0)
			d += ord;
	}
	std::pair<number<size>, number<size>> public_data() const {
		return { e, n };
	}
	number<size> encrypt(number<size>& msg, const std::pair<number<size>, number<size>>& dt) const {
		return fpowm(msg, dt.first, dt.second);
	}
	number<size> decrypt(number<size>& cpr, const std::pair<number<size>, number<size>>& __unused) const {
		return fpowm(cpr, d, n);
	}
};

#endif // __RSA__