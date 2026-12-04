#ifndef __number
#define __number
#include "errors.h"
#include <cstdint>
#include <windows.h>
#include <bcrypt.h>
#include <bit>
#include <string>

#pragma comment(lib, "bcrypt.lib")

#ifndef _USE_GMP_NUMBERS
#include <boost/multiprecision/cpp_int.hpp>
template<uint32_t cnt, bool is_signed = true> using number = boost::multiprecision::number <
	boost::multiprecision::cpp_int_backend <
	cnt, cnt,
	is_signed ? boost::multiprecision::signed_magnitude : boost::multiprecision::unsigned_magnitude,
	boost::multiprecision::unchecked, void>, boost::multiprecision::et_off>;


using boost::multiprecision::powm;
using boost::multiprecision::import_bits;
using boost::multiprecision::export_bits;
using boost::multiprecision::lsb;
using boost::multiprecision::msb;
using boost::multiprecision::multiply;
using boost::multiprecision::cpp_int;
using boost::multiprecision::sqrt;
using namespace boost::multiprecision::literals;
#else
#include <boost/multiprecision/gmp.hpp>
template<uint32_t cnt> using number = mpz_int;
#endif

//template<uint32_t s1, uint32_t s2>
//constexpr number<s1 + s2> operator*(const number<s1>& A, const number<s2>& B) {
//	return number<s1 + s2>(A) * B;
//}


template<uint32_t size>
struct Barrett {
	using _Num = number<size>;
	number<size> mod;
	number<size + 1> mu;
	uint32_t k;
	constexpr Barrett(const _Num& mod) : mod(mod) {
		k = msb(mod) + 1;
		mu = number<size + 1>((number<size * 2 + 1>(1) << k * 2) / mod);
	}
	template<uint32_t size2>
	constexpr void divide_num(number<size2>& n) const {
		number<size2> d = number<size2>(number<size2 + 2>(n >> k - 1) * mu >> k + 1);
		n -= number<size2>(d * mod);
		while (n >= mod)n -= mod;
		while (n < 0)n += mod;
	}
	template<uint32_t size2>
	constexpr number<size2> reminder(const number<size2>& n) const {
		number<size2> tmp = number<size2>(number<size2 + 2>(n >> k - 1) * mu >> k + 1);
		tmp = n - tmp * mod;
		while (tmp >= mod)tmp -= mod;
		while (tmp < 0)tmp += mod;
		return tmp;
	}
};

template<uint32_t s1, uint32_t s2>
constexpr inline void operator%=(number<s2>& n, const Barrett<s1>& brt) {
	brt.divide_num(n);
}

template<uint32_t s1, uint32_t s2>
constexpr inline number<s2> operator%(const number<s2>& n, const Barrett<s1>& brt) {
	return brt.reminder(n);
}

template<uint32_t cnt1, uint32_t cnt2, uint32_t cnt3>
constexpr number<cnt3> fpowm(const number<cnt1>& a, number<cnt2> b, const number<cnt3>& c) {
	Barrett<cnt3> brt(c);
	using dbl = number<cnt3 * 2>;
	dbl result;
	number<cnt3> x(1), y = number<cnt3>(a % c);

	while (b > 0){
		if (b & 1) {
			multiply(result, x, y);
			result %= brt;
			x = number<cnt3>(result);
		}
		multiply(result, y, y);
		y = number<cnt3>(result % brt);
		b >>= 1;
	}
	return x;
}

template<uint32_t cnt1, uint32_t cnt2, uint32_t cnt3>
constexpr number<cnt3> fpowm(const number<cnt1>& a, number<cnt2> b, const Barrett<cnt3>& brt) {
	using dbl = number<cnt3 * 2>;
	dbl result;
	number<cnt3> x(1), y = number<cnt3>(a % brt);

	while (b > 0) {
		if (b & 1) {
			multiply(result, x, y);
			result %= brt;
			x = number<cnt3>(result);
		}
		multiply(result, y, y);
		y = number<cnt3>(result % brt);
		b >>= 1;
	}
	return x;
}

template<uint32_t cnt>
void random_reset(number<cnt>& num, uint32_t _bitcnt = cnt) {
	uint64_t data[(cnt + 63) / 64] = {};
	NTSTATUS status;
#ifdef _USE_USUAL_RANDOM
	PUCHAR ptr = (PUCHAR)data;
	for (int i = 0; i < (_bitcnt + 7) / 8; ++i)
		ptr[i] = rand() & 255;
#else
	do {
		status = BCryptGenRandom(nullptr, (PUCHAR)data, 
			(_bitcnt + 7) / 8,
			BCRYPT_USE_SYSTEM_PREFERRED_RNG);
	} while (!BCRYPT_SUCCESS(status));
#endif
	if (_bitcnt % 8)
		((PUCHAR)(data))[_bitcnt / 8] &= (1u << _bitcnt % 8) - 1;
	import_bits(num, data, data + (_bitcnt + 63) / 64, 64, false);
}

template<uint32_t cnt>
void reset_below(number<cnt>& target, const number<cnt>& limit) {
	const uint32_t real_cnt = msb(limit - 1) + 1;
	do {
		random_reset(target, real_cnt);
	} while (target >= limit);
}

#endif // __number