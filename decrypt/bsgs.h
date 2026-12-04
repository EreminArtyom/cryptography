#ifndef __BSGS__
#define __BSGS__

#include "..\number.h"
#include "..\errors.h"
#include "..\encrypt\elliptic.h"
#include <unordered_map>

template<uint32_t size, const elliptic_curve<size>& ec>
number<size> get_hash(const elliptic_point<size, ec>& pt) {
	number<size> x = pt.get_x();
	number<size> z = pt.get_z();
	return number<size>(number<size * 2>(x) * fpowm(z, ec.p - 2, ec.brt) % ec.brt);
}


template<uint32_t size, const elliptic_curve<size>& ec>
number<size> babystep_giantstep(const elliptic_point<size, ec>& A, 
	const elliptic_point<size, ec>& B, const number<size>& n) {
	// finds x such that A^x = B with 0 <= x < n

	using _Elem = elliptic_point<size, ec>;
	number<size + 1> m = boost::multiprecision::sqrt(n) + 1;
	std::unordered_map<number<size>, number<size + 1>> mp;
	const _Elem g = A * m;
	_Elem giant = g;
	for (number<size + 1> i = 1; i <= m; ++i) {
		mp[get_hash(giant)] = i;
		giant += g;
	}
	_Elem baby = B;
	for (number<size + 1> j = 0; j < m; ++j) {
		auto it = mp.find(get_hash(baby));
		if (it != mp.end()) {
			if (B == A * (it->second * m - j))
				return number<size>(it->second * m - j);
			else if (B == A * (-it->second * m - j))
				return number<size>((number<size + 1>(n) * 2 - it->second * m - j) % n);
			else
				error("something went wrong in BSGS");
		}
		baby += A;
	}
	error("BSGS haven't found anything");
}

#endif // __BSGS__