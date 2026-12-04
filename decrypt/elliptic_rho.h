#ifndef __ELLIPTIC__RHO__
#define __ELLIPTIC__RHO__

#include "..\encrypt\elliptic.h"
#include "..\encrypt\rsa.h" // for diofant
#include "..\errors.h"

template<uint32_t size, const elliptic_curve<size>& ec>
number<size> elliptic_rho(const elliptic_point<size, ec>& P,
	const elliptic_point<size, ec>& Q,
	const number<size + 1>& n) {
	// finds such x that Q = xP

	using point = elliptic_point<size, ec>;
	Barrett brt(n);

	point R1 = point::infinite(), R2 = point::infinite();
	number<size + 1> a1 = 0, a2 = 0, b1 = 0, b2 = 0;

	auto next = [&](point& pt, number<size + 1>& a, number<size + 1>& b) {
		switch (int(point::bigtp(pt.get_x()) * fpowm(pt.get_z(), ec.p - 2, ec.brt) % 3)) {
		case 0:
			pt += P;
			++a;
			if (a == n)a = 0;
			break;
		case 1:
			pt = pt.__x2();
			a <<= 1; b <<= 1;
			a %= brt; b %= brt;
			break;
		case 2:
			pt += Q;
			++b;
			if (b == n)b = 0;
			break;
		}
		};

	while (true) {
		next(R1, a1, b1);
		next(R2, a2, b2);
		next(R2, a2, b2);
		if (R1 == R2 || R1 == -R2) {
			if (R1 == -R2) {
				a2 = -a2; b2 = -b2;
			}
			if (gcd(b1 - b2, n) != 1) {
				std::cout << b1 << ", " << b2 <<", " << (b1 - b2) << "\n";
				continue;
			}
			number<size + 1> x = 0, __unused = 0;
			diofant((b2 - b1) % brt, n, x, __unused);
			x %= brt;
			return number<size>(number<size * 2 + 1>(x) * ((a1 - a2) % brt) % brt);
		}
	}
}

#endif