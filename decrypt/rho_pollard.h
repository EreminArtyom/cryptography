#ifndef __RHO__
#define __RHO__

#include "..\number.h"

template<uint32_t size>
number<size> rho(const number<size>& n, const number<size>& c = 1) {
	Barrett brt(n);
	number<size * 2 + 2> x = 2, y = 2;
	number<size> d = 1;
	while (true) {
		x = (x * x + c) % brt;
		y = (y * y + c) % brt;
		y = (y * y + c) % brt;
		d = gcd(n, number<size>(x - y));
		if (d != 1)return d;
	}
}

#endif // __RHO__