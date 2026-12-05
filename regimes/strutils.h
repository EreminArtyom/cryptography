#ifndef __strutils
#define __strutils

#include <windows.h>
#include <bcrypt.h>
#include <string>
#include "..\errors.h"

void random_reset(std::string& str) {
	NTSTATUS status = BCryptGenRandom(nullptr, (PUCHAR)str.data(),
			str.size(), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
	if(!BCRYPT_SUCCESS(status))
		error("something went wrong in string random reset");
}

std::string operator^(const std::string& a, const std::string& b) {
	std::string ans(max(a.size(), b.size()), '\x00');
	for (int i = 0; i < a.size(); ++i)
		ans[i] = a[i];
	for (int i = 0; i < b.size(); ++i)
		ans[i] ^= b[i];
	return ans;
}

#undef min
#undef max

#endif // __strutils
