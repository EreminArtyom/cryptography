#ifndef __strutils
#define __strutils

#include <windows.h>
#include <bcrypt.h>
#include <string>

void random_reset(std::string& str) {
	NTSTATUS status;
	do {
		status = BCryptGenRandom(nullptr, (PUCHAR)str.data(),
			str.size(), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
	} while (!BCRYPT_SUCCESS(status));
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
