#ifndef __ECB_REGIME__
#define __ECB_REGIME__

#include "stdpad.h"

template<uint32_t _len, class Encryptor>
class ECB {
	Encryptor enc;
	static_assert(!(_len % 8), "number of bits in ECB must be divisible by 8");
public:
	constexpr static uint32_t len = Encryptor::len;
	constexpr static uint32_t bytelen = _len / 8;
	ECB() {}
	template<class _Key_T>
	std::string encrypt(std::string msg, const _Key_T& key) const {
		padd(msg, bytelen);
		std::string ans;
		for (int i = 0; i < msg.size(); i += bytelen)
			ans += std::string(enc.encrypt(msg.data() + i, key), bytelen);
		return ans;
	}
	template<class _Key_T>
	std::string decrypt(std::string cpr, const _Key_T& key) const {
		std::string ans;
		for (int i = 0; i < cpr.size(); i += bytelen)
			ans += std::string(enc.decrypt(cpr.data() + i, key), bytelen);
		return ans.substr(0, ans.rfind('\x80'));
	}
};

#endif // __ECB_REGIME__