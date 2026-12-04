#ifndef __CFB_REGIME__
#define __CFB_REGIME__

#include "stdpad.h"
#include "strutils.h"

template<uint32_t _len, class Encryptor>
class CFB {
	Encryptor enc;
	static_assert(!(_len % 8), "number of bits in CBC must be divisible by 8");
public:
	constexpr static uint32_t len = Encryptor::len;
	constexpr static uint32_t bytelen = _len / 8;
	CFB() {}
	template<class _Key_T>
	std::string encrypt(std::string msg, const _Key_T& key) const {
		padd(msg, bytelen);
		std::string IV(bytelen, '\x00'); random_reset(IV);
		std::string ans = IV, buff;
		for (int i = 0; i < msg.size(); i += bytelen) {
			buff = std::string(enc.encrypt(IV.data(), key), bytelen);
			buff = buff ^ msg.substr(i, bytelen);
			ans += buff;
			IV = buff;
		}
		return ans;
	}
	template<class _Key_T>
	std::string decrypt(std::string cpr, const _Key_T& key) const {
		std::string IV = cpr.substr(0, bytelen);
		std::string ans, buff;
		for (int i = bytelen; i < cpr.size(); i += bytelen) {
			buff = std::string(enc.encrypt(IV.data(), key), bytelen);
			IV = cpr.substr(i, bytelen);
			ans += IV ^ buff;
		}
		return ans.substr(0, ans.rfind('\x80'));
	}
};

#endif // __CFB_REGIME__
