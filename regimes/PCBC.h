#ifndef __PCBC_REGIME__
#define __PCBC_REGIME__

#include "stdpad.h"
#include "strutils.h"

template<uint32_t _len, class Encryptor>
class PCBC {
	Encryptor enc;
	static_assert(!(_len % 8), "number of bits in CBC must be divisible by 8");
public:
	constexpr static uint32_t len = Encryptor::len;
	constexpr static uint32_t bytelen = _len / 8;
	PCBC() {}
	template<class _Key_T>
	std::string encrypt(std::string msg, const _Key_T& key) const {
		padd(msg, bytelen);
		std::string IV(bytelen, '\x00'); random_reset(IV);
		std::string ans = IV, buff;
		for (int i = 0; i < msg.size(); i += bytelen) {
			buff = msg.substr(i, bytelen) ^ IV;
			buff = std::string(enc.encrypt(buff.data(), key), bytelen);
			ans += buff;
			IV = buff ^ msg.substr(i, bytelen);
		}
		return ans;
	}
	template<class _Key_T>
	std::string decrypt(std::string cpr, const _Key_T& key) const {
		std::string IV = cpr.substr(0, bytelen), ans, buff = IV;
		for (int i = bytelen; i < cpr.size(); i += bytelen) {
			buff = std::string(enc.decrypt(cpr.data() + i, key), bytelen);
			ans += buff ^ IV;
			IV = cpr.substr(i, bytelen) ^ buff ^ IV;
		}
		return ans.substr(0, ans.rfind('\x80'));
	}
};

#endif // __PCBC_REGIME__
