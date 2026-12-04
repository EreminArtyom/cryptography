#ifndef __CTR_REGIME__
#define __CTR_REGIME__

#include "stdpad.h"
#include "strutils.h"

template<uint32_t _len, class Encryptor>
class CTR {
	Encryptor enc;
	static_assert(!(_len % 8), "number of bits in CBC must be divisible by 8");
public:
	constexpr static uint32_t len = Encryptor::len;
	constexpr static uint32_t bytelen = _len / 8;
	CTR() {}
	template<class _Key_T>
	std::string encrypt(std::string msg, const _Key_T& key) const {
		padd(msg, bytelen);
		std::string ctr(bytelen, '\x00'); random_reset(ctr);
		std::string ans = ctr;
		for (int i = 0; i < msg.size(); i += bytelen) {
			ans += msg.substr(i, bytelen) ^ std::string(enc.encrypt(ctr.data(), key), bytelen);
			int k = i / bytelen % _len;
			for (int j = 0; ; ++j) {
				if (j == ctr.size())break;
				if (k % _len / 8 == j) {
					if ((ctr[j] | (uint8_t(1) << k % 8 + 1) - 1) == ctr[j])
						ctr[j] &= ~((uint8_t(1) << k % 8 + 1) - 1);
					else ++ctr[j];
					break;
				}
				if (ctr[j] == 0xFF)ctr[j] = 0;
				else {
					++ctr[j];
					break;
				}
			}
		}
		return ans;
	}
	template<class _Key_T>
	std::string decrypt(std::string cpr, const _Key_T& key) const {
		std::string ans;
		std::string ctr = cpr.substr(0, bytelen);
		for (int i = bytelen; i < cpr.size(); i += bytelen) {
			int k = (i / bytelen - 1) % _len;
			ans += cpr.substr(i, bytelen) ^ std::string(enc.encrypt(ctr.data(), key), bytelen);
			for (int j = 0; ; ++j) {
				if (j == ctr.size())break;
				if (k % _len / 8 == j) {
					if ((ctr[j] | (uint8_t(1) << k % 8 + 1) - 1) == ctr[j])
						ctr[j] &= ~((uint8_t(1) << k % 8 + 1) - 1);
					else ++ctr[j];
					break;
				}
				if (ctr[j] == 0xFF)ctr[j] = 0;
				else {
					++ctr[j];
					break;
				}
			}
		}
		return ans.substr(0, ans.rfind('\x80'));
	}
};

#endif // __CTR_REGIME__
