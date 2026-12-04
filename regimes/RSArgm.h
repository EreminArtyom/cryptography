#include "..\encrypt\rsa.h"
#include "..\abstract.h"
#include <string>
#include "stdpad.h"

#define leftrotate(x,y) (((x)<<(y))|((x)>>8*sizeof(decltype(x))-(y)))

const int* sha1(const char* _str, uint32_t sz) {
	//std::cout << "sha1 called on '"; for (int i = 0; i < sz; ++i)std::cout << int(_str[i]) << '|';
	//std::cout << "'\n";
	static int arr[6] = {};
	char* str = new char[sz + 64 + 8];
	memcpy((void*)str, (void*)_str, sz);
	memset((void*)(str + sz), 0, 64 + 8);
	int index = sz;
	if (sz % 64 > 56)
		index += 64 - sz % 64;
	str[index] = 128, ++index;
	while (index % 64 != 56)
		++index;
	for (int i = 0; i < 8; ++i)
		str[index] = (sz & (127 << 56 - i * 8) >> 56 - i * 8), ++index;
	//std::cout << sz << ", " << index << "\n";
	arr[0] = 0x67452301;
	arr[1] = 0xEFCDAB89;
	arr[2] = 0x98BADCFE;
	arr[3] = 0x10325476;
	arr[4] = 0xC3D2E1F0;
	int a, b, c, d, e, f, k;
	int w[80] = {};
	for (int j = 0; j < index; j += 64) {
		for (int i = 0; i < 16; ++i)
			w[i] = *(reinterpret_cast<const int*>(str + j + i * sizeof(int)));
		for (int i = 16; i < 80; ++i)
			w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]) << 1;
		a = arr[0], b = arr[1], c = arr[2], d = arr[3], e = arr[4];
		for (int i = 0; i < 80; ++i) {
			if (i < 20)
				f = (b & c) | (~b & d), k = 0x5A827999;
			else if (i < 40)
				f = b ^ c ^ d, k = 0x6ED9EBA1;
			else if (i < 60)
				f = (b & c) | (c & d) | (d & b), k = 0x8F1BBCDC;
			else
				f = b ^ c ^ d, k = 0xCA62C1D6;
			int tmp = leftrotate(a, 5) + f + e + k + w[i];
			e = d;
			d = c;
			c = leftrotate(b, 30);
			b = a;
			a = tmp;
			arr[0] += a, arr[1] += b, arr[2] += c, arr[3] += d, arr[4] += e;
		}
	}
	delete[] str;
	return arr;
}

template<uint32_t cnt>
number<cnt> mgf1(number<cnt> seed) {
	constexpr uint32_t chuncks = (cnt + 159) / 160;
	number<chuncks * 160> ans;
	number<160> tmp;
	char sd[(cnt + 7) / 8 + 4] = {};
	export_bits(seed, sd, 8);
	std::string num = "aaaa";
	for (int i = 0; i < chuncks; ++i) {
		*(reinterpret_cast<int*>(sd + (cnt + 7) / 8)) = i;
		//num[0] = i & 127, num[1] = (i >> 8) & 127, num[2] = (i >> 16) & 127, num[3] = (i >> 24) & 127;
		const int* ptr = sha1(sd, (cnt + 7) / 8 + 4);
		import_bits(tmp, ptr, ptr + 5, 32);
		ans |= tmp;
		ans <<= 160;
	}
	return number<cnt>(ans);
}

template<uint32_t key_length>
class superRSA_crypt {
	RSA<key_length> rsa;
	constexpr static uint32_t block = key_length / 16 - 1;
	static_assert(!(key_length % 16), "RSA_crypt: number of bits must be divisible by 16");
public:
	using public_type = std::pair<number<key_length>, number<key_length>>;
	superRSA_crypt() {}
	public_type get_data() const {
		return rsa.public_data();
	}
	void new_chat_send(History<std::string>& hst) const {
		// do nothing
	}
	void new_chat_receive(const std::queue<std::string>& unused) const {
		// do nothing
	}
	std::string encrypt(std::string msg, public_type data) const {
		const uint32_t cnt = (msg.size() / block + 1);
		padd(msg, block);
		std::string ans(cnt * (block * 2 + 2), '\x00');
		number<key_length> cpr;
		number<block * 8> _msg, seed, m1, m2, s1;
		number<key_length> todo;
		for (auto it = msg.begin(), it2 = ans.begin(); it != msg.end(); it += block, it2 += block * 2 + 2) {
			import_bits(_msg, it, it + block, 8, false);
			random_reset(seed);
			m1 = mgf1(seed);
			s1 = _msg ^ m1;
			m2 = mgf1(s1);
			todo = s1; todo <<= block * 8;
			todo |= seed ^ m2;
			//std::cout << "[" << s1 << "|" << (seed ^ m2) << "]\n";
			//std::cout << "seed=" << seed << ", m1=" << m1 << ", m2=" << m2 <<", _msg = " << _msg << '\n';
			//std::cout << "before enc: " << todo << "\n\n";
			cpr = rsa.encrypt(todo, data);
			export_bits(cpr, it2, 8, false);
		}
		return ans;
	}
	std::string decrypt(std::string msg, public_type data) const {
		std::string ans(msg.size(), '\x00');
		number<key_length> _msg, cpr;
		number<block * 8> s_enc, s1, m2, seed, m1;
		auto it2 = ans.begin();
		for (auto it = msg.begin(); it != msg.end(); it += block * 2 + 2, it2 += block) {
			import_bits(cpr, it, it + block * 2 + 2, 8, false);
			_msg = rsa.decrypt(cpr, data);
			//std::cout << "after enc: " << _msg << std::endl;
			s_enc = number<block * 8>(_msg & (number<key_length>(1) << block*8)-1);
			s1 = number<block * 8>(_msg >> block * 8);
			//std::cout << "[" << s1 << "|" << s_enc << "]\n";
			m2 = mgf1(s1);
			seed = s_enc ^ m2;
			m1 = mgf1(seed);
			//std::cout << "seed=" << seed << ", m1=" << m1 << ", m2=" << m2 <<", _msg = " << (s1 ^ m1) << "\n\n";
			export_bits(s1 ^ m1, it2, 8, false);
		}
		return ans.substr(0, ans.rfind('\x80'));
	}
};

template<uint32_t key_length>
class RSA_crypt {
	RSA<key_length> rsa;
	constexpr static uint32_t block = key_length / 8 - 1;
	static_assert(!(key_length % 8), "RSA_crypt: number of bits must be divisible by 8");
public:
	using public_type = std::pair<number<key_length>, number<key_length>>;
	RSA_crypt() {}
	public_type get_data() const {
		return rsa.public_data();
	}
	void new_chat_send(History<std::string>& hst) const {
		// do nothing
	}
	void new_chat_receive(const std::queue<std::string>& unused) const {
		// do nothing
	}
	std::string encrypt(std::string msg, public_type data) const {
		const uint32_t cnt = (msg.size() / block + 1);
		//padd(msg, block);
		msg.push_back('\x80');
		msg.resize(cnt * block, '\x00');
		std::string ans(cnt * (block + 1), '\x00');
		number<key_length> cpr, _msg;
		for (auto it = msg.begin(), it2 = ans.begin(); it != msg.end(); it += block, it2 += block + 1) {
			import_bits(_msg, it, it + block, 8, false);
			cpr = rsa.encrypt(_msg, data);
			export_bits(cpr, it2, 8, false);
		}
		return ans;
	}
	std::string decrypt(std::string msg, public_type data) const {
		std::string ans(msg.size(), '\x00');
		number<key_length> _msg, cpr;
		auto it2 = ans.begin();
		for (auto it = msg.begin(); it != msg.end(); it += block + 1, it2 += block) {
			import_bits(_msg, it, it + block + 1, 8, false);
			cpr = rsa.decrypt(_msg, data);
			export_bits(cpr, it2, 8, false);
		}
		return ans.substr(0, ans.rfind('\x80'));
	}
};