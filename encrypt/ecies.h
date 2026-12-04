#ifndef __ECIES__
#define __ECIES__

#include <string>
#include "..\abstract.h"
#include "elliptic.h"

const uint8_t* HKDF(const uint8_t* ikm, ULONG input_len, ULONG output_len) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_KEY_HANDLE hKey = nullptr;
    uint8_t* derived_key = new uint8_t[output_len];

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_HKDF_ALGORITHM, nullptr, 0) != 0)
        return nullptr;

    if (BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0,
        const_cast<PUCHAR>(ikm), input_len, 0) != 0) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return nullptr;
    }

    LPCWSTR hashAlg = BCRYPT_SHA256_ALGORITHM;
    if (BCryptSetProperty(hKey, BCRYPT_HKDF_HASH_ALGORITHM,
        reinterpret_cast<PUCHAR>(const_cast<LPWSTR>(hashAlg)),
        static_cast<ULONG>((wcslen(hashAlg) + 1) * sizeof(WCHAR)), 0) != 0) {
        BCryptDestroyKey(hKey);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return {};
    }

    if (BCryptSetProperty(hKey, BCRYPT_HKDF_SALT_AND_FINALIZE, nullptr, 0, 0) != 0) {
        BCryptDestroyKey(hKey);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return nullptr;
    }

    BCryptBufferDesc params{};
    params.ulVersion = BCRYPTBUFFER_VERSION;
    params.cBuffers = 0;
    params.pBuffers = nullptr;

    ULONG resultLen = 0;
    NTSTATUS status = BCryptKeyDerivation(hKey, &params, derived_key, output_len, &resultLen, 0);

    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);

    if (status != 0 || resultLen != output_len)
        return nullptr;

    return derived_key;
}

template<uint32_t size, const elliptic_curve<size>& ec, const elliptic_point<size, ec>& base,
class Symm>
class ECDHE {
public:
	using point = elliptic_point<size, ec>;
	using cipher = std::pair<point, std::string>;
private:
	number<size> d;
	point Q;
	Symm symm;
public:
	ECDHE(): Q(point::infinite()) {
        random_reset(d);
        Q = base * d;
    }
	point get_data() const {
		return Q;
	}
	cipher encrypt(std::string msg, const point& _Q) const {
		number<size> r = 0;
		random_reset(r);
        point S = _Q * r, R = base * r;
        typename point::bigtp tmp = (point::bigtp(S.get_x()) 
            * fpowm(S.get_z(), ec.p - 2, ec.brt) % ec.brt);
        uint8_t ikm[size / 8] = {};
        export_bits(tmp, ikm, 8, false);
        const uint8_t* result = HKDF(ikm, size / 8, Symm::len / 8);
        std::string cpr = symm.encrypt(msg, result);
        delete[] result;
		return { R, cpr };
	}
	std::string decrypt(cipher cpr, const point&) const {
        point S = cpr.first * d;
        typename point::bigtp tmp = (point::bigtp(S.get_x()) 
            * fpowm(S.get_z(), ec.p - 2, ec.brt) % ec.brt);
        uint8_t ikm[size / 8] = {};
        export_bits(tmp, ikm, 8, false);
        const uint8_t* result = HKDF(ikm, size / 8, Symm::len / 8);
        std::string msg = symm.decrypt(cpr.second, result);
        delete[] result;
		return msg;
	}
	void new_chat_send(History<cipher>& hist) const {
		// do nothing
	}
	void new_chat_receive(std::queue<cipher> q) const {
		// do nothing
	}
};

#endif // __ECIES__