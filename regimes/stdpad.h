#ifndef __padding__
#define __padding__

#include <string>

inline void padd(std::string& msg, uint32_t bytelen) {
	uint32_t sz = msg.size();
	if (sz % bytelen) {
		msg.resize((sz / bytelen + 1) * bytelen, '\x00');
		msg[sz] = '\x80';
	}
	else {
		msg.resize(sz + bytelen, '\x00');
		msg[sz] = '\x80';
	}
}

#endif // __padding__