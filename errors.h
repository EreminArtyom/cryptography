#ifndef __CUSTOM_ERROR__
#define __CUSTOM_ERROR__

#include <stdexcept>
#include <cstdio>


[[noreturn]] void error(const char* str) {
	printf("Error occured: %s", str);
#ifdef _MSVC_LANG
	_STL_REPORT_ERROR(str);
#else
	throw std::runtime_error(str);
#endif
}

#endif // __CUSTOM_ERROR__