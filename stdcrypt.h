#ifndef __STDCRYPT__
#define __STDCRYPT__

#include "abstract.h"
#include "regimes/RSArgm.h"
#include "regimes/CTR.h"
#include "encrypt/ecies.h"
#include "symmetric/AES.h"

using test_crypt = ECDHE<256, __w25519, G25519, CTR<128, AES<256>>>;

#endif // __STDCRYPT__