#ifndef __STDCRYPT__
#define __STDCRYPT__

#include "abstract.h"
#include "regimes/RSArgm.h"
#include "regimes/CTR.h"
#include "encrypt/ecies.h"
#include "symmetric/AES.h"

using ecdhe256 = ECDHE<256, __w25519, G25519, CTR<128, AES<256>>>;
using ecdhe448 = ECDHE<448, __w448, G448, CTR<128, AES<256>>>;
using ecdhe384 = ECDHE<384, __p384, G384, CTR<128, AES<256>>>;
using ecdhe521 = ECDHE<521, __p521, G521, CTR<128, AES<256>>>;

using rsa1024 = superRSA_crypt<1024>;
using rsa2048 = superRSA_crypt<2048>;
using rsa3072 = superRSA_crypt<3072>;

#endif // __STDCRYPT__
