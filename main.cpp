#include <iostream>
#include <ctime>
#include "stdcrypt.h"
#include  "decrypt/elliptic_rho.h"
#include "decrypt/bsgs.h"
using namespace std;

typedef long double ld;

struct simple_timer {
	uint64_t tmr;
	simple_timer() {
		tmr = clock();
	}
	void reset() {
		tmr = clock();
	}
	ld get() const {
		return clock() - tmr;
	}
	ld measure() {
		ld t = get();
		reset();
		return t;
	}
};

const elliptic_curve<8> secp8k1 = {
number<8>("163"),
0,
7
};
const elliptic_point<8, secp8k1> P8(number<8>("5"),
	number<8>("28"));
const elliptic_point<8, secp8k1> Q8(number<8>("97"),
	number<8>("80"));
const number<9> ord8("139");

const elliptic_curve<12> secp12k1 = {
number<12>("2089"),
0,
7
};
const elliptic_point<12, secp12k1> P12(number<12>("1984"),
	number<12>("1030"));
const elliptic_point<12, secp12k1> Q12(number<12>("1342"),
	number<12>("377"));
const number<13> ord12("2143");

const elliptic_curve<16> secp16k1 = {
number<16>("32803"),
0,
7
};
const elliptic_point<16, secp16k1> P16(number<16>("24739"),
	number<16>("8606"));
const elliptic_point<16, secp16k1> Q16(number<16>("28040"),
	number<16>("5785"));
const number<17> ord16("32497");

const elliptic_curve<24> secp24k1 = {
number<24>("16777213"),
0,
7
};
const elliptic_point<24, secp24k1> P24(number<24>("7780985"),
	number<24>("4644252"));
const elliptic_point<24, secp24k1> Q24(number<24>("8728635"),
	number<24>("2161017"));
const number<25> ord24("16770451");

const elliptic_curve<32> secp32k1 = {
number<32>("4294966177"),
0,
7
};
const elliptic_point<32, secp32k1> P32(number<32>("504296427"),
	number<32>("1163243990"));
const elliptic_point<32, secp32k1> Q32(number<32>("4009869300"),
	number<32>("1459585444"));
const number<33> ord32("4294835173");

const elliptic_curve<48> secp48k1 = {
number<48>("281474976707983"),
0,
7
};
const elliptic_point<48, secp48k1> P48(number<48>("130424331524183"),
	number<48>("12412496391131"));
const elliptic_point<48, secp48k1> Q48(number<48>("36310810106433"),
	number<48>("93720629148040"));
const number<49> ord48("281474961723409");

const elliptic_curve<64> secp64k1 = {
number<64>("18446744073709546873"),
0,
7
};
const elliptic_point<64, secp64k1> P64(number<64>("9168973385781211750"),
	number<64>("903703816990167761"));
const elliptic_point<64, secp64k1> Q64(number<64>("10996699995126536526"),
	number<64>("5173185663629399043"));
const number<65> ord64("18446744079408176167");

const elliptic_curve<80> secp80k1 = {
number<80>("1208925819614629174697917"),
0,
7
};
const elliptic_point<80, secp80k1> P80(number<80>("61543169022196837275217"),
	number<80>("386959827726179919808039"));
const elliptic_point<80, secp80k1> Q80(number<80>("978818131915581939091294"),
	number<80>("283338018263161920795936"));
const number<81> ord80("1208925819612459780337609");

const elliptic_curve<96> secp96k1 = {
number<96>("79228162514264337593543943091"),
0,
7
};
const elliptic_point<96, secp96k1> P96(number<96>("48936294418432258718824211131"),
	number<96>("30096030796133678503389538004"));
const elliptic_point<96, secp96k1> Q96(number<96>("63429306550761933596115960486"),
	number<96>("13655300326304191124600882477"));
const number<97> ord96("79228162514264890447722092359");

const elliptic_curve<40> secp40k1 = { 1099511624389ll, 0, 7 };
const elliptic_point<40, secp40k1> Q40(1094085883958ll, 322694972088ll);
const elliptic_point<40, secp40k1> P40(930458623805ll, 442450837447ll);
const number<41> ord40 = 1099510121431ll;

const elliptic_curve<20> secp20k1 = { 1048549, 0, 7 };
const elliptic_point<20, secp20k1> Q20(185815, 236507);
const elliptic_point<20, secp20k1> P20(411386, 253585);
const number<21> ord20 = 1050523;


const elliptic_curve<192> secp192k1 = {
	number<192>("6277101735386680763835789423207666416102355444464034510271"),
	0,
	7
};
const elliptic_point<192, secp192k1> G192(
	number<192>("2085868495844844646614893806992518665848678947102354126538"),
	number<192>("2382468881508860660891027295075685331576839467502487287057")
);

const elliptic_curve<144> secp144k1 = {
	number<144>("22300745198530623141535718272648361505978547"),
	0,
	7
};
const elliptic_point<144, secp144k1> G144(
	number<144>("15614642528522113431881844490785220833833357"),
	number<144>("3638976927397721983888962824392989218338499")
);

template<int key> auto base_point = Q12;
template<int key> auto ord = 0;
template<> auto base_point<8> = Q8;
template<> auto ord<8> = ord8;
template<> auto base_point<12> = Q12;
template<> auto ord<12> = ord12;
template<> auto base_point<16> = Q16;
template<> auto ord<16> = ord16;
template<> auto base_point<20> = Q20;
template<> auto ord<20> = ord20;
template<> auto base_point<24> = Q24;
template<> auto ord<24> = ord24;
template<> auto base_point<32> = Q32;
template<> auto ord<32> = ord32;
template<> auto base_point<40> = Q40;
template<> auto ord<40> = ord40;
template<> auto base_point<48> = Q48;
template<> auto ord<48> = ord48;
template<> auto base_point<64> = Q64;
template<> auto ord<64> = ord64;
template<> auto base_point<80> = Q80;
template<> auto ord<80> = ord80;
template<> auto base_point<96> = Q96;
template<> auto ord<96> = ord96;

template<uint32_t len>
inline void test_bsgs() {
	number<len> n;
	random_reset(n);
	auto P = base_point<len> *n;
	if (base_point<len> *babystep_giantstep(base_point<len>, P, ord<len>) != P)
		error("!!!!!!!!!!!!!!");
}

template<uint32_t len>
inline void test_rho() {
	number<len> n;
	random_reset(n);
	auto P = base_point<len> *n;
	if (base_point<len> * elliptic_rho(base_point<len>, P, ord<len>) != P)
		error("!!!!!!!!!!!!!!");
}

int main(int argc, char* argv[]) {
	ios_base::sync_with_stdio(false);
	cin.tie(nullptr);	

	const int M = 2000;

	simple_timer tmr;
	
	ld sum_rho = 0, sum_bsgs = 0;
	tmr.reset();
	for (int i = 0; i < M; ++i)
		test_bsgs<20>();
	sum_bsgs += tmr.measure();
	//cout << "rho hack time: " << sum_rho / M << "ms\n";
	cout << "hack time: " << sum_bsgs / M << "ms\n";
	
	return 0;
}
