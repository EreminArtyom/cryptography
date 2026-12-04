#ifndef __ABSTRACT__
#define __ABSTRACT__

#include <vector>
#include <string>
#include <unordered_set>
#include <unordered_map>
#include <queue>
#include "errors.h"
typedef long long ll;
typedef unsigned long long ull;

template<class _Cipher>
class History { // encrypted chat history, everything is public
	std::queue<_Cipher> read, unread;
public:
	History() {}
	void write(_Cipher info) {
		unread.push(info);
	}
	std::queue<_Cipher> read_all() {
		std::queue<_Cipher> tmp = unread;
		while (!unread.empty()) {
			read.push(unread.front());
			unread.pop();
		}
		return tmp;
	}
	_Cipher read_next() {
		if (unread.empty())error("cannot read next message from empty queue");
		_Cipher ans = unread.front();
		unread.pop();
		read.push(ans);
		return ans;
	}
	const std::queue<_Cipher>& get_read() const {
		return read;
	}
	const std::queue<_Cipher>& get_unread() const {
		return unread;
	}
};

#define systdecl template<class _Message, class _Cipher, class _Protocol>
#define systdef <_Message, _Cipher, _Protocol>

class User;

typedef int id_type;

struct _Id_proto {
	_Id_proto() {}
	int get_data() const {
		return 0;
	}
	std::string encrypt(std::string s, int __unused) const {
		return s;
	}
	std::string decrypt(std::string s, int __unused) const {
		return s;
	}
	void new_chat_send(History<std::string>&) const noexcept {
		
	}
	void new_chat_receive(std::queue<std::string>) const noexcept {

	}
	void print() const {
		std::cout << "[id proto]\n";
	}
};

systdecl
concept proto_con = requires(_Message msg, _Cipher cpr,
	_Protocol p, _Protocol q, History<_Cipher>& hist, std::queue<_Cipher> ans) {
	p.get_data();
	cpr = p.encrypt(msg, q.get_data());
	msg = p.decrypt(cpr, q.get_data());
	p.new_chat_send(hist);
	p.new_chat_receive(ans);
	p = _Protocol();
};

systdecl requires proto_con systdef
class System {
	template<class T> using usrmap = std::unordered_map<id_type, T>;
	class unregistered_user: std::runtime_error {};
private:
	usrmap<_Protocol> proto; // actually stored in user memory
public:
	usrmap<usrmap<History<_Cipher>>> hist; // (encrypted) history is stored on servers, each one can read it
	System() {}
	const _Protocol& get_proto(const User* usr);
	auto get_public_data(id_type _id) {
		if (!proto.contains(_id))
			error("while getting public data");
		return proto[_id].get_data();
	}
	bool reg_user(id_type _id) noexcept {
		if (hist.contains(_id))return false;
		hist[_id] = usrmap<History<_Cipher>>();
		proto.try_emplace(_id);
		return true;
	}
	bool write(id_type from, id_type to, _Cipher cpr) noexcept {
		if (!hist.contains(from))return false;
		if (!hist[from].contains(to))return false;
		hist[from][to].write(cpr);
		return true;
	}
	bool restart_chat(id_type from, id_type to) noexcept {
		if (!hist.contains(from) || !hist.contains(to))return false;
		if (hist[from].contains(to)) { // delete old history
			hist[from].erase(to);
			hist[to].erase(from);
		}
		hist[from][to] = History<_Cipher>();
		hist[to][from] = History<_Cipher>();
		while (true) {
			proto[from].new_chat_send(hist[from][to]);
			if (hist[from][to].get_unread().empty())break;
			proto[to].new_chat_receive(hist[from][to].read_all());
			std::swap(from, to);
		}
		return true;
	}
	std::queue<_Cipher> read(id_type from, id_type to) {
		if (!hist.contains(from) || !hist.contains(to))
			error("failed to read");
		return hist[from][to].read_all();
	}
	_Cipher read_next(id_type from, id_type to) {
		if (!hist.contains(from) || !hist.contains(to))
			error("failed to read");
		return hist[from][to].read_next();
	}
};

class User {
public:
	id_type id;
	static std::unordered_set<int> used_ids;
	User() {
		id = rand();
		while (used_ids.contains(id))id = rand();
		used_ids.insert(id);
	}
	User* operator&() = delete;
	systdecl
		void register_in(System systdef& sys) noexcept {
		sys.reg_user(id);
	}
	systdecl
		void write(User& usr, System systdef& sys, auto msg) const {
		const _Protocol& my = sys.get_proto(this);
		if (!sys.write(id, usr.id, my.encrypt(
			msg, sys.get_public_data(usr.id)
		)))
			error("couldn't send message");
	}
	systdecl
		void restart_chat(User& usr, System systdef& sys) const {
		if (!sys.restart_chat(id, usr.id))
			error("failed to restart chat");
	}
	systdecl
		std::queue<_Message> read(User& usr, System systdef& sys) const {
		std::queue<_Cipher> tmp = sys.read(usr.id, id);
		std::queue<_Message> ans;
		const _Protocol& my = sys.get_proto(this);
		auto _data = sys.get_public_data(usr.id);
		while (!tmp.empty()) {
			ans.push(my.decrypt(tmp.front(), _data));
			tmp.pop();
		}
		return ans;
	}
	systdecl 
		_Message read_next(User & usr, System systdef& sys) const {
		_Cipher tmp = sys.read_next(usr.id, id);
		return sys.get_proto(this).decrypt(tmp, sys.get_public_data(usr.id));
	}
};

std::unordered_set<id_type> User::used_ids = {};

systdecl requires proto_con systdef
const _Protocol& System systdef::get_proto(const User* usr) {
	if (!proto.contains(usr->id))
		error("while getting proto");
	return proto[usr->id];
}

#endif