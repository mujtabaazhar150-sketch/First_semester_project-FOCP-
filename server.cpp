// Campus-Verified Carpool & Dynamic Route Matcher (FOCP semester project)
#include "httplib.h"
#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>
using namespace std;
using httplib::Request;
using httplib::Response;
struct User { string roll, name, pass, role; };
struct Route { int id; string driverRoll, driver, phone; vector<string> stops;
string shift; int seats, booked; double cost; };
struct Booking { string roll, name; int routeId; string pickup, drop;
double fare; string status; }; // fare 0 = equal split
struct SectorCoord { string name; double lat, lng; };
// Approximate sector centres
const vector<SectorCoord> SECTORS = {
{"G-13",33.6515,72.9640}, {"G-11",33.6686,72.9986}, {"G-10",33.6769,73.0139},
{"G-9",33.6880,73.0330}, {"G-8",33.6970,73.0480}, {"F-11",33.6844,72.9883},
{"F-10",33.6953,73.0105}, {"F-8",33.7105,73.0370}, {"I-8",33.6680,73.0750},
{"I-10",33.6470,73.0380}, {"NUST",33.6425,72.9903}, {"Blue Area",33.7130,73.0650},
{"Saddar",33.5970,73.0530}, {"Bahria Town",33.5360,73.1270}
};
vector<User> users;
vector<Route> routes;
vector<Booking> bookings;
mutex dataLock; // the server handles requests on several threads
// ---------- String helpers ----------
string lower(string s) {
for (char &c : s) c = (char)tolower((unsigned char)c);
return s;
}
// Trim spaces and remove characters that would break the text files
string clean(const string &s) {
string out;
for (char c : s)
if (c != '|' && c != '
' && c != '\r') out += c;
size_t a = out.find_first_not_of(' '), b = out.find_last_not_of(' ');
return a == string::npos ? "" : out.substr(a, b - a + 1);
}
vector<string> split(const string &s, char d) {
vector<string> parts;
stringstream ss(s);
string item;
while (getline(ss, item, d)) parts.push_back(item);
return parts;
}
string join(const vector<string> &v) {
string s;
for (size_t i = 0; i < v.size(); i++) s += (i ? "," : "") + v[i];
return s;
}
const SectorCoord findSector(const string &name) {
for (const SectorCoord &s : SECTORS)
if (lower(s.name) == lower(name)) return &s;
return nullptr;
}
// ---------- File handling ----------
void loadData() {
string line;
ifstream u("users.txt");
while (getline(u, line)) {
vector<string> f = split(line, '|');
if (f.size() == 4) users.push_back({f[0], f[1], f[2], f[3]});
}
ifstream r("routes.txt");
while (getline(r, line)) {
vector<string> f = split(line, '|');
if (f.size() == 9)
routes.push_back({atoi(f[0].c_str()), f[1], f[2], f[3], split(f[4], ','),
f[5], atoi(f[6].c_str()), atoi(f[7].c_str()), atof(f[8].c_str())});
}
ifstream b("bookings.txt");
while (getline(b, line)) {
vector<string> f = split(line, '|');
if (f.size() == 7)
bookings.push_back({f[0], f[1], atoi(f[2].c_str()), f[3], f[4],
atof(f[5].c_str()), f[6]});
}
}
void saveData() {
ofstream u("users.txt"), r("routes.txt"), b("bookings.txt");
for (auto &x : users)
u << x.roll << '|' << x.name << '|' << x.pass << '|' << x.role << '
';
for (auto &x : routes)
r << x.id << '|' << x.driverRoll << '|' << x.driver << '|' << x.phone << '|'
<< join(x.stops) << '|' << x.shift << '|' << x.seats << '|' << x.booked
<< '|' << x.cost << '
';
for (auto &x : bookings)
b << x.roll << '|' << x.name << '|' << x.routeId << '|' << x.pickup << '|'
<< x.drop << '|' << x.fare << '|' << x.status << '
';
}
// ---------- Business rules ----------
Route findRoute(int id) {
for (Route &r : routes)
if (r.id == id) return &r;
return nullptr;
}
// Student can only have one active (Approved) or pending commitment at a time
bool hasActiveCommitment(const string &roll) {
for (const Booking &b : bookings) {
if (lower(b.roll) == lower(roll) &&
(b.status == "Approved" || b.status == "Pending")) {
return true;
}
}
return false;
}
// Approved custom fares are subtracted, the rest is split over the other seats
double equalShare(const Route &r) {
double remaining = r.cost;
int seatsLeft = r.seats;
for (const Booking &b : bookings)
if (b.routeId == r.id && b.status == "Approved" && b.fare > 0) {
remaining -= b.fare;
seatsLeft--;
}
return seatsLeft > 0 ? max(0.0, remaining) / seatsLeft : 0;
}
// Pickup must come before drop-off (correct direction)
bool matches(const Route &r, const string &pickup, const string &drop) {
int p = -1, d = -1;
for (int i = 0; i < (int)r.stops.size(); i++) {
if (lower(r.stops[i]) == lower(pickup)) p = i;
if (lower(r.stops[i]) == lower(drop)) d = i;
}
if (!pickup.empty() && p < 0) return false;
if (!drop.empty() && d < 0) return false;
return pickup.empty() || drop.empty() || p < d;
}
// ---------- JSON helpers ----------
string q(const string &s) {
string out = """;
for (char c : s) {
if (c == '"' || c == '\') out += '\';
if ((unsigned char)c >= 32) out += c;
}
return out + """;
}
void reply(Response &res, bool ok, const string &msg) {
res.status = ok ? 200 : 400;
res.set_content("{"message":" + q(msg) + "}", "application/json");
}
string param(const Request &req, const char key) {
return clean(req.get_param_value(key));
}
User auth(const Request &req) {
for (User &u : users)
if (lower(u.roll) == lower(param(req, "roll")) && u.pass == param(req, "pass"))
return &u;
return nullptr;
}
// ---------- Request handlers ----------
void registerUser(const Request &req, Response &res) {
lock_guard<mutex> lock(dataLock);
User u = {param(req, "roll"), param(req, "name"), param(req, "pass"), param(req, "role")};
if (u.roll.empty() || u.name.empty() || u.pass.empty() ||
(u.role != "Student" && u.role != "Driver"))
return reply(res, false, "Fill in every field.");
for (User &x : users)
if (lower(x.roll) == lower(u.roll))
return reply(res, false, "That roll number is already registered.");
users.push_back(u);
saveData();
reply(res, true, "Account created. You can log in now.");
}
void login(const Request &req, Response &res) {
lock_guard<mutex> lock(dataLock);
User u = auth(req);
if (!u) return reply(res, false, "Wrong roll number or password.");
res.set_content("{"roll":" + q(u->roll) + ","name":" + q(u->name) +
","role":" + q(u->role) + "}", "application/json");
}
void publish(const Request &req, Response &res) {
lock_guard<mutex> lock(dataLock);
User u = auth(req);
if (!u || u->role != "Driver") return reply(res, false, "Only drivers can publish.");
vector<string> stops;
for (const string &raw : split(param(req, "stops"), ',')) {
const SectorCoord s = findSector(clean(raw));
if (!s) return reply(res, false, "Unknown stop: " + clean(raw));
stops.push_back(s->name);
}
int seats = atoi(param(req, "seats").c_str());
double cost = atof(param(req, "cost").c_str());
if (stops.size() < 2 || seats < 1 || seats > 7 || !(cost > 0))
return reply(res, false, "Need 2+ stops, 1 to 7 seats and a cost above 0.");
int id = routes.empty() ? 1 : routes.back().id + 1;
routes.push_back({id, u->roll, u->name, param(req, "phone"), stops,
param(req, "shift"), seats, 0, cost});
saveData();
reply(res, true, "Route published.");
}
void searchRides(const Request &req, Response &res) {
lock_guard<mutex> lock(dataLock);
ostringstream out;
out << "[";
bool first = true;
for (const Route &r : routes) {
if (!matches(r, param(req, "pickup"), param(req, "drop"))) continue;
out << (first ? "" : ",") << "{"id":" << r.id << ","driver":" << q(r.driver)
<< ","phone":" << q(r.phone) << ","shift":" << q(r.shift)
<< ","seats":" << r.seats << ","booked":" << r.booked
<< ","cost":" << r.cost << ","share":" << equalShare(r) << ","stops":[";
for (size_t i = 0; i < r.stops.size(); i++) {
const SectorCoord s = findSector(r.stops[i]);
out << (i ? "," : "") << "{"name":" << q(r.stops[i]) << ","lat":"
<< (s ? s->lat : 0) << ","lng":" << (s ? s->lng : 0) << "}";
}
out << "]}";
first = false;
}
out << "]";
res.set_content(out.str(), "application/json");
}
void book(const Request &req, Response &res) {
lock_guard<mutex> lock(dataLock);
User u = auth(req);
if (!u || u->role != "Student") return reply(res, false, "Log in as a student to book.");
Route r = findRoute(atoi(param(req, "route").c_str()));
string pickup = param(req, "pickup"), drop = param(req, "drop");
if (!r || pickup.empty() || drop.empty() || !matches(r, pickup, drop))
return reply(res, false, "Choose a pickup that comes before your drop-off.");
if (r->booked >= r->seats) return reply(res, false, "This ride is full.");
if (hasActiveCommitment(u->roll))
return reply(res, false, "You already have an active or pending commitment with a driver.");
double offer = atof(param(req, "offer").c_str());
if (!(offer >= 0 && offer <= r->cost))
return reply(res, false, "Offer must be between 0 and the total cost.");
string status = offer > 0 ? "Pending" : "Approved";
bookings.push_back({u->roll, u->name, r->id, pickup, drop, offer, status});
if (offer == 0) r->booked++;
saveData();
reply(res, true, offer > 0 ? "Offer sent to the driver." : "Seat booked.");
}
void pending(const Request &req, Response &res) {
lock_guard<mutex> lock(dataLock);
User u = auth(req);
if (!u) return reply(res, false, "Log in first.");
ostringstream out;
out << "[";
bool first = true;
for (const Booking &b : bookings) {
Route r = findRoute(b.routeId);
if (!r || r->driverRoll != u->roll || b.status != "Pending") continue;
out << (first ? "" : ",") << "{"route":" << b.routeId << ","roll":" << q(b.roll)
<< ","name":" << q(b.name) << ","pickup":" << q(b.pickup)
<< ","drop":" << q(b.drop) << ","fare":" << b.fare << "}";
first = false;
}
out << "]";
res.set_content(out.str(), "application/json");
}
void decide(const Request &req, Response &res) {
lock_guard<mutex> lock(dataLock);
User u = auth(req);
Route r = findRoute(atoi(param(req, "route").c_str()));
if (!u || !r || r->driverRoll != u->roll) return reply(res, false, "Not your ride.");
bool approve = param(req, "action") == "approve";
for (size_t i = 0; i < bookings.size(); i++) {
Booking &b = bookings[i];
if (b.routeId != r->id || b.roll != param(req, "student") || b.status != "Pending")
continue;
if (approve) {
if (r->booked >= r->seats) return reply(res, false, "No seats left.");
b.status = "Approved";
r->booked++;
} else {
bookings.erase(bookings.begin() + i);
}
saveData();
return reply(res, true, approve ? "Offer approved." : "Offer rejected.");
}
reply(res, false, "Offer not found.");
}
int main() {
loadData();
httplib::Server server;
if (!server.set_mount_point("/", "./public")) {
cout << "Run this from the folder that contains 'public'.
";
return 1;
}
server.Post("/register", registerUser);
server.Post("/login", login);
server.Post("/publish", publish);
server.Get("/search", searchRides);
server.Post("/book", book);
server.Post("/pending", pending);
server.Post("/decide", decide);
cout << "Open http://localhost:8080 in your browser
";
if (!server.listen("localhost", 8080)) cout << "Port 8080 is busy.
";
}
\\ its my first semester project 