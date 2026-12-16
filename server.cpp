#define NOMINMAX
#include "httplib.h"
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iostream>
#include <limits>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>
#include <windows.h>
#include <bcrypt.h>

using namespace std;
using httplib::Request;
using httplib::Response;

struct User { string roll, name, salt, passwordHash, role; };
struct Route {
    int id;
    string driverRoll, driver, phone;
    vector<string> stops;
    string shift;
    int seats, booked;
    double cost;
};
struct Booking {
    string roll, name;
    int routeId;
    string pickup, drop;
    double fare;
    string status;
    int seats;
};
struct Session { string roll; time_t expires; };
struct SectorCoord { string name; double lat, lng; };

const vector<SectorCoord> SECTORS = {
    {"G-13",33.6515,72.9640}, {"G-11",33.6686,72.9986}, {"G-10",33.6769,73.0139},
    {"G-9",33.6880,73.0330},  {"G-8",33.6970,73.0480},  {"F-11",33.6844,72.9883},
    {"F-10",33.6953,73.0105}, {"F-8",33.7105,73.0370},  {"I-8",33.6680,73.0750},
    {"I-10",33.6470,73.0380}, {"NUST",33.6425,72.9903}, {"Blue Area",33.7130,73.0650},
    {"Saddar",33.5970,73.0530}, {"Bahria Town",33.5360,73.1270}
};

const ULONG PBKDF2_ITERATIONS = 210000;
const time_t SESSION_LIFETIME = 12 * 60 * 60;
vector<User> users;
vector<Route> routes;
vector<Booking> bookings;
map<string, Session> sessions;
mutex dataLock;

string lower(string s) {
    for (char &c : s) c = (char)tolower((unsigned char)c);
    return s;
}

string trim(const string &s) {
    size_t first = s.find_first_not_of(" \t\r\n");
    if (first == string::npos) return "";
    size_t last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1);
}

bool safeField(const string &s, size_t maxLength) {
    if (s.empty() || s.size() > maxLength) return false;
    return s.find_first_of("|\r\n") == string::npos;
}

bool validName(const string &name) {
    if (name.empty() || name.size() > 60) return false;
    bool previousSpace = true;
    for (unsigned char c : name) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
            previousSpace = false;
        } else if (c == ' ' && !previousSpace) {
            previousSpace = true;
        } else {
            return false;
        }
    }
    return !previousSpace;
}

bool validRoll(const string &roll) {
    if (roll.empty() || roll.size() > 32) return false;
    for (unsigned char c : roll)
        if (!isalnum(c) && c != '-' && c != '_' && c != '.') return false;
    return true;
}

vector<string> split(const string &s, char delimiter) {
    vector<string> parts;
    stringstream stream(s);
    string item;
    while (getline(stream, item, delimiter)) parts.push_back(item);
    return parts;
}

string join(const vector<string> &values) {
    string result;
    for (size_t i = 0; i < values.size(); ++i)
        result += (i ? "," : "") + values[i];
    return result;
}

const SectorCoord *findSector(const string &name) {
    for (const SectorCoord &sector : SECTORS)
        if (lower(sector.name) == lower(name)) return &sector;
    return nullptr;
}

string hexEncode(const vector<UCHAR> &bytes) {
    static const char digits[] = "0123456789abcdef";
    string result;
    result.reserve(bytes.size() * 2);
    for (UCHAR byte : bytes) {
        result += digits[byte >> 4];
        result += digits[byte & 15];
    }
    return result;
}

bool hexDecode(const string &text, vector<UCHAR> &bytes) {
    if (text.empty() || text.size() % 2 != 0) return false;
    bytes.clear();
    for (size_t i = 0; i < text.size(); i += 2) {
        char *end = nullptr;
        string part = text.substr(i, 2);
        unsigned long value = strtoul(part.c_str(), &end, 16);
        if (!end || *end) return false;
        bytes.push_back((UCHAR)value);
    }
    return true;
}

bool randomBytes(vector<UCHAR> &bytes) {
    return !bytes.empty() &&
        BCryptGenRandom(nullptr, bytes.data(), (ULONG)bytes.size(),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

bool derivePasswordKey(const string &password, const vector<UCHAR> &salt,
                       vector<UCHAR> &derived) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr,
                                    BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0)
        return false;
    NTSTATUS status = BCryptDeriveKeyPBKDF2(
        algorithm, (PUCHAR)const_cast<char *>(password.data()), (ULONG)password.size(),
        const_cast<PUCHAR>(salt.data()), (ULONG)salt.size(), PBKDF2_ITERATIONS,
        derived.data(), (ULONG)derived.size(), 0);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    return status == 0;
}

bool hashPassword(const string &password, string &saltHex, string &hashHex) {
    vector<UCHAR> salt(16), hash(32);
    if (!randomBytes(salt)) return false;
    if (!derivePasswordKey(password, salt, hash)) return false;
    saltHex = hexEncode(salt);
    hashHex = hexEncode(hash);
    return true;
}

bool verifyPassword(const string &password, const string &saltHex, const string &hashHex) {
    vector<UCHAR> salt, expected, actual(32);
    if (!hexDecode(saltHex, salt) || !hexDecode(hashHex, expected) || expected.size() != actual.size())
        return false;
    if (!derivePasswordKey(password, salt, actual)) return false;
    UCHAR difference = 0;
    for (size_t i = 0; i < actual.size(); ++i) difference |= actual[i] ^ expected[i];
    return difference == 0;
}

string q(const string &value) {
    string result = "\"";
    for (unsigned char c : value) {
        if (c == '"' || c == '\\') result += '\\';
        if (c >= 32) result += (char)c;
    }
    return result + "\"";
}

void message(Response &res, int status, const string &text) {
    res.status = status;
    res.set_content("{\"message\":" + q(text) + "}", "application/json");
}

string param(const Request &req, const char *key) {
    return trim(req.get_param_value(key));
}

bool parseInt(const string &text, int &value) {
    if (text.empty()) return false;
    char *end = nullptr;
    long parsed = strtol(text.c_str(), &end, 10);
    if (!end || *end || parsed < numeric_limits<int>::min() || parsed > numeric_limits<int>::max())
        return false;
    value = (int)parsed;
    return true;
}

bool parseDouble(const string &text, double &value) {
    if (text.empty()) return false;
    char *end = nullptr;
    value = strtod(text.c_str(), &end);
    return end && *end == '\0' && isfinite(value);
}

string bearerToken(const Request &req) {
    string authorization = req.get_header_value("Authorization");
    const string prefix = "Bearer ";
    if (authorization.compare(0, prefix.size(), prefix) != 0) return "";
    return authorization.substr(prefix.size());
}

User *authenticatedUser(const Request &req) {
    string token = bearerToken(req);
    if (token.empty()) return nullptr;
    map<string, Session>::iterator session = sessions.find(token);
    if (session == sessions.end()) return nullptr;
    if (session->second.expires <= time(nullptr)) {
        sessions.erase(session);
        return nullptr;
    }
    for (User &user : users)
        if (user.roll == session->second.roll) return &user;
    return nullptr;
}

bool createSession(const User &user, string &token) {
    time_t now = time(nullptr);
    for (map<string, Session>::iterator it = sessions.begin(); it != sessions.end();) {
        if (it->second.expires <= now) it = sessions.erase(it);
        else ++it;
    }
    vector<UCHAR> bytes(32);
    if (!randomBytes(bytes)) return false;
    token = hexEncode(bytes);
    sessions[token] = {user.roll, now + SESSION_LIFETIME};
    return true;
}

string userJson(const User &user, const string &token, const string &text) {
    return "{\"message\":" + q(text) + ",\"token\":" + q(token) +
        ",\"roll\":" + q(user.roll) + ",\"name\":" + q(user.name) +
        ",\"role\":" + q(user.role) + "}";
}

bool replaceFile(const string &temporary, const string &destination) {
    return MoveFileExA(temporary.c_str(), destination.c_str(),
                       MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
}

bool saveData() {
    ofstream userFile("users.txt.tmp", ios::trunc);
    ofstream routeFile("routes.txt.tmp", ios::trunc);
    ofstream bookingFile("bookings.txt.tmp", ios::trunc);
    if (!userFile || !routeFile || !bookingFile) return false;
    for (const User &user : users)
        userFile << user.roll << '|' << user.name << '|' << user.salt << '|'
                 << user.passwordHash << '|' << user.role << '\n';
    for (const Route &route : routes)
        routeFile << route.id << '|' << route.driverRoll << '|' << route.driver << '|'
                  << route.phone << '|' << join(route.stops) << '|' << route.shift << '|'
                  << route.seats << '|' << route.booked << '|' << route.cost << '\n';
    for (const Booking &booking : bookings)
        bookingFile << booking.roll << '|' << booking.name << '|' << booking.routeId << '|'
                    << booking.pickup << '|' << booking.drop << '|' << booking.fare << '|'
                    << booking.status << '|' << booking.seats << '\n';
    userFile.flush();
    routeFile.flush();
    bookingFile.flush();
    bool written = userFile.good() && routeFile.good() && bookingFile.good();
    userFile.close();
    routeFile.close();
    bookingFile.close();
    if (!written) return false;
    return replaceFile("users.txt.tmp", "users.txt") &&
           replaceFile("routes.txt.tmp", "routes.txt") &&
           replaceFile("bookings.txt.tmp", "bookings.txt");
}

Route *findRoute(int id) {
    for (Route &route : routes)
        if (route.id == id) return &route;
    return nullptr;
}

int bookedSeats(int routeId) {
    int count = 0;
    for (const Booking &booking : bookings)
        if (booking.routeId == routeId &&
            (booking.status == "Pending" || booking.status == "Approved"))
            count += booking.seats;
    return count;
}

void recountBooked(Route &route) {
    route.booked = bookedSeats(route.id);
}

double equalShare(const Route &route) {
    double remaining = route.cost;
    int seatsLeft = route.seats;
    for (const Booking &booking : bookings)
        if (booking.routeId == route.id && booking.status == "Approved" && booking.fare > 0) {
            remaining -= booking.fare;
            seatsLeft -= booking.seats;
        }
    return seatsLeft > 0 ? max(0.0, remaining) / seatsLeft : 0;
}

bool matches(const Route &route, const string &pickup, const string &drop) {
    int pickupIndex = -1, dropIndex = -1;
    for (int i = 0; i < (int)route.stops.size(); ++i) {
        if (lower(route.stops[i]) == lower(pickup)) pickupIndex = i;
        if (lower(route.stops[i]) == lower(drop)) dropIndex = i;
    }
    if (!pickup.empty() && pickupIndex < 0) return false;
    if (!drop.empty() && dropIndex < 0) return false;
    return pickup.empty() || drop.empty() || pickupIndex < dropIndex;
}

void loadData() {
    bool migrated = false;
    string line;
    ifstream userFile("users.txt");
    while (getline(userFile, line)) {
        vector<string> fields = split(line, '|');
        if (fields.size() == 5) {
            users.push_back({fields[0], fields[1], fields[2], fields[3], fields[4]});
        } else if (fields.size() == 4) {
            string salt, hash;
            if (!hashPassword(fields[2], salt, hash)) {
                cerr << "Could not securely migrate a stored password; that account was skipped.\n";
                continue;
            }
            users.push_back({fields[0], fields[1], salt, hash, fields[3]});
            migrated = true;
        }
    }
    ifstream routeFile("routes.txt");
    while (getline(routeFile, line)) {
        vector<string> fields = split(line, '|');
        if (fields.size() == 9) {
            int id = 0, seats = 0, booked = 0;
            double cost = 0;
            if (parseInt(fields[0], id) && parseInt(fields[6], seats) &&
                parseInt(fields[7], booked) && parseDouble(fields[8], cost))
                routes.push_back({id, fields[1], fields[2], fields[3], split(fields[4], ','),
                                  fields[5], seats, booked, cost});
        }
    }
    ifstream bookingFile("bookings.txt");
    while (getline(bookingFile, line)) {
        vector<string> fields = split(line, '|');
        if (fields.size() == 7 || fields.size() == 8) {
            int routeId = 0, seats = 1;
            double fare = 0;
            if (parseInt(fields[2], routeId) && parseDouble(fields[5], fare) &&
                (fields.size() == 7 || parseInt(fields[7], seats)) && seats > 0) {
                bookings.push_back({fields[0], fields[1], routeId, fields[3], fields[4],
                                    fare, fields[6], seats});
                if (fields.size() == 7) migrated = true;
            }
        }
    }
    for (Route &route : routes) {
        int previous = route.booked;
        recountBooked(route);
        if (previous != route.booked) migrated = true;
    }
    if (migrated && !saveData())
        cerr << "Could not persist migrated carpool data.\n";
}

void registerUser(const Request &req, Response &res) {
    lock_guard<mutex> lock(dataLock);
    User user;
    user.roll = param(req, "roll");
    user.name = req.get_param_value("name");
    user.role = param(req, "role");
    string password = req.get_param_value("pass");
    if (!validRoll(user.roll))
        return message(res, 400, "Username must be 1-32 letters, numbers, dots, dashes or underscores.");
    if (!validName(user.name))
        return message(res, 400, "Name must contain only letters and single spaces, with no leading or trailing spaces.");
    if (password.size() < 8 || password.size() > 128)
        return message(res, 400, "Password must be between 8 and 128 characters.");
    if (user.role != "Student" && user.role != "Driver")
        return message(res, 400, "Choose Student or Driver as your account type.");
    for (const User &existing : users)
        if (lower(existing.roll) == lower(user.roll))
            return message(res, 409, "That username is already registered.");
    if (!hashPassword(password, user.salt, user.passwordHash))
        return message(res, 500, "Secure password storage is unavailable.");
    users.push_back(user);
    string token;
    if (!createSession(users.back(), token)) {
        users.pop_back();
        return message(res, 500, "Could not create a secure login session.");
    }
    if (!saveData()) {
        sessions.erase(token);
        users.pop_back();
        return message(res, 500, "Could not save your account. Please try again.");
    }
    res.status = 201;
    res.set_content(userJson(user, token, "Account created. You are now logged in."),
                    "application/json");
}

void login(const Request &req, Response &res) {
    lock_guard<mutex> lock(dataLock);
    string roll = param(req, "roll");
    string password = req.get_param_value("pass");
    if (password.empty() || password.size() > 128)
        return message(res, 401, "Username or password is incorrect.");
    for (const User &user : users) {
        if (lower(user.roll) != lower(roll)) continue;
        if (!verifyPassword(password, user.salt, user.passwordHash))
            return message(res, 401, "Username or password is incorrect.");
        string token;
        if (!createSession(user, token))
            return message(res, 500, "Could not create a secure login session.");
        res.set_content(userJson(user, token, "You are logged in."), "application/json");
        return;
    }
    message(res, 401, "Username or password is incorrect.");
}

void currentUser(const Request &req, Response &res) {
    lock_guard<mutex> lock(dataLock);
    User *user = authenticatedUser(req);
    if (!user) return message(res, 401, "Your session has expired. Please log in again.");
    res.set_content("{\"roll\":" + q(user->roll) + ",\"name\":" + q(user->name) +
                    ",\"role\":" + q(user->role) + "}", "application/json");
}

void logout(const Request &req, Response &res) {
    lock_guard<mutex> lock(dataLock);
    string token = bearerToken(req);
    if (!token.empty()) sessions.erase(token);
    message(res, 200, "You have been logged out.");
}

void publish(const Request &req, Response &res) {
    lock_guard<mutex> lock(dataLock);
    User *user = authenticatedUser(req);
    if (!user) return message(res, 401, "Please log in to publish a ride.");
    if (user->role != "Driver") return message(res, 403, "Only driver accounts can publish rides.");
    for (const Route &route : routes)
        if (route.driverRoll == user->roll)
            return message(res, 409, "You already have an active ride. Cancel it before publishing another.");

    vector<string> stops;
    vector<string> rawStops = split(param(req, "stops"), ',');
    for (const string &raw : rawStops) {
        const SectorCoord *sector = findSector(trim(raw));
        if (!sector) return message(res, 400, "Unknown stop: " + trim(raw));
        for (const string &existing : stops)
            if (existing == sector->name)
                return message(res, 400, "A route cannot contain the same stop more than once.");
        stops.push_back(sector->name);
    }
    int seats = 0;
    double cost = 0;
    string shift = param(req, "shift");
    string phone = param(req, "phone");
    if (stops.size() < 2) return message(res, 400, "Add at least two valid route stops.");
    if (!parseInt(param(req, "seats"), seats) || seats < 1 || seats > 7)
        return message(res, 400, "Available seats must be a whole number from 1 to 7.");
    if (!parseDouble(param(req, "cost"), cost) || cost <= 0 || cost > 1000000000)
        return message(res, 400, "Total fuel cost must be a number above 0.");
    if (!safeField(shift, 60)) return message(res, 400, "Enter a ride time (up to 60 characters).");
    if (!phone.empty()) {
        if (phone.size() > 24) return message(res, 400, "Phone number is too long.");
        for (unsigned char c : phone)
            if (!isdigit(c) && c != '+' && c != '-' && c != '(' && c != ')' && c != ' ')
                return message(res, 400, "Phone number contains invalid characters.");
    }
    int id = 1;
    for (const Route &route : routes) id = max(id, route.id + 1);
    routes.push_back({id, user->roll, user->name, phone, stops, shift, seats, 0, cost});
    if (!saveData()) {
        routes.pop_back();
        return message(res, 500, "Could not save the ride. Please try again.");
    }
    message(res, 201, "Ride published.");
}

void searchRides(const Request &req, Response &res) {
    lock_guard<mutex> lock(dataLock);
    if (!authenticatedUser(req))
        return message(res, 401, "Please log in to search for rides.");
    string pickup = param(req, "pickup"), drop = param(req, "drop");
    if ((!pickup.empty() && !findSector(pickup)) || (!drop.empty() && !findSector(drop)))
        return message(res, 400, "Choose pickup and drop-off stops from the valid sector list.");
    ostringstream out;
    out << "[";
    bool first = true;
    for (const Route &route : routes) {
        if (!matches(route, pickup, drop)) continue;
        out << (first ? "" : ",") << "{\"id\":" << route.id << ",\"driver\":" << q(route.driver)
            << ",\"phone\":" << q(route.phone) << ",\"shift\":" << q(route.shift)
            << ",\"seats\":" << route.seats << ",\"booked\":" << route.booked
            << ",\"cost\":" << route.cost << ",\"share\":" << equalShare(route) << ",\"stops\":[";
        for (size_t i = 0; i < route.stops.size(); ++i) {
            const SectorCoord *sector = findSector(route.stops[i]);
            out << (i ? "," : "") << "{\"name\":" << q(route.stops[i]) << ",\"lat\":"
                << (sector ? sector->lat : 0) << ",\"lng\":" << (sector ? sector->lng : 0) << "}";
        }
        out << "]}";
        first = false;
    }
    out << "]";
    res.set_content(out.str(), "application/json");
}

void book(const Request &req, Response &res) {
    lock_guard<mutex> lock(dataLock);
    User *user = authenticatedUser(req);
    if (!user) return message(res, 401, "Please log in before booking a ride.");
    if (user->role != "Student") return message(res, 403, "Only student accounts can book rides.");
    int routeId = 0, requestedSeats = 0;
    if (!parseInt(param(req, "route"), routeId) || !parseInt(param(req, "seats"), requestedSeats) ||
        requestedSeats < 1)
        return message(res, 400, "Choose a positive whole number of seats.");
    Route *route = findRoute(routeId);
    string pickup = param(req, "pickup"), drop = param(req, "drop");
    if (!route || pickup.empty() || drop.empty() || !findSector(pickup) ||
        !findSector(drop) || !matches(*route, pickup, drop))
        return message(res, 400, "Choose valid pickup and drop-off stops in route order.");
    if (requestedSeats > route->seats - route->booked)
        return message(res, 409, "There are not enough seats available for that booking.");
    for (const Booking &booking : bookings)
        if (booking.roll == user->roll &&
            (booking.status == "Pending" || booking.status == "Approved"))
            return message(res, 409, "You already have a pending booking or ride with another driver.");
    double offer = 0;
    string offerText = param(req, "offer");
    if (!offerText.empty() && (!parseDouble(offerText, offer) || offer < 0 || offer > route->cost))
        return message(res, 400, "Your total offer must be between 0 and the ride's total cost.");
    string status = offer > 0 ? "Pending" : "Approved";
    bookings.push_back({user->roll, user->name, route->id, pickup, drop, offer, status, requestedSeats});
    recountBooked(*route);
    if (!saveData()) {
        bookings.pop_back();
        recountBooked(*route);
        return message(res, 500, "Could not save your booking. Please try again.");
    }
    message(res, offer > 0 ? 202 : 201,
            offer > 0 ? "Seat offer sent; the requested seats are reserved while it is pending."
                      : "Seat booking confirmed.");
}

void pending(const Request &req, Response &res) {
    lock_guard<mutex> lock(dataLock);
    User *user = authenticatedUser(req);
    if (!user) return message(res, 401, "Please log in to view offers.");
    if (user->role != "Driver") return message(res, 403, "Only drivers can view ride offers.");
    ostringstream out;
    out << "[";
    bool first = true;
    for (const Booking &booking : bookings) {
        Route *route = findRoute(booking.routeId);
        if (!route || route->driverRoll != user->roll || booking.status != "Pending") continue;
        out << (first ? "" : ",") << "{\"route\":" << booking.routeId << ",\"roll\":"
            << q(booking.roll) << ",\"name\":" << q(booking.name) << ",\"pickup\":"
            << q(booking.pickup) << ",\"drop\":" << q(booking.drop) << ",\"fare\":"
            << booking.fare << ",\"seats\":" << booking.seats << "}";
        first = false;
    }
    out << "]";
    res.set_content(out.str(), "application/json");
}

void myBookings(const Request &req, Response &res) {
    lock_guard<mutex> lock(dataLock);
    User *user = authenticatedUser(req);
    if (!user) return message(res, 401, "Please log in to view your booking.");
    if (user->role != "Student") return message(res, 403, "Only students can view passenger bookings.");
    ostringstream out;
    out << "[";
    bool first = true;
    for (const Booking &booking : bookings) {
        if (booking.roll != user->roll ||
            (booking.status != "Pending" && booking.status != "Approved")) continue;
        Route *route = findRoute(booking.routeId);
        if (!route) continue;
        out << (first ? "" : ",") << "{\"route\":" << booking.routeId << ",\"driver\":"
            << q(route->driver) << ",\"pickup\":" << q(booking.pickup) << ",\"drop\":"
            << q(booking.drop) << ",\"status\":" << q(booking.status) << ",\"fare\":"
            << booking.fare << ",\"seats\":" << booking.seats << "}";
        first = false;
    }
    out << "]";
    res.set_content(out.str(), "application/json");
}

void cancelBooking(const Request &req, Response &res) {
    lock_guard<mutex> lock(dataLock);
    User *user = authenticatedUser(req);
    if (!user) return message(res, 401, "Please log in to cancel a booking.");
    if (user->role != "Student") return message(res, 403, "Only students can cancel passenger bookings.");
    int routeId = 0;
    if (!parseInt(param(req, "route"), routeId))
        return message(res, 400, "Invalid ride selection.");
    for (size_t i = 0; i < bookings.size(); ++i) {
        if (bookings[i].routeId != routeId || bookings[i].roll != user->roll ||
            (bookings[i].status != "Pending" && bookings[i].status != "Approved")) continue;
        Booking removed = bookings[i];
        Route *route = findRoute(routeId);
        int previousBooked = route ? route->booked : 0;
        bookings.erase(bookings.begin() + i);
        if (route) recountBooked(*route);
        if (!saveData()) {
            bookings.insert(bookings.begin() + i, removed);
            if (route) route->booked = previousBooked;
            return message(res, 500, "Could not cancel your booking. Please try again.");
        }
        return message(res, 200, "Booking cancelled; your seats are available again.");
    }
    message(res, 404, "Your active booking was not found.");
}

void decide(const Request &req, Response &res) {
    lock_guard<mutex> lock(dataLock);
    User *user = authenticatedUser(req);
    if (!user) return message(res, 401, "Please log in to manage ride offers.");
    if (user->role != "Driver") return message(res, 403, "Only drivers can manage ride offers.");
    int routeId = 0;
    if (!parseInt(param(req, "route"), routeId))
        return message(res, 400, "Invalid ride selection.");
    Route *route = findRoute(routeId);
    if (!route || route->driverRoll != user->roll)
        return message(res, 403, "You can only manage offers for your own ride.");
    string action = param(req, "action");
    if (action != "approve" && action != "reject")
        return message(res, 400, "Choose approve or reject.");
    for (size_t i = 0; i < bookings.size(); ++i) {
        Booking &booking = bookings[i];
        if (booking.routeId != route->id || booking.roll != param(req, "student") ||
            booking.status != "Pending") continue;
        Booking previous = booking;
        int previousBooked = route->booked;
        if (action == "approve") {
            booking.status = "Approved";
        } else {
            bookings.erase(bookings.begin() + i);
        }
        recountBooked(*route);
        if (!saveData()) {
            if (action == "approve") bookings[i] = previous;
            else bookings.insert(bookings.begin() + i, previous);
            route->booked = previousBooked;
            return message(res, 500, "Could not save your decision. Please try again.");
        }
        return message(res, 200, action == "approve" ? "Offer approved." : "Offer rejected; seats released.");
    }
    message(res, 404, "Pending offer not found.");
}

void myRoutes(const Request &req, Response &res) {
    lock_guard<mutex> lock(dataLock);
    User *user = authenticatedUser(req);
    if (!user) return message(res, 401, "Please log in to view your ride.");
    if (user->role != "Driver") return message(res, 403, "Only drivers have published rides.");
    ostringstream out;
    out << "[";
    bool first = true;
    for (const Route &route : routes) {
        if (route.driverRoll != user->roll) continue;
        out << (first ? "" : ",") << "{\"id\":" << route.id << ",\"shift\":" << q(route.shift)
            << ",\"seats\":" << route.seats << ",\"booked\":" << route.booked << ",\"stops\":[";
        for (size_t i = 0; i < route.stops.size(); ++i)
            out << (i ? "," : "") << q(route.stops[i]);
        out << "]}";
        first = false;
    }
    out << "]";
    res.set_content(out.str(), "application/json");
}

void cancelRoute(const Request &req, Response &res) {
    lock_guard<mutex> lock(dataLock);
    User *user = authenticatedUser(req);
    if (!user) return message(res, 401, "Please log in to cancel a ride.");
    if (user->role != "Driver") return message(res, 403, "Only drivers can cancel rides.");
    int routeId = 0;
    if (!parseInt(param(req, "route"), routeId))
        return message(res, 400, "Invalid ride selection.");
    for (size_t i = 0; i < routes.size(); ++i) {
        if (routes[i].id != routeId || routes[i].driverRoll != user->roll) continue;
        for (const Booking &booking : bookings)
            if (booking.routeId == routeId && booking.status == "Approved")
                return message(res, 409, "This ride has confirmed passengers and cannot be cancelled.");
        Route removedRoute = routes[i];
        vector<pair<size_t, Booking> > removedBookings;
        for (size_t j = bookings.size(); j > 0; --j) {
            if (bookings[j - 1].routeId == routeId) {
                removedBookings.push_back({j - 1, bookings[j - 1]});
                bookings.erase(bookings.begin() + (j - 1));
            }
        }
        routes.erase(routes.begin() + i);
        if (!saveData()) {
            routes.insert(routes.begin() + i, removedRoute);
            for (vector<pair<size_t, Booking> >::reverse_iterator item = removedBookings.rbegin();
                 item != removedBookings.rend(); ++item)
                bookings.insert(bookings.begin() + item->first, item->second);
            return message(res, 500, "Could not cancel the ride. Please try again.");
        }
        return message(res, 200, "Ride cancelled; pending offers were removed.");
    }
    message(res, 404, "Your active ride was not found.");
}

int main() {
    loadData();
    httplib::Server server;
    if (!server.set_mount_point("/", "./public")) {
        cerr << "Run this from the folder that contains 'public'.\n";
        return 1;
    }
    server.Post("/register", registerUser);
    server.Post("/login", login);
    server.Get("/me", currentUser);
    server.Post("/logout", logout);
    server.Post("/publish", publish);
    server.Get("/my-routes", myRoutes);
    server.Post("/cancel-route", cancelRoute);
    server.Get("/search", searchRides);
    server.Post("/book", book);
    server.Post("/pending", pending);
    server.Get("/my-bookings", myBookings);
    server.Post("/cancel-booking", cancelBooking);
    server.Post("/decide", decide);
    cout << "Open http://localhost:8080 in your browser\n";
    if (!server.listen("localhost", 8080)) cerr << "Could not start the server on port 8080.\n";
}
