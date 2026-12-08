#ifndef PWNTOOLS_CPP_H
#define PWNTOOLS_CPP_H

// Small, header-only, Linux C++17 tube API for authorized local/CTF labs.
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <vector>
#include <sstream>
#include <iostream>
#include <fcntl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace pwn {

using bytes = std::string;  // binary-safe payload type

inline std::runtime_error system_error(const char *what) {
    return std::runtime_error(std::string(what) + ": " + std::strerror(errno));
}

inline std::string p64(std::uint64_t value) {
    std::string out(8, '\0');
    for (int i = 0; i < 8; ++i)
        out[static_cast<std::size_t>(i)] = static_cast<char>(value >> (8 * i));
    return out;
}

inline std::string p32(std::uint32_t value) {
    std::string out(4, '\0');
    for (int i = 0; i < 4; ++i)
        out[static_cast<std::size_t>(i)] = static_cast<char>(value >> (8 * i));
    return out;
}

inline std::uint64_t u64(std::string_view data) {
    if (data.size() > 8)
        throw std::invalid_argument("u64(): maximum 8 bytes");
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < data.size(); ++i)
        value |= static_cast<std::uint64_t>(static_cast<unsigned char>(data[i])) << (8*i);
    return value;
}

inline std::uint32_t u32(std::string_view data) {
    if (data.size() > 4)
        throw std::invalid_argument("u32(): maximum 4 bytes");
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < data.size(); ++i)
        value |= static_cast<std::uint32_t>(static_cast<unsigned char>(data[i])) << (8*i);
    return value;
}

// Binary payload helpers: numeric arguments to flat() use 64-bit little-endian.
// p32()/p64() can override that width explicitly.
inline bytes padding(char ch, std::size_t count) {
    return bytes(count, ch);
}

inline bytes raw(const void *data, std::size_t len) {
    if (len && !data)
        throw std::invalid_argument("raw(): null pointer");
    return len ? bytes(static_cast<const char *>(data), len) : bytes{};
}

namespace detail {

inline bytes part(std::string_view text) {
    return bytes(text);
}

inline bytes part(const char *text) {
    if (!text)
        throw std::invalid_argument("flat(): null string");
    return bytes(text);
}

inline bytes part(const bytes &text) {
    return text;
}

inline bytes part(bytes &&text) {
    return std::move(text);
}

// Packing plain integers as qwords is deliberate: this library targets x86-64.
template <typename Int,
          typename = std::enable_if_t<std::is_integral_v<std::decay_t<Int>>>>
inline bytes part(Int value) {
    return p64(static_cast<std::uint64_t>(value));
}

} // namespace detail

struct flat_at {
    std::size_t offset;
    bytes data;
};

// Place a value at a byte offset inside the generated payload.
template <typename T>
inline flat_at at(std::size_t offset, T &&value) {
    return {offset, detail::part(std::forward<T>(value))};
}

// Place a value at an absolute target address, relative to the buffer base.
// For example: at_addr(0x404000, 0x404058, 0x401234) is at(88, 0x401234).
template <typename T>
inline flat_at at_addr(std::uint64_t base,
                       std::uint64_t address,
                       T &&value) {
    if (address < base || address - base >
        static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max()))
        throw std::out_of_range("at_addr(): address is outside buffer range");
    return at(static_cast<std::size_t>(address - base),
              std::forward<T>(value));
}

namespace detail {

class flat_builder {
    bytes buffer_;
    std::vector<unsigned char> written_;
    std::size_t cursor_ = 0;

public:
    void put(std::size_t offset, const bytes &value) {
        if (offset > std::numeric_limits<std::size_t>::max() - value.size())
            throw std::length_error("flat(): offset + length overflow");

        const std::size_t end = offset + value.size();
        if (end > buffer_.size()) {
            buffer_.resize(end, 'A');
            written_.resize(end, 0);
        }

        for (std::size_t i = offset; i < end; ++i)
            if (written_[i])
                throw std::invalid_argument("flat(): overlapping payload pieces");

        for (std::size_t i = 0; i < value.size(); ++i) {
            buffer_[offset + i] = value[i];
            written_[offset + i] = 1;
        }
        cursor_ = end;
    }

    void add(const flat_at &value) {
        put(value.offset, value.data);
    }

    template <typename T,
              typename = std::enable_if_t<!std::is_same_v<std::decay_t<T>, flat_at>>>
    void add(T &&value) {
        put(cursor_, part(std::forward<T>(value)));
    }

    bytes result() && {
        return std::move(buffer_);
    }
};

} // namespace detail

// One payload construction API: supports both sequential pieces and offsets.
// Examples: flat(at(88, 0x401234), 0x405000)
//           flat(at(0, "HEAD"), at(88, p64(0x401234)))
//           flat(padding('B', 32), p64(0x401234))
template <typename... Pieces>
inline bytes flat(Pieces &&...pieces) {
    detail::flat_builder builder;
    (builder.add(std::forward<Pieces>(pieces)), ...);
    return std::move(builder).result();
}

class tube {
public:
    tube() = default;
    tube(const tube &) = delete;
    tube &operator=(const tube &) = delete;

    tube(tube &&other) noexcept { swap(other); }
    tube &operator=(tube &&other) noexcept {
        if (this != &other) { close(); swap(other); }
        return *this;
    }
    ~tube() { close(); }

    void settimeout(int milliseconds) {
        if (milliseconds < -1)
            throw std::invalid_argument("settimeout(): use -1 or >= 0");
        timeout_ms_ = milliseconds;
    }

    pid_t pid() const noexcept { return child_; }
    bool is_remote() const noexcept { return is_remote_; }

    // Binary safe. std::string preserves embedded NUL bytes.
    void send(std::string_view data) { send(data.data(), data.size()); }
    void send(const void *data, std::size_t count) {
        if (write_fd_ < 0)
            throw std::runtime_error("send(): write side is closed");
        if (!data && count)
            throw std::invalid_argument("send(): null data");
        const auto *p = static_cast<const unsigned char *>(data);
        while (count) {
            ssize_t n;
            if (is_remote_)
                n = ::send(write_fd_, p, count, MSG_NOSIGNAL);
            else
                n = ::write(write_fd_, p, count);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) throw system_error("send");
            if (n == 0) throw std::runtime_error("send(): no progress");
            p += n;
            count -= static_cast<std::size_t>(n);
        }
    }

    void sendline(std::string_view data = {}) {
        send(data);
        send("\n", 1);
    }
    void sendline(const void *data, std::size_t count) {
        send(data, count);
        send("\n", 1);
    }

    // recv() returns empty string on EOF; throws on timeout.
    std::string recv(std::size_t max_bytes = 4096, int timeout_ms = -2) {
        if (max_bytes == 0) return {};
        if (max_bytes > static_cast<std::size_t>(std::numeric_limits<ssize_t>::max()))
            throw std::invalid_argument("recv(): size too large");
        deadline dl = make_deadline(timeout_ms);
        wait_readable(dl);
        std::string out(max_bytes, '\0');
        ssize_t n;
        do { n = ::read(read_fd_, out.data(), out.size()); }
        while (n < 0 && errno == EINTR);
        if (n < 0) throw system_error("recv");
        out.resize(static_cast<std::size_t>(n));
        return out;
    }

    // Reads through the delimiter (included), with a TOTAL timeout.
    // EOF before delimiter returns partial bytes; timeout throws.
    std::string recvuntil(std::string_view delim, int timeout_ms = -2) {
        if (delim.empty()) throw std::invalid_argument("recvuntil(): empty delimiter");
        deadline dl = make_deadline(timeout_ms);
        std::string out;
        while (true) {
            wait_readable(dl);
            char ch;
            ssize_t n;
            do { n = ::read(read_fd_, &ch, 1); }
            while (n < 0 && errno == EINTR);
            if (n < 0) throw system_error("recvuntil");
            if (n == 0) return out;
            out.push_back(ch);
            if (out.size() >= delim.size() &&
                out.compare(out.size() - delim.size(), delim.size(),
                            delim.data(), delim.size()) == 0)
                return out;
        }
    }

    std::string recvline(int timeout_ms = -2) {
        return recvuntil("\n", timeout_ms);
    }

    // Read exactly count bytes, or throw when EOF/timeout occurs.
    std::string recvn(std::size_t count, int timeout_ms = -2) {
        deadline dl = make_deadline(timeout_ms);
        std::string out;
        out.reserve(count);
        while (out.size() < count) {
            wait_readable(dl);
            char buf[4096];
            const std::size_t want = std::min(count - out.size(), sizeof buf);
            ssize_t n;
            do { n = ::read(read_fd_, buf, want); }
            while (n < 0 && errno == EINTR);
            if (n < 0) throw system_error("recvn");
            if (n == 0) throw std::runtime_error("recvn(): EOF before enough bytes");
            out.append(buf, static_cast<std::size_t>(n));
        }
        return out;
    }

    void sendafter(std::string_view delim, std::string_view data,
                   int timeout_ms = -2) {
        expect(delim, timeout_ms);
        send(data);
    }
    void sendlineafter(std::string_view delim, std::string_view data,
                       int timeout_ms = -2) {
        expect(delim, timeout_ms);
        sendline(data);
    }
    void sendafter(std::string_view delim, const void *data,
                   std::size_t count, int timeout_ms = -2) {
        expect(delim, timeout_ms);
        send(data, count);
    }
    void sendlineafter(std::string_view delim, const void *data,
                       std::size_t count, int timeout_ms = -2) {
        expect(delim, timeout_ms);
        sendline(data, count);
    }

    // Close the write half only, so the child can see EOF.
    void shutdown_send() noexcept {
        if (write_fd_ >= 0) {
            if (is_remote_) (void)::shutdown(write_fd_, SHUT_WR);
            if (write_fd_ != read_fd_) (void)::close(write_fd_);
            write_fd_ = -1;
        }
    }

    // Transfer bytes between our terminal and target; finish on target EOF.
    void interactive() {
        if (read_fd_ < 0)
            throw std::runtime_error("interactive(): read side is closed");
        for (;;) {
            pollfd fds[2]{};
            nfds_t count = 1;
            fds[0] = {read_fd_, static_cast<short>(POLLIN), 0};
            if (write_fd_ >= 0) {
                fds[1] = {STDIN_FILENO, static_cast<short>(POLLIN), 0};
                count = 2;
            }
            int ret;
            do { ret = ::poll(fds, count, -1); }
            while (ret < 0 && errno == EINTR);
            if (ret < 0) throw system_error("interactive(): poll");

            if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
                char buf[4096];
                ssize_t n;
                do { n = ::read(read_fd_, buf, sizeof(buf)); }
                while (n < 0 && errno == EINTR);
                if (n < 0) throw system_error("interactive(): read");
                if (n == 0) break;
                write_stdout(buf, static_cast<std::size_t>(n));
            }
            if (count == 2 && (fds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
                char buf[4096];
                ssize_t n;
                do { n = ::read(STDIN_FILENO, buf, sizeof(buf)); }
                while (n < 0 && errno == EINTR);
                if (n < 0) throw system_error("interactive(): stdin");
                if (n == 0) shutdown_send();
                else send(buf, static_cast<std::size_t>(n));
            }
        }
    }

    // close() intentionally terminates an owned local child, if still alive.
    void close() noexcept {
        if (write_fd_ >= 0 && write_fd_ != read_fd_) (void)::close(write_fd_);
        if (read_fd_ >= 0) (void)::close(read_fd_);
        write_fd_ = read_fd_ = -1;
        if (child_ > 0) {
            int status;
            pid_t r;
            do { r = ::waitpid(child_, &status, WNOHANG); }
            while (r < 0 && errno == EINTR);
            if (r == 0) {
                (void)::kill(child_, SIGKILL);
                do { r = ::waitpid(child_, &status, 0); }
                while (r < 0 && errno == EINTR);
            }
            child_ = -1;
        }
    }

private:
    using clock = std::chrono::steady_clock;
    struct deadline {
        bool infinite;
        clock::time_point until;
    };

    int read_fd_ = -1;
    int write_fd_ = -1;
    pid_t child_ = -1;
    bool is_remote_ = false;
    int timeout_ms_ = 5000;

    tube(int r, int w, pid_t p, bool remote) noexcept
        : read_fd_(r), write_fd_(w), child_(p), is_remote_(remote) {}

    void expect(std::string_view delim, int timeout_ms) {
        std::string received = recvuntil(delim, timeout_ms);
        if (received.size() < delim.size() ||
            received.compare(received.size() - delim.size(),
                             delim.size(), delim.data(), delim.size()) != 0)
            throw std::runtime_error("sendafter(): EOF before delimiter");
    }

    void swap(tube &other) noexcept {
        using std::swap;
        swap(read_fd_, other.read_fd_);
        swap(write_fd_, other.write_fd_);
        swap(child_, other.child_);
        swap(is_remote_, other.is_remote_);
        swap(timeout_ms_, other.timeout_ms_);
    }

    deadline make_deadline(int ms) const {
        if (ms == -2) ms = timeout_ms_;
        if (ms < -1) throw std::invalid_argument("timeout: expected -1 or >=0");
        return {ms == -1, clock::now() + std::chrono::milliseconds(ms < 0 ? 0 : ms)};
    }

    void wait_readable(const deadline &dl) const {
        if (read_fd_ < 0) throw std::runtime_error("recv(): read side is closed");
        for (;;) {
            int ms = -1;
            if (!dl.infinite) {
                const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                    dl.until - clock::now()).count();
                ms = remaining <= 0 ? 0 :
                    remaining > std::numeric_limits<int>::max() ?
                    std::numeric_limits<int>::max() : static_cast<int>(remaining);
            }
            pollfd f{read_fd_, static_cast<short>(POLLIN), 0};
            int r = ::poll(&f, 1, ms);
            if (r < 0 && errno == EINTR) continue;
            if (r < 0) throw system_error("recv(): poll");
            if (r == 0) throw std::runtime_error("recv(): timeout");
            if (f.revents & POLLNVAL) throw std::runtime_error("recv(): invalid descriptor");
            return;
        }
    }

    static void write_stdout(const char *p, std::size_t len) {
        while (len) {
            ssize_t n = ::write(STDOUT_FILENO, p, len);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) throw system_error("interactive(): stdout");
            p += n;
            len -= static_cast<std::size_t>(n);
        }
    }

    friend tube process(const std::string &path);
    friend tube process(const std::vector<std::string> &args);
    friend tube remote(const std::string &host, int port);
};

// Launch local process, optionally with arguments; stderr is merged into stdout.
inline tube process(const std::vector<std::string> &args) {
    if (args.empty() || args[0].empty())
        throw std::invalid_argument("process(): empty command");
    int input[2]{-1, -1}, output[2]{-1, -1};
    if (::pipe(input) < 0) throw system_error("process(): pipe(stdin)");
    if (::pipe(output) < 0) {
        int e = errno;
        ::close(input[0]); ::close(input[1]);
        errno = e;
        throw system_error("process(): pipe(stdout)");
    }

    std::signal(SIGPIPE, SIG_IGN);
    pid_t pid = ::fork();
    if (pid < 0) {
        int e = errno;
        ::close(input[0]); ::close(input[1]);
        ::close(output[0]); ::close(output[1]);
        errno = e;
        throw system_error("process(): fork");
    }
    if (pid == 0) {
        ::close(input[1]); ::close(output[0]);
        if (::dup2(input[0], STDIN_FILENO) < 0 ||
            ::dup2(output[1], STDOUT_FILENO) < 0 ||
            ::dup2(output[1], STDERR_FILENO) < 0) _exit(126);
        ::close(input[0]); ::close(output[1]);
        std::signal(SIGPIPE, SIG_DFL);
        std::vector<char *> argv;
        for (const auto &arg : args)
            argv.push_back(const_cast<char *>(arg.c_str()));
        argv.push_back(nullptr);
        ::execvp(argv[0], argv.data());
        _exit(127);
    }
    ::close(input[0]); ::close(output[1]);
    return tube(output[0], input[1], pid, false);
}

inline tube process(const std::string &path) {
    return process(std::vector<std::string>{path});
}

inline tube remote(const std::string &host, int port) {
    if (host.empty() || port <= 0 || port > 65535)
        throw std::invalid_argument("remote(): invalid host/port");
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo *res = nullptr;
    const std::string service = std::to_string(port);
    int rc = ::getaddrinfo(host.c_str(), service.c_str(), &hints, &res);
    if (rc != 0)
        throw std::runtime_error(std::string("remote(): ") + gai_strerror(rc));

    int fd = -1;
    int last = ECONNREFUSED;
    for (addrinfo *p = res; p; p = p->ai_next) {
        fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) { last = errno; continue; }
        if (::connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
        last = errno;
        ::close(fd);
        fd = -1;
    }
    ::freeaddrinfo(res);
    if (fd < 0) { errno = last; throw system_error("remote(): connect"); }
    int dupfd = ::dup(fd);
    if (dupfd < 0) {
        int e = errno;
        ::close(fd);
        errno = e;
        throw system_error("remote(): dup");
    }
    return tube(fd, dupfd, -1, true);
}


// ---------- GDB support ----------
// Requires GDB and a supported graphical terminal; gdb.debug() also needs gdbserver.
// gdb.attach() may be blocked by Linux Yama/ptrace_scope. For early
// breakpoints and systems with ptrace restrictions, use gdb.debug().

inline bool executable_in_path(const std::string &name) {
    if (name.find('/') != std::string::npos)
        return ::access(name.c_str(), X_OK) == 0;
    const char *path = std::getenv("PATH");
    if (!path) return false;
    std::string p(path);
    std::size_t start = 0;
    while (start <= p.size()) {
        auto pos = p.find(':', start);
        std::string dir = p.substr(start, pos == std::string::npos
                                           ? pos : pos - start);
        if (dir.empty()) dir = ".";
        if (::access((dir + "/" + name).c_str(), X_OK) == 0)
            return true;
        if (pos == std::string::npos) break;
        start = pos + 1;
    }
    return false;
}

inline void require_gdb_environment(bool need_server) {
    // A separate terminal window is launched by the pwngcc wrapper.
    // Works in WSL or a graphical Linux desktop; no tmux required.
    if (!executable_in_path("gdb"))
        throw std::runtime_error("Missing program: gdb");
    const char *launcher = std::getenv("PWNGCC_LAUNCHER");
    if (!((launcher && *launcher && executable_in_path(launcher)) ||
          executable_in_path("pwngcc")))
        throw std::runtime_error("GDB requires the installed pwngcc launcher");
    if (need_server && !executable_in_path("gdbserver"))
        throw std::runtime_error("Missing gdbserver: sudo apt install gdbserver");
}

// Pick an available loopback TCP port for a local gdbserver. There is a
// small reservation race after close(); gdbserver readiness is checked.
inline unsigned short free_loopback_port() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) throw system_error("GDB: socket");
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
        int e = errno; ::close(fd); errno = e;
        throw system_error("GDB: bind");
    }
    socklen_t len = sizeof(addr);
    if (::getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len) < 0) {
        int e = errno; ::close(fd); errno = e;
        throw system_error("GDB: getsockname");
    }
    ::close(fd);
    return ntohs(addr.sin_port);
}

inline std::string make_gdb_ready_path() {
    char templ[] = "/tmp/pwngcc-gdb-ready-XXXXXX";
    int fd = ::mkstemp(templ);
    if (fd < 0) throw system_error("GDB: mkstemp");
    ::close(fd);
    ::unlink(templ);
    return templ;
}

// GDB runs in a separate graphical terminal, launched by pwngcc.
// The marker is written only after GDB has installed the breakpoints.
inline void launch_gdb(std::vector<std::string> arguments) {
    const std::string marker = make_gdb_ready_path();
    arguments.push_back("-ex");
    arguments.push_back("shell touch " + marker);
    arguments.push_back("-ex");
    arguments.push_back("continue");

    const char *launcher = std::getenv("PWNGCC_LAUNCHER");
    std::vector<std::string> cmd{
        (launcher && *launcher) ? launcher : "pwngcc", "--_gdb-terminal"
    };
    cmd.insert(cmd.end(), arguments.begin(), arguments.end());

    pid_t pid = ::fork();
    if (pid < 0) throw system_error("GDB: launcher fork");
    if (pid == 0) {
        std::vector<char *> args;
        for (auto &s : cmd)
            args.push_back(const_cast<char *>(s.c_str()));
        args.push_back(nullptr);
        ::execvp(args[0], args.data());
        _exit(127);
    }

    bool reaped = false;
    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::seconds(30);
    while (::access(marker.c_str(), F_OK) != 0) {
        if (!reaped) {
            int status = 0;
            pid_t waited = ::waitpid(pid, &status, WNOHANG);
            if (waited == pid) {
                reaped = true;
                if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
                    throw std::runtime_error(
                        "GDB: terminal launcher failed; check its stderr");
            } else if (waited < 0 && errno != EINTR) {
                throw system_error("GDB: launcher waitpid");
            }
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            ::unlink(marker.c_str());
            throw std::runtime_error(
                "GDB: terminal did not reach breakpoint setup; "
                "check PWNGCC_GDB_TERMINAL and the GDB window");
        }
        ::usleep(50000);
    }
    ::unlink(marker.c_str());
    if (!reaped) {
        int status = 0;
        (void)::waitpid(pid, &status, WNOHANG);
    }
}

inline void append_gdb_script(std::vector<std::string> &args,
                              const std::string &script) {
    std::istringstream in(script);
    std::string line;
    while (std::getline(in, line)) {
        if (line.find_first_not_of(" \t\r") == std::string::npos)
            continue;
        args.push_back("-ex");
        args.push_back(line);
    }
}

struct gdb_api {
    void attach(tube &io, const std::string &script = "") const {
        if (io.pid() <= 0 || io.is_remote())
            throw std::invalid_argument("gdb.attach(): expected local process");
        require_gdb_environment(false);
        std::vector<std::string> args{
            "gdb", "-q", "-p", std::to_string(io.pid()),
            "-ex", "set pagination off",
            "-ex", "set disassembly-flavor intel"
        };
        append_gdb_script(args, script);
        launch_gdb(std::move(args));
    }

    // Starts the target paused under gdbserver before main/initial input.
    // GDB's 'target remote' installs breakpoints before 'continue'.
    tube debug(const std::string &path,
               const std::string &script = "") const {
        require_gdb_environment(true);
        if (path.empty())
            throw std::invalid_argument("gdb.debug(): empty path");
        unsigned short port = free_loopback_port();
        std::string addr = "127.0.0.1:" + std::to_string(port);
        tube io = process(std::vector<std::string>{
            "gdbserver", "--once", addr, path
        });
        io.settimeout(8000);
        // Consume only gdbserver's startup status before continuing.
        bool ready = false;
        for (int i = 0; i < 12; ++i) {
            std::string line = io.recvline();
            if (line.find("Listening on port") != std::string::npos) {
                ready = true;
                break;
            }
            if (line.empty()) break;
        }
        if (!ready)
            throw std::runtime_error("gdb.debug(): gdbserver did not start");
        io.settimeout(5000);
        std::vector<std::string> args{
            "gdb", "-q", path,
            "-ex", "set pagination off",
            "-ex", "set disassembly-flavor intel",
            "-ex", "target remote " + addr
        };
        append_gdb_script(args, script);
        launch_gdb(std::move(args));
        return io;
    }
};
inline constexpr gdb_api gdb{};

// Configuration is deliberately separate from start().  One exploit source
// can be run via pwngcc exploit.c [LOCAL|GDB|REMOTE] without editing its body.
struct exploit_context {
    std::string binary;
    std::string host;
    int port = 0;
    std::string gdbscript;
};

// C++17 inline variable: one shared context across translation units.
inline exploit_context context{};

inline int parse_remote_port(const std::string &value) {
    if (value.empty() || !std::all_of(value.begin(), value.end(),
        [](unsigned char c) { return c >= '0' && c <= '9'; }))
        throw std::invalid_argument("REMOTE: invalid port");

    unsigned long long n = 0;
    try {
        n = std::stoull(value);
    } catch (const std::exception &) {
        throw std::invalid_argument("REMOTE: invalid port");
    }
    if (n < 1 || n > 65535)
        throw std::invalid_argument("REMOTE: port must be in 1..65535");
    return static_cast<int>(n);
}

inline tube start() {
    const char *env_mode = std::getenv("PWNGCC_MODE");
    const std::string mode = (env_mode && *env_mode) ? env_mode : "LOCAL";

    if (mode == "LOCAL" || mode == "GDB") {
        if (context.binary.empty())
            throw std::invalid_argument("LOCAL/GDB: set context.binary first");
        return mode == "GDB"
            ? gdb.debug(context.binary, context.gdbscript)
            : process(context.binary);
    }

    if (mode == "REMOTE") {
        const char *env_host = std::getenv("PWNGCC_HOST");
        const char *env_port = std::getenv("PWNGCC_PORT");
        const std::string host = (env_host && *env_host) ? env_host : context.host;
        const int port = (env_port && *env_port)
            ? parse_remote_port(env_port) : context.port;

        if (host.empty() || port < 1 || port > 65535)
            throw std::invalid_argument(
                "REMOTE: set context.host/context.port, or run "
                "pwngcc exploit.c REMOTE <host> <port>");
        return remote(host, port);
    }

    throw std::invalid_argument(
        "Invalid PWNGCC_MODE; use LOCAL, GDB, or REMOTE");
}

}  // namespace pwn

// Optional short aliases, matching typical pwntools scripts.
using pwn::tube;
using pwn::bytes;
using pwn::padding;
using pwn::flat;
using pwn::at;
using pwn::at_addr;
using pwn::raw;
using pwn::process;
using pwn::remote;
using pwn::p64;
using pwn::p32;
using pwn::u64;
using pwn::u32;
using pwn::gdb;
using pwn::start;
using pwn::context;

#endif  // PWNTOOLS_CPP_H
