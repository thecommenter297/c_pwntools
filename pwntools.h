#ifndef PWNTOOLS_CPP_H
#define PWNTOOLS_CPP_H

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace pwn {

inline std::runtime_error system_error(const char *what) {
    return std::runtime_error(
        std::string(what) + ": " + std::strerror(errno)
    );
}

inline std::string p64(std::uint64_t value) {
    std::string out(8, '\0');
    for (int i = 0; i < 8; ++i)
        out[static_cast<std::size_t>(i)] =
            static_cast<char>(value >> (8 * i));
    return out;
}

inline std::string p32(std::uint32_t value) {
    std::string out(4, '\0');
    for (int i = 0; i < 4; ++i)
        out[static_cast<std::size_t>(i)] =
            static_cast<char>(value >> (8 * i));
    return out;
}

inline std::uint64_t u64(std::string_view data) {
    if (data.size() > 8)
        throw std::invalid_argument("u64(): maximum 8 bytes");

    std::uint64_t value = 0;
    for (std::size_t i = 0; i < data.size(); ++i)
        value |= static_cast<std::uint64_t>(
            static_cast<unsigned char>(data[i])
        ) << (8 * i);
    return value;
}

inline std::uint32_t u32(std::string_view data) {
    if (data.size() > 4)
        throw std::invalid_argument("u32(): maximum 4 bytes");

    std::uint32_t value = 0;
    for (std::size_t i = 0; i < data.size(); ++i)
        value |= static_cast<std::uint32_t>(
            static_cast<unsigned char>(data[i])
        ) << (8 * i);
    return value;
}

class tube {
public:
    tube() = default;
    tube(const tube &) = delete;
    tube &operator=(const tube &) = delete;

    tube(tube &&other) noexcept {
        swap(other);
    }

    tube &operator=(tube &&other) noexcept {
        if (this != &other) {
            close();
            swap(other);
        }
        return *this;
    }

    ~tube() {
        close();
    }

    void settimeout(int milliseconds) {
        if (milliseconds < -1)
            throw std::invalid_argument(
                "settimeout(): use -1 or >= 0"
            );
        timeout_ms_ = milliseconds;
    }

    pid_t pid() const noexcept {
        return child_;
    }

    bool is_remote() const noexcept {
        return is_remote_;
    }

    // Binary-safe sending
    void send(std::string_view data) {
        send(data.data(), data.size());
    }

    void send(const void *data, std::size_t count) {
        if (write_fd_ < 0)
            throw std::runtime_error(
                "send(): write side is closed"
            );

        if (!data && count)
            throw std::invalid_argument(
                "send(): null data"
            );

        const auto *p =
            static_cast<const unsigned char *>(data);

        while (count) {
            ssize_t n;

            if (is_remote_)
                n = ::send(
                    write_fd_, p, count, MSG_NOSIGNAL
                );
            else
                n = ::write(write_fd_, p, count);

            if (n < 0 && errno == EINTR)
                continue;

            if (n < 0)
                throw system_error("send");

            if (n == 0)
                throw std::runtime_error(
                    "send(): no progress"
                );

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

    // Receive up to max_bytes.
    // Empty result means EOF; timeout throws.
    std::string recv(
        std::size_t max_bytes = 4096,
        int timeout_ms = -2
    ) {
        if (max_bytes == 0)
            return {};

        if (max_bytes > static_cast<std::size_t>(
                std::numeric_limits<ssize_t>::max()
            ))
            throw std::invalid_argument(
                "recv(): size too large"
            );

        deadline dl = make_deadline(timeout_ms);
        wait_readable(dl);

        std::string out(max_bytes, '\0');
        ssize_t n;

        do {
            n = ::read(read_fd_, out.data(), out.size());
        } while (n < 0 && errno == EINTR);

        if (n < 0)
            throw system_error("recv");

        out.resize(static_cast<std::size_t>(n));
        return out;
    }

    // Includes delimiter in result.
    // EOF before delimiter returns partial data.
    std::string recvuntil(
        std::string_view delim,
        int timeout_ms = -2
    ) {
        if (delim.empty())
            throw std::invalid_argument(
                "recvuntil(): empty delimiter"
            );

        deadline dl = make_deadline(timeout_ms);
        std::string out;

        while (true) {
            wait_readable(dl);

            char ch;
            ssize_t n;

            do {
                n = ::read(read_fd_, &ch, 1);
            } while (n < 0 && errno == EINTR);

            if (n < 0)
                throw system_error("recvuntil");

            if (n == 0)
                return out;

            out.push_back(ch);

            if (out.size() >= delim.size() &&
                out.compare(
                    out.size() - delim.size(),
                    delim.size(),
                    delim.data(),
                    delim.size()
                ) == 0)
                return out;
        }
    }

    std::string recvline(int timeout_ms = -2) {
        return recvuntil("\n", timeout_ms);
    }

    std::string recvn(
        std::size_t count,
        int timeout_ms = -2
    ) {
        deadline dl = make_deadline(timeout_ms);
        std::string out;
        out.reserve(count);

        while (out.size() < count) {
            wait_readable(dl);

            char buf[4096];
            const std::size_t want = std::min(
                count - out.size(), sizeof buf
            );

            ssize_t n;

            do {
                n = ::read(read_fd_, buf, want);
            } while (n < 0 && errno == EINTR);

            if (n < 0)
                throw system_error("recvn");

            if (n == 0)
                throw std::runtime_error(
                    "recvn(): EOF before enough bytes"
                );

            out.append(
                buf, static_cast<std::size_t>(n)
            );
        }

        return out;
    }

    void sendafter(
        std::string_view delim,
        std::string_view data,
        int timeout_ms = -2
    ) {
        expect(delim, timeout_ms);
        send(data);
    }

    void sendlineafter(
        std::string_view delim,
        std::string_view data,
        int timeout_ms = -2
    ) {
        expect(delim, timeout_ms);
        sendline(data);
    }

    void sendafter(
        std::string_view delim,
        const void *data,
        std::size_t count,
        int timeout_ms = -2
    ) {
        expect(delim, timeout_ms);
        send(data, count);
    }

    void sendlineafter(
        std::string_view delim,
        const void *data,
        std::size_t count,
        int timeout_ms = -2
    ) {
        expect(delim, timeout_ms);
        sendline(data, count);
    }

    void shutdown_send() noexcept {
        if (write_fd_ >= 0) {
            if (is_remote_)
                (void)::shutdown(write_fd_, SHUT_WR);

            if (write_fd_ != read_fd_)
                (void)::close(write_fd_);

            write_fd_ = -1;
        }
    }

    void interactive() {
        if (read_fd_ < 0)
            throw std::runtime_error(
                "interactive(): read side is closed"
            );

        for (;;) {
            pollfd fds[2]{};
            nfds_t count = 1;

            fds[0] = {
                read_fd_,
                static_cast<short>(POLLIN),
                0
            };

            if (write_fd_ >= 0) {
                fds[1] = {
                    STDIN_FILENO,
                    static_cast<short>(POLLIN),
                    0
                };
                count = 2;
            }

            int ret;

            do {
                ret = ::poll(fds, count, -1);
            } while (ret < 0 && errno == EINTR);

            if (ret < 0)
                throw system_error(
                    "interactive(): poll"
                );

            if (fds[0].revents &
                (POLLIN | POLLHUP | POLLERR)) {
                char buf[4096];
                ssize_t n;

                do {
                    n = ::read(
                        read_fd_, buf, sizeof(buf)
                    );
                } while (n < 0 && errno == EINTR);

                if (n < 0)
                    throw system_error(
                        "interactive(): read"
                    );

                if (n == 0)
                    break;

                write_stdout(
                    buf, static_cast<std::size_t>(n)
                );
            }

            if (count == 2 &&
                (fds[1].revents &
                 (POLLIN | POLLHUP | POLLERR))) {
                char buf[4096];
                ssize_t n;

                do {
                    n = ::read(
                        STDIN_FILENO, buf, sizeof(buf)
                    );
                } while (n < 0 && errno == EINTR);

                if (n < 0)
                    throw system_error(
                        "interactive(): stdin"
                    );

                if (n == 0)
                    shutdown_send();
                else
                    send(
                        buf, static_cast<std::size_t>(n)
                    );
            }
        }
    }

    // Closes FDs and terminates an owned child if alive.
    void close() noexcept {
        if (write_fd_ >= 0 &&
            write_fd_ != read_fd_)
            (void)::close(write_fd_);

        if (read_fd_ >= 0)
            (void)::close(read_fd_);

        write_fd_ = read_fd_ = -1;

        if (child_ > 0) {
            int status;
            pid_t r;

            do {
                r = ::waitpid(
                    child_, &status, WNOHANG
                );
            } while (r < 0 && errno == EINTR);

            if (r == 0) {
                (void)::kill(child_, SIGKILL);

                do {
                    r = ::waitpid(
                        child_, &status, 0
                    );
                } while (r < 0 && errno == EINTR);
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
        : read_fd_(r),
          write_fd_(w),
          child_(p),
          is_remote_(remote) {}

    void expect(std::string_view delim, int timeout_ms) {
        std::string received =
            recvuntil(delim, timeout_ms);

        if (received.size() < delim.size() ||
            received.compare(
                received.size() - delim.size(),
                delim.size(),
                delim.data(),
                delim.size()
            ) != 0)
            throw std::runtime_error(
                "sendafter(): EOF before delimiter"
            );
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
        if (ms == -2)
            ms = timeout_ms_;

        if (ms < -1)
            throw std::invalid_argument(
                "timeout: expected -1 or >=0"
            );

        return {
            ms == -1,
            clock::now() +
                std::chrono::milliseconds(
                    ms < 0 ? 0 : ms
                )
        };
    }

    void wait_readable(const deadline &dl) const {
        if (read_fd_ < 0)
            throw std::runtime_error(
                "recv(): read side is closed"
            );

        for (;;) {
            int ms = -1;

            if (!dl.infinite) {
                const auto remaining =
                    std::chrono::duration_cast<
                        std::chrono::milliseconds
                    >(dl.until - clock::now()).count();

                ms = remaining <= 0 ? 0 :
                    remaining >
                    std::numeric_limits<int>::max()
                    ? std::numeric_limits<int>::max()
                    : static_cast<int>(remaining);
            }

            pollfd f{
                read_fd_,
                static_cast<short>(POLLIN),
                0
            };

            int r = ::poll(&f, 1, ms);

            if (r < 0 && errno == EINTR)
                continue;

            if (r < 0)
                throw system_error("recv(): poll");

            if (r == 0)
                throw std::runtime_error(
                    "recv(): timeout"
                );

            if (f.revents & POLLNVAL)
                throw std::runtime_error(
                    "recv(): invalid descriptor"
                );

            return;
        }
    }

    static void write_stdout(
        const char *p,
        std::size_t len
    ) {
        while (len) {
            ssize_t n =
                ::write(STDOUT_FILENO, p, len);

            if (n < 0 && errno == EINTR)
                continue;

            if (n <= 0)
                throw system_error(
                    "interactive(): stdout"
                );

            p += n;
            len -= static_cast<std::size_t>(n);
        }
    }

    friend tube process(const std::string &path);
    friend tube remote(const std::string &host, int port);
};

inline tube process(const std::string &path) {
    if (path.empty())
        throw std::invalid_argument(
            "process(): empty path"
        );

    int input[2]{-1, -1};
    int output[2]{-1, -1};

    if (::pipe(input) < 0)
        throw system_error(
            "process(): pipe(stdin)"
        );

    if (::pipe(output) < 0) {
        int e = errno;
        ::close(input[0]);
        ::close(input[1]);
        errno = e;
        throw system_error(
            "process(): pipe(stdout)"
        );
    }

    // Convert EPIPE into an exception.
    std::signal(SIGPIPE, SIG_IGN);

    pid_t pid = ::fork();

    if (pid < 0) {
        int e = errno;

        ::close(input[0]);
        ::close(input[1]);
        ::close(output[0]);
        ::close(output[1]);

        errno = e;
        throw system_error("process(): fork");
    }

    if (pid == 0) {
        ::close(input[1]);
        ::close(output[0]);

        if (::dup2(input[0], STDIN_FILENO) < 0 ||
            ::dup2(output[1], STDOUT_FILENO) < 0 ||
            ::dup2(output[1], STDERR_FILENO) < 0)
            _exit(126);

        ::close(input[0]);
        ::close(output[1]);

        // Preserve normal target signal behavior.
        std::signal(SIGPIPE, SIG_DFL);

        ::execlp(
            path.c_str(),
            path.c_str(),
            static_cast<char *>(nullptr)
        );

        _exit(127);
    }

    ::close(input[0]);
    ::close(output[1]);

    return tube(
        output[0], input[1], pid, false
    );
}

inline tube remote(
    const std::string &host,
    int port
) {
    if (host.empty() || port <= 0 || port > 65535)
        throw std::invalid_argument(
            "remote(): invalid host/port"
        );

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    addrinfo *res = nullptr;
    const std::string service =
        std::to_string(port);

    int rc = ::getaddrinfo(
        host.c_str(),
        service.c_str(),
        &hints,
        &res
    );

    if (rc != 0)
        throw std::runtime_error(
            std::string("remote(): ") +
            gai_strerror(rc)
        );

    int fd = -1;
    int last = ECONNREFUSED;

    for (addrinfo *p = res; p; p = p->ai_next) {
        fd = ::socket(
            p->ai_family,
            p->ai_socktype,
            p->ai_protocol
        );

        if (fd < 0) {
            last = errno;
            continue;
        }

        if (::connect(
            fd, p->ai_addr, p->ai_addrlen
        ) == 0)
            break;

        last = errno;
        ::close(fd);
        fd = -1;
    }

    ::freeaddrinfo(res);

    if (fd < 0) {
        errno = last;
        throw system_error(
            "remote(): connect"
        );
    }

    int dupfd = ::dup(fd);

    if (dupfd < 0) {
        int e = errno;
        ::close(fd);
        errno = e;
        throw system_error("remote(): dup");
    }

    return tube(fd, dupfd, -1, true);
}

} // namespace pwn

// Short names for exploit scripts.
using pwn::tube;
using pwn::process;
using pwn::remote;
using pwn::p64;
using pwn::p32;
using pwn::u64;
using pwn::u32;

#endif
