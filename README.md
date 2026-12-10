# C_Cpp_Pwntools 

## Description

Thư viện Pwntools được vibecode lại dành cho ai theo hệ viết exploit bằng C và C++

Ban đầu vốn dĩ mình cũng chẳng định làm cái này đâu. Nhưng rồi mình nhận ra sẽ thật bất lợi cho những bạn nào theo trường phái dị nghị code Python mà không dùng được Pwntools, lại chỉ thích code C. Nên cái này ra đời

Về tính năng thì nó chỉ có một vài hàm gửi nhận, kết nối đơn giản. Không có gì đặc biệt cả và chắc chắn không sánh bằng pwntools về độ tiện lợi. Nhưng với các bạn không thích dùng python, nó sẽ là thứ giúp viết script khai thác nhanh hơn

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/thecommenter297/c_pwntools/main/install.sh | bash
```

## Usage

```cpp
#include <pwntools.h>

int main() {
    context.binary = "./chall";
    context.host = "127.0.0.1";
    context.port = 31337;
    context.pty = true;

    context.gdbscript = R"(
        b *main
    )";

    auto io = start();

    // Mọi thao tác đọc/ghi ở dưới là ví dụ; sửa theo challenge.
    io.sendlineafter("Name: ", "guest");
    io.interactive();
    return 0;
}
```

```shell
# Compile and run exploit 
pwngcc exploit.c
# With GDB
pwngcc exploit.c GDB
# Remote
pwngcc exploit.c REMOTE 
```

### 1. Các trường `context`

| Trường | Kiểu | Ý nghĩa |
| --- | --- | --- |
| `context.binary` | `std::string` | Đường dẫn binary LOCAL/GDB, bắt buộc trong hai chế độ này. |
| `context.host` | `std::string` | Host mặc định khi REMOTE. |
| `context.port` | `int` | Port mặc định khi REMOTE (1–65535). |
| `context.gdbscript` | `std::string` | Các lệnh GDB chạy lúc debug, mỗi dòng là một tham số `-ex`. |
| `context.pty` | `bool` | LOCAL mặc định `true`: stdout/stderr là PTY, stdin vẫn pipe. |

### 2. Khởi chạy chương trình và kết nối TCP

| API | Chức năng | Ví dụ |
| --- | --- | --- |
| `process("./chall")` | Chạy target LOCAL; PTY mặc định. | `auto io = process("./chall");` |
| `process("./chall", false)` | Chạy target; dùng pipe thay PTY. | `auto io = process("./chall", false);` |
| `process(std::vector<std::string>{...})` | Chạy chương trình kèm argv. | `auto io = process(std::vector<std::string>{"./chall", "arg1"});` |
| `remote("host", 31337)` | Mở TCP tới host:port. | `auto io = remote("127.0.0.1", 31337);` |
| `start()` | Chọn LOCAL/GDB/REMOTE từ cấu hình. | `auto io = start();` |

### 3. Gửi dữ liệu: send, sendline và sendafter

| Hàm | Kết quả |
| --- | --- |
| `io.send("ABC")` | Gửi đúng 3 byte, không thêm newline. |
| `io.send(bytes("\x41\x00\x42", 3))` | Gửi 3 byte gồm byte `0x00`. |
| `io.send(ptr, length)` | Gửi chính xác `length` byte từ con trỏ. |
| `io.sendline("ABC")` | Gửi `ABC\n`; thêm một byte newline. |
| `io.sendline()` | Chỉ gửi `\n`. |
| `io.sendline(payload)` | Giữ nguyên byte trong `payload` rồi nối `\n`. |
| `io.sendafter("Name: ", data)` | Đọc đến delimiter rồi gửi `data`. |
| `io.sendlineafter("Name: ", data)` | Đọc đến delimiter rồi gửi `data` cùng `\n`. |

```cpp
auto io = process("/bin/cat");

io.sendline("hello");
bytes answer = io.recvline();  // "hello\n"

io.send(bytes("\x90\x00\x90", 3));  // gửi 3 byte, không cắt ở \0
io.shutdown_send();                 // child nhận EOF ở stdin
```

## 4. Nhận dữ liệu: recv, recvn, recvuntil, recvline

| Hàm | Ý nghĩa |
| --- | --- |
| `io.recv()` | Nhận tối đa 4096 byte; có thể nhận ít hơn. |
| `io.recv(16)` | Nhận **tối đa** 16 byte, không bảo đảm đủ. |
| `io.recvn(16)` | Chờ **đúng** 16 byte; throw nếu EOF/timeout sớm. |
| `io.recvuntil("Choice: ")` | Đọc đến chuỗi, **bao gồm** delimiter. |
| `io.recvline()` | Tương đương `recvuntil("\n")`. |
| `io.recvuntil("OK", 3000)` | Đợi delimiter tối đa **3 giây** cho toàn lời gọi. |
| `io.settimeout(10000)` | Timeout mặc định 10.000 ms. |

Cách gọi và thao tác với kết quả:

```cpp
bytes line = io.recvline();
bytes menu = io.recvuntil("Choice: ");
bytes leak = io.recvn(8);
std::uint64_t addr = u64(leak);
```

### 5. Chuyển sang chế độ tương tác và đóng kết nối

```cpp
io.interactive();    // chuyển dữ liệu giữa terminal và target
io.shutdown_send();  // đóng chiều gửi, vẫn có thể đọc chiều nhận
io.close();          // đóng hoàn toàn
```

### 6. Packing: p64, p32, u64, u32

Toàn bộ packing sử dụng **little-endian**.

```cpp
bytes a = p64(0x401234);             // 8 byte
bytes b = p32(0x12345678);           // 4 byte
std::uint64_t x = u64(bytes("AB"));  // 0x4241
std::uint32_t y = u32(bytes("\x78\x56\x34\x12", 4)); // 0x12345678
```

`u64` chấp nhận tối đa 8 byte, `u32` tối đa 4 byte. Nếu đưa vào ít byte hơn, các byte còn thiếu được coi là 0 ở phía cao. Nếu dài hơn giới hạn thì throw `std::invalid_argument`.

## 7. Dựng payload: flat, at, at_addr, padding, raw

`flat()` trả về `bytes`. **Số nguyên thông thường mặc định được đóng gói thành `p64()` (8 byte)**. `char` chỉ chiếm 1 byte, còn `bytes`/string là chuỗi byte nối trực tiếp.

```cpp
bytes p1 = flat(0x401234, 0x404000);  // 16 byte
bytes p2 = flat(p32(0x12345678), p64(0x401234)); // 12 byte
bytes p3 = flat('A', 0x401234);       // 1 + 8 byte
```

```cpp
bytes p = flat(at_addr(0x404000, 0x404058, 0x401234));
// address - base = 0x58 = 88, tương đương at(88, 0x401234)
```

Hàm này **không tự ghi vào bộ nhớ target**; nó chỉ tính offset bên trong payload được tạo ra.

`padding(ch, count)` tạo `count` byte lặp lại ký tự `ch`:

```cpp
bytes p = flat(padding('B', 40), p64(0x401234));
```

`raw(ptr, length)` tạo `bytes` từ vùng bộ nhớ C, kể cả NUL:

```cpp
const unsigned char buf[] = {0x90, 0x00, 0x90};
bytes p = raw(buf, sizeof(buf));
```

`flat()` kiểm tra **overlap** giữa các mảnh được chỉ định. Hai mảnh ghi vào cùng vị trí sẽ gây `std::invalid_argument`; offset + length tràn số sẽ gây exception. Sau khi ghi một mảnh `at(...)`, dữ liệu tiếp theo sẽ nối ở cuối mảnh vừa ghi.

**Giới hạn kiến trúc:** `flat()` tự pack số thành 8 byte x86-64; khi cần 32-bit, dùng `p32(...)` tường minh. Thư viện chưa có ngữ cảnh tự thay đổi word size hay endian như Python pwntools.

## 8. GDB / pwndbg / PIE

`pwngcc exploit.c GDB` chạy `gdbserver --once ...` để tạo target dừng trước khi thực thi, sau đó mở một cửa sổ terminal GDB riêng. GDB kết nối bằng `target remote`, thực thi từng lệnh trong `context.gdbscript` rồi tiếp tục (`continue`).

```cpp
context.binary = "./chall";
context.gdbscript = R"(
    set disassembly-flavor intel
    b *main
)";
auto io = start();
```

GDB thuần hỗ trợ các lệnh như `break main`, `b *main+20`, `info registers`, `x/20gx $rsp`, `disassemble main`. Các lệnh thêm bởi pwndbg như `brva` chỉ có khi pwndbg được GDB nạp thành công.

### `brva` với PIE

`brva` (alias `breakrva` trong pwndbg) nhận offset **tương đối với PIE base**, không phải địa chỉ ảo runtime đầy đủ:

```cpp
context.binary = "./chall_pie";
context.gdbscript = R"(
    brva 0x11f9
)";
auto io = start();
```

Chạy `pwngcc exploit.c GDB` sẽ đặt breakpoint đúng RVA sau khi `gdbserver` kết nối. Khi binary bật PIE/ASLR, bạn không cần tự tìm base trong exploit chỉ để đặt breakpoint debug.

**Lưu ý:** `brva` là cú pháp của pwndbg (không phải tính năng riêng của `pwntools.h`), và RVA phải ứng với **binary đã chỉ định**. `b *0x401234` là địa chỉ tuyệt đối; không thay `brva` một cách máy móc khi PIE bật.

### Gọi GDB trực tiếp từ code

```cpp
auto io = gdb.debug("./chall", "b *main");
```

Hoặc attach vào child local đã chạy:

```cpp
auto io = process("./chall");
gdb.attach(io, "b *main");
```

`gdb.attach` có thể bị Linux Yama/`ptrace_scope` ngăn; `gdb.debug` thông qua `gdbserver` thuận tiện hơn nếu cần breakpoint sớm. Không dùng `gdb.attach` trên tube remote.

**Giới hạn gdbscript:** Mỗi dòng không trống được đưa vào một tham số `-ex`; dùng các lệnh GDB đơn dòng là an toàn nhất. Script phức tạp gồm nhiều khối lệnh `define/commands` chưa được parser hỗ trợ như một file script `-x`.

### Cửa sổ terminal cho GDB

```bash
# Tự nhận diện terminal (mặc định)
pwngcc exploit.c GDB

# Chọn một terminal Linux cụ thể
PWNGCC_GDB_TERMINAL=xterm pwngcc exploit.c GDB

# WSL + Windows Terminal
PWNGCC_GDB_TERMINAL=windows-terminal pwngcc exploit.c GDB
```

Các giá trị được launcher nhận: `auto`, `windows-terminal`, `gnome-terminal`, `konsole`, `xfce4-terminal`, `xterm`, `kitty`, `alacritty`, `wezterm`, `foot`.

GDB cần `gdb`, `gdbserver` và giao diện terminal đồ họa. Launcher **không dùng tmux** và không tự vận hành headless.

## 9. Biến môi trường và nâng cao

| Biến | Chức năng |
| --- | --- |
| `PWNGCC_GDB_TERMINAL` | Chọn ứng dụng terminal chạy GDB. |
| `PWNGCC_INCLUDE_DIR` | Ghi đè thư mục tìm `pwntools.h` khi biên dịch. |
| `PWNGCC_MODE` | LOCAL/GDB/REMOTE, được wrapper đặt tự động. |
| `PWNGCC_HOST`, `PWNGCC_PORT` | Override remote host/port, wrapper đặt khi sử dụng CLI tương ứng. |
| `PWNGCC_LAUNCHER` | Đường dẫn launcher dùng bởi cơ chế mở GDB; wrapper tự thiết lập. |
| `PWNGCC_REPO`, `PWNGCC_REF`, `PWNGCC_BASE_URL` | Tuỳ chỉnh nguồn tải trong `install.sh`. |
| `XDG_DATA_HOME` | Thay đổi gốc dữ liệu user chứa `pwngcc/pwntools.h`. |

Thông thường **không cần xuất thủ công** `PWNGCC_MODE` hay `PWNGCC_LAUNCHER`; `pwngcc` xử lý chúng.

## 10. Sự cố thường gặp

| Hiện tượng | Nguyên nhân / hướng kiểm tra |
| --- | --- |
| `pwngcc: command not found` | `~/.local/bin` chưa ở PATH. Kiểm tra install và xuất PATH. |
| `pwntools.h: No such file or directory` | Installer chưa đặt header hoặc sai `PWNGCC_INCLUDE_DIR`. |
| `GDB requires ...`, `Missing gdbserver` | Cài `gdb` / `gdbserver` và dùng launcher đã cài. |
| GDB không mở cửa sổ | Máy thiếu GUI/terminal hỗ trợ, hoặc biến `PWNGCC_GDB_TERMINAL` chọn sai. |
| `Undefined command: "brva"` | GDB chưa nạp pwndbg; lệnh này không có trong GDB thuần. |
| `recv(): timeout` | Prompt chưa flush, delimiter không đúng, target đang chờ input, hoặc server không trả dữ liệu. |
| `sendafter(): EOF before delimiter` | Target đã kết thúc trước khi in đủ delimiter. |
| `flat(): overlapping payload pieces` | Hai mảnh payload đang viết trùng byte; kiểm tra offset. |
| `recvline()` chỉ nhận dòng ngắn hoặc giữ newline | Hàm dừng ở `\n` và **trả kèm** delimiter; đó là hành vi hiện tại. |
| Không thấy dấu `$` sau khai thác | Shell qua pipe có thể không hiện prompt; thử `id` / `whoami`. |
| Gửi payload bị cắt/trục trặc | Kiểm tra byte `\n`, `\x00`, dùng `send()` / `raw()` / `bytes(ptr,len)`. |
| Target cần argv | Dùng `process(std::vector<std::string>{...})` thay vì chỉ `start()`. |

## 11. Những tính năng chưa có

Dự án chưa triển khai đầy đủ API của Python pwntools: `ELF`, `ROP`, `cyclic/cyclic_find`, `asm`, `shellcraft`, `DynELF`, TLS/SSH tube, chế độ C11 thuần hay tự phân tích kiến trúc. Chưa có hỗ trợ native Windows; hiện tập trung Linux/WSL.

`c_pwntools` có thể dùng trong chương trình exploit **user-space** tương tác kernel qua API Linux, nhưng header sử dụng C++ STL và runtime; để đưa vào initramfs tối giản cần toolchain và binary tương ứng. Nó **không phải thư viện lập trình kernel module**.

**Cần lưu ý thêm:** API hiện có gọi `signal(SIGPIPE, SIG_IGN)` trong process/remote/interactive; thao tác này có tác động đến toàn tiến trình exploit. Những chương trình lớn có handler SIGPIPE riêng nên cân nhắc.
