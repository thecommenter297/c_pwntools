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

```c
#include <pwntools.h>

int main(void) {
    tube io = process("./bof4");

    io.sendline("Hello World");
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
