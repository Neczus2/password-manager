# Password Manager (C)

[![Build](https://github.com/Neczus2/password-manager/actions/workflows/build.yml/badge.svg)](https://github.com/Neczus2/password-manager/actions/workflows/build.yml)

An educational command-line password manager written in C. Add, list, search, and delete website credentials, or generate random passwords from the terminal. A master password protects the data, which is encrypted with [libsodium](https://doc.libsodium.org/).

## Project structure

~~~text
password-manager/
|-- .github/
|   +-- workflows/
|       +-- build.yml
|-- .gitignore
|-- README.md
|-- main.c
+-- docs/
    +-- screenshots/
        |-- 1.png
        |-- 2.png
        |-- 3.png
        |-- 4.png
        |-- 5.png
        +-- 6.png
~~~

Compiling creates `password_manager.exe` on Windows or `password_manager` on Linux and macOS. On first run the program creates the encrypted vault `passwords.dat` in the current working directory. Git ignores these generated files.

## Requirements

- A C99 compiler (GCC or Clang)
- libsodium

### Windows (MSYS2)

1. Install [MSYS2](https://www.msys2.org/).
2. Open the **MSYS2 UCRT64** terminal and install GCC and libsodium:

   ~~~bash
   pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-libsodium
   ~~~

3. To build from PowerShell or VS Code too, add `C:\msys64\ucrt64\bin` to `PATH`. The program needs `libsodium-26.dll` from that folder at run time.

### Linux

~~~bash
sudo apt install build-essential libsodium-dev    # Debian / Ubuntu
sudo dnf install gcc libsodium-devel              # Fedora
~~~

### macOS

~~~bash
brew install libsodium
~~~

## Build and run

From the project directory:

**Windows (MSYS2 UCRT64 terminal, or PowerShell with `C:\msys64\ucrt64\bin` in `PATH`)**

~~~bash
gcc -std=c99 -Wall -Wextra -O2 main.c -o password_manager.exe -lsodium
./password_manager.exe
~~~

**Linux**

~~~bash
gcc -std=c99 -Wall -Wextra -O2 main.c -o password_manager -lsodium
./password_manager
~~~

**macOS** (Homebrew installs outside the default search path on Apple Silicon)

~~~bash
gcc -std=c99 -Wall -Wextra -O2 main.c -o password_manager \
    -I"$(brew --prefix)/include" -L"$(brew --prefix)/lib" -lsodium
./password_manager
~~~

## Usage

On first run the program asks you to set a master password and type it twice. On every later run it asks for the master password, then shows the menu.

~~~text
=== PASSWORD MANAGER ===
1. Add account
2. List accounts
3. Search account
4. Generate password
5. Delete account
6. Exit
~~~

The program stores up to 100 accounts with optional usernames or email addresses. Search matches part of a website name and ignores letter case. The generator produces passwords of 8 to 32 characters. Website names and usernames cannot contain `|` because it separates fields in the stored text.

There is no way to recover a forgotten master password. To start over, delete `passwords.dat`; this deletes all stored accounts.

## Screenshots

First run: create the vault and add an account

![Creating the vault and adding an account](docs/screenshots/1.png)

Unlock the vault and list accounts

![Listing accounts](docs/screenshots/2.png)

Search by part of the website name

![Searching accounts](docs/screenshots/3.png)

Generate a random password

![Generating a password](docs/screenshots/4.png)

Delete an account

![Deleting an account](docs/screenshots/5.png)

Wrong master password

![Wrong master password](docs/screenshots/6.png)

## How the data is protected

Accounts are kept as `website|username|password` lines. Before saving, the program encrypts the whole text with libsodium. The vault file has this layout:

~~~text
[salt][nonce][ciphertext]
~~~

- **salt**: 16 random bytes created once with the vault. With the master password it gives the key, derived with `crypto_pwhash` (Argon2id).
- **nonce**: 24 fresh random bytes on every save.
- **ciphertext**: the text encrypted and authenticated with `crypto_secretbox_easy` (XSalsa20-Poly1305). A wrong master password or a modified file fails authentication, and the program exits.

The password generator uses `randombytes_uniform`, a cryptographically secure random source. The key and decrypted data are wiped from memory with `sodium_memzero` before the program exits.

## Limitations

This is a learning project, not a replacement for an audited password manager.

- The master password is visible while you type it.
- Saving rewrites `passwords.dat` in place. If the program is interrupted while it writes, the vault can be damaged; keep a backup copy.
- Listing and searching print passwords in plain text on the screen.
