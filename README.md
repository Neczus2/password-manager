# Password Manager (C)

An educational command-line password manager written in C. Add, list, search, and delete website credentials, or generate example passwords from the terminal.

## Project structure

~~~text
password-manager/
|-- .gitignore
|-- README.md
|-- main.c
+-- docs/
    +-- screenshots/
        |-- 1.png
        |-- 2.png
        |-- 3.png
        |-- 4.png
        +-- 5.png
~~~

Compiling creates `password_manager.exe` on Windows or `password_manager` on Linux and macOS. The program writes `passwords.txt` in the current working directory when an account is added or deleted. Git ignores these generated files.

## Build and run

From the project directory, with GCC installed:

**Windows (PowerShell)**

~~~powershell
gcc -std=c99 -Wall -Wextra -O2 main.c -o password_manager.exe
.\password_manager.exe
~~~

**Linux and macOS**

~~~bash
gcc -std=c99 -Wall -Wextra -O2 main.c -o password_manager
./password_manager
~~~

## Usage

Choose an option from the menu and follow the prompts.

~~~text
=== PASSWORD MANAGER ===
1. Add account
2. List accounts
3. Search account
4. Generate password
5. Delete account
6. Exit
~~~

The program stores up to 100 accounts with optional usernames or email addresses. Search matches part of a website name and ignores letter case. The generator produces passwords of 8 to 32 characters. Website names and usernames cannot contain `|` because it separates fields in the data file.

## Screenshots

![Password Manager screenshot 1](docs/screenshots/1.png)
![Password Manager screenshot 2](docs/screenshots/2.png)
![Password Manager screenshot 3](docs/screenshots/3.png)
![Password Manager screenshot 4](docs/screenshots/4.png)
![Password Manager screenshot 5](docs/screenshots/5.png)

## Storage and security

Use sample credentials only. The program stores credentials in plain text and rewrites the data file directly on save. Password generation uses `rand()`, which is unsuitable for real passwords.
