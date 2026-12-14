#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <sodium.h>

#define MAX_ACCOUNTS 100
#define MAX_STR_LEN 50
#define DATA_FILE "passwords.dat"

/* One line is at most 3 fields of 49 characters, 2 '|' and '\n' = 150 bytes. */
#define TEXT_MAX (MAX_ACCOUNTS * 3 * MAX_STR_LEN)
#define CT_MAX (TEXT_MAX + crypto_secretbox_MACBYTES)

typedef struct {
    char website[MAX_STR_LEN];
    char username[MAX_STR_LEN];
    char password[MAX_STR_LEN];
} Account;

Account accounts[MAX_ACCOUNTS];
int account_count = 0;

/* Vault file layout: [salt][nonce][ciphertext]. */
static unsigned char salt[crypto_pwhash_SALTBYTES];
static unsigned char key[crypto_secretbox_KEYBYTES];
static unsigned char text_buf[TEXT_MAX + 1];
static unsigned char ct_buf[CT_MAX + 1];

/* Reads one full line. Returns 0 on EOF, 1 on success. */
static int read_line(char *buf, int size) {
    if (fgets(buf, size, stdin) == NULL) {
        return 0;
    }

    size_t len = strcspn(buf, "\n");
    if (buf[len] == '\n') {
        buf[len] = '\0';
    } else {
        /* Line was longer than the buffer: discard the rest. */
        int c;
        while ((c = getchar()) != '\n' && c != EOF) { }
    }
    return 1;
}

/* Reads a whole number. Returns 1 on success, 0 on invalid input, -1 on EOF. */
static int read_int(int *out) {
    char line[MAX_STR_LEN];
    char extra;

    if (!read_line(line, MAX_STR_LEN)) {
        return -1;
    }
    return sscanf(line, "%d %c", out, &extra) == 1;
}

/* Case-insensitive substring search (both strings are null-terminated). */
static int contains_ci(const char *haystack, const char *needle) {
    char h[MAX_STR_LEN];
    char n[MAX_STR_LEN];

    strcpy(h, haystack);
    strcpy(n, needle);

    for (int i = 0; h[i] != '\0'; i++) {
        h[i] = (char)tolower((unsigned char)h[i]);
    }
    for (int i = 0; n[i] != '\0'; i++) {
        n[i] = (char)tolower((unsigned char)n[i]);
    }
    return strstr(h, n) != NULL;
}

/* Derives the encryption key from the master password and the salt. */
static int derive_key(const char *master) {
    if (crypto_pwhash(key, sizeof key, master, strlen(master), salt,
                      crypto_pwhash_OPSLIMIT_INTERACTIVE,
                      crypto_pwhash_MEMLIMIT_INTERACTIVE,
                      crypto_pwhash_ALG_DEFAULT) != 0) {
        printf("Not enough memory to derive the key.\n");
        return 0;
    }
    return 1;
}

/* Parses "website|username|password" lines from the decrypted text. */
static void parse_accounts(char *text) {
    char *line = text;

    account_count = 0;
    while (account_count < MAX_ACCOUNTS && *line != '\0') {
        char *end = strchr(line, '\n');
        if (end) *end = '\0';

        Account *acc = &accounts[account_count];
        if (sscanf(line, "%49[^|]|%49[^|]|%49[^\n]",
                   acc->website, acc->username, acc->password) == 3) {
            account_count++;
        }

        if (!end) break;
        line = end + 1;
    }
}

/* Encrypts all accounts and writes [salt][nonce][ciphertext]. Returns 1 on success. */
static int save_accounts(void) {
    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    size_t len = 0;

    for (int i = 0; i < account_count; i++) {
        len += (size_t)snprintf((char *)text_buf + len, sizeof text_buf - len, "%s|%s|%s\n",
                                accounts[i].website,
                                accounts[i].username,
                                accounts[i].password);
    }

    randombytes_buf(nonce, sizeof nonce);
    crypto_secretbox_easy(ct_buf, text_buf, len, nonce, key);
    sodium_memzero(text_buf, sizeof text_buf);

    FILE *file = fopen(DATA_FILE, "wb");
    if (!file) {
        printf("Error opening file for saving!\n");
        return 0;
    }

    size_t ct_len = len + crypto_secretbox_MACBYTES;
    int ok = fwrite(salt, 1, sizeof salt, file) == sizeof salt &&
             fwrite(nonce, 1, sizeof nonce, file) == sizeof nonce &&
             fwrite(ct_buf, 1, ct_len, file) == ct_len;
    if (fclose(file) != 0) ok = 0;

    if (!ok) printf("Error writing the vault file!\n");
    return ok;
}

/* Creates a new vault. Returns 1 on success. */
static int create_vault(void) {
    char master[MAX_STR_LEN];
    char confirm[MAX_STR_LEN];
    int ok = 0;

    printf("No vault found. Creating a new one.\n");
    printf("Set master password: ");
    if (!read_line(master, MAX_STR_LEN) || master[0] == '\0') {
        printf("Master password cannot be empty.\n");
    } else {
        printf("Repeat master password: ");
        if (!read_line(confirm, MAX_STR_LEN) || strcmp(master, confirm) != 0) {
            printf("Passwords do not match.\n");
        } else {
            randombytes_buf(salt, sizeof salt);
            ok = derive_key(master) && save_accounts();
        }
    }

    sodium_memzero(master, sizeof master);
    sodium_memzero(confirm, sizeof confirm);
    if (ok) printf("Vault created.\n\n");
    return ok;
}

/* Opens the vault, or creates one if the file does not exist. Returns 1 on success. */
static int open_vault(void) {
    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    char master[MAX_STR_LEN];

    FILE *file = fopen(DATA_FILE, "rb");
    if (!file) {
        return create_vault();
    }

    int header_ok = fread(salt, 1, sizeof salt, file) == sizeof salt &&
                    fread(nonce, 1, sizeof nonce, file) == sizeof nonce;
    size_t ct_len = header_ok ? fread(ct_buf, 1, sizeof ct_buf, file) : 0;
    fclose(file);

    if (!header_ok || ct_len < crypto_secretbox_MACBYTES || ct_len > CT_MAX) {
        printf("The vault file is damaged.\n");
        return 0;
    }

    printf("Master password: ");
    if (!read_line(master, MAX_STR_LEN)) {
        return 0;
    }

    int ok = derive_key(master);
    sodium_memzero(master, sizeof master);
    if (!ok) return 0;

    /* Returns != 0 on a wrong password or a damaged file. */
    if (crypto_secretbox_open_easy(text_buf, ct_buf, ct_len, nonce, key) != 0) {
        printf("Wrong master password.\n");
        return 0;
    }

    text_buf[ct_len - crypto_secretbox_MACBYTES] = '\0';
    parse_accounts((char *)text_buf);
    sodium_memzero(text_buf, sizeof text_buf);
    printf("Vault unlocked.\n\n");
    return 1;
}

/* Wipes the key and the decrypted accounts from memory. */
static void wipe_secrets(void) {
    sodium_memzero(key, sizeof key);
    sodium_memzero(accounts, sizeof accounts);
}

static void add_account() {
    if (account_count >= MAX_ACCOUNTS) {
        printf("Database is full!\n");
        return;
    }

    Account acc = {0};
    char answer[MAX_STR_LEN];

    printf("Enter website: ");
    if (!read_line(acc.website, MAX_STR_LEN) || acc.website[0] == '\0') {
        printf("Cancelled (empty website).\n\n");
        return;
    }

    if (strchr(acc.website, '|') != NULL) {
        printf("Website cannot contain the '|' character.\n\n");
        return;
    }

    printf("Do you want to add a username/email? (y/n): ");
    if (!read_line(answer, MAX_STR_LEN)) {
        return;
    }

    if (answer[0] == 'y' || answer[0] == 'Y') {
        printf("Enter username/email: ");
        if (!read_line(acc.username, MAX_STR_LEN)) {
            return;
        }
        if (strchr(acc.username, '|') != NULL) {
            printf("Username cannot contain the '|' character.\n\n");
            return;
        }
        if (acc.username[0] == '\0') {
            strcpy(acc.username, "N/A");
        }
    } else {
        strcpy(acc.username, "N/A");
    }

    printf("Enter password: ");
    if (!read_line(acc.password, MAX_STR_LEN) || acc.password[0] == '\0') {
        printf("Cancelled (empty password).\n\n");
        return;
    }

    accounts[account_count++] = acc;
    sodium_memzero(&acc, sizeof acc);
    if (save_accounts()) {
        printf("Account added successfully and saved to file!\n\n");
    }
}

static void list_accounts() {
    if (account_count == 0) {
        printf("No accounts stored yet.\n\n");
        return;
    }

    printf("\n=== SAVED ACCOUNTS ===\n");
    for (int i = 0; i < account_count; i++) {
        printf("%d. Website: %s | Username/Email: %s | Password: %s\n", 
               i + 1, accounts[i].website, accounts[i].username, accounts[i].password);
    }
    printf("\n");
}

static void search_account() {
    if (account_count == 0) {
        printf("No accounts stored yet.\n\n");
        return;
    }

    char query[MAX_STR_LEN];
    printf("Enter website to search: ");
    if (!read_line(query, MAX_STR_LEN) || query[0] == '\0') {
        printf("Search cancelled (empty query).\n\n");
        return;
    }

    int found = 0;
    printf("\n=== SEARCH RESULTS ===\n");
    for (int i = 0; i < account_count; i++) {
        if (contains_ci(accounts[i].website, query)) {
            printf("Website: %s | Username/Email: %s | Password: %s\n", 
                   accounts[i].website, accounts[i].username, accounts[i].password);
            found = 1;
        }
    }

    if (!found) {
        printf("No matching accounts found.\n");
    }
    printf("\n");
}

static void generate_password() {
    int length;
    printf("Enter password length (8-32): ");
    if (read_int(&length) != 1 || length < 8 || length > 32) {
        printf("Invalid length.\n\n");
        return;
    }

    const char charset[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*";
    const uint32_t charset_size = sizeof(charset) - 1;

    char generated[MAX_STR_LEN];
    for (int i = 0; i < length; i++) {
        generated[i] = charset[randombytes_uniform(charset_size)];
    }
    generated[length] = '\0';

    printf("Generated Password: %s\n\n", generated);
    sodium_memzero(generated, sizeof generated);
}

static void delete_account() {
    if (account_count == 0) {
        printf("No accounts stored yet.\n\n");
        return;
    }

    list_accounts();
    int choice;
    printf("Enter account number to delete: ");
    if (read_int(&choice) != 1) {
        printf("Invalid input.\n\n");
        return;
    }

    if (choice < 1 || choice > account_count) {
        printf("Invalid account number.\n\n");
        return;
    }

    for (int i = choice - 1; i < account_count - 1; i++) {
        accounts[i] = accounts[i + 1];
    }
    account_count--;
    sodium_memzero(&accounts[account_count], sizeof(Account));
    if (save_accounts()) {
        printf("Account deleted successfully and changes saved!\n\n");
    }
}

int main(void) {
    if (sodium_init() < 0) {
        printf("Failed to initialize libsodium.\n");
        return 1;
    }
    if (!open_vault()) {
        wipe_secrets();
        return 1;
    }

    int choice;

    do {
        printf("=== PASSWORD MANAGER ===\n");
        printf("1. Add account\n");
        printf("2. List accounts\n");
        printf("3. Search account\n");
        printf("4. Generate password\n");
        printf("5. Delete account\n");
        printf("6. Exit\n");
        printf("Choose an option: ");

        int status = read_int(&choice);
        if (status == -1) {
            break; /* Input closed (Ctrl+D / Ctrl+Z). */
        }
        if (status == 0) {
            printf("Invalid input. Please enter a number.\n\n");
            choice = 0;
            continue;
        }

        switch (choice) {
            case 1:
                add_account();
                break;
            case 2:
                list_accounts();
                break;
            case 3:
                search_account();
                break;
            case 4:
                generate_password();
                break;
            case 5:
                delete_account();
                break;
            case 6:
                printf("Exiting...\n");
                break;
            default:
                printf("Invalid choice. Please try again.\n\n");
        }
    } while (choice != 6);

    wipe_secrets();
    return 0;
}