#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

using namespace std;

#define PORT 5555

const unsigned char SHARED_KEY[] = "0123456789abcdef0123456789abcdef";
const int KEY_SIZE = 32;
const int IV_SIZE = 16;

bool sendAll(int s, const void *buf, int len)
{
    const char *p = (const char *)buf;
    while (len > 0)
    {
        int n = send(s, p, len, 0);
        if (n <= 0)
            return false;
        p += n;
        len -= n;
    }
    return true;
}

bool recvAll(int s, void *buf, int len)
{
    char *p = (char *)buf;
    while (len > 0)
    {
        int n = recv(s, p, len, 0);
        if (n <= 0)
            return false;
        p += n;
        len -= n;
    }
    return true;
}

vector<unsigned char> aesEncrypt(const string &text, unsigned char iv[IV_SIZE])
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    vector<unsigned char> out(text.size() + EVP_MAX_BLOCK_LENGTH);
    int len = 0, total = 0;

    if (!ctx)
        return {};
    if (RAND_bytes(iv, IV_SIZE) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        return {};
    }
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, SHARED_KEY, iv) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        return {};
    }
    if (EVP_EncryptUpdate(ctx, out.data(), &len, (unsigned char *)text.c_str(), text.size()) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        return {};
    }
    total = len;
    if (EVP_EncryptFinal_ex(ctx, out.data() + total, &len) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        return {};
    }
    total += len;
    EVP_CIPHER_CTX_free(ctx);
    out.resize(total);
    return out;
}

string aesDecrypt(const vector<unsigned char> &text, const unsigned char iv[IV_SIZE])
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    vector<unsigned char> out(text.size() + EVP_MAX_BLOCK_LENGTH);
    int len = 0, total = 0;

    if (!ctx)
        return "";
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, SHARED_KEY, iv) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        return "";
    }
    if (EVP_DecryptUpdate(ctx, out.data(), &len, text.data(), text.size()) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        return "";
    }
    total = len;
    if (EVP_DecryptFinal_ex(ctx, out.data() + total, &len) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        return "";
    }
    total += len;
    EVP_CIPHER_CTX_free(ctx);
    return string((char *)out.data(), total);
}

bool sendEncrypted(int s, const string &msg)
{
    unsigned char iv[IV_SIZE] = {0};
    vector<unsigned char> data = aesEncrypt(msg, iv);
    if (data.empty())
        return false;

    uint32_t sizeNet = htonl((uint32_t)data.size());
    return sendAll(s, &sizeNet, sizeof(sizeNet)) && sendAll(s, iv, IV_SIZE) && sendAll(s, data.data(), data.size());
}

bool recvEncrypted(int s, string &msg)
{
    uint32_t sizeNet = 0;
    unsigned char iv[IV_SIZE] = {0};

    if (!recvAll(s, &sizeNet, sizeof(sizeNet)))
        return false;
    uint32_t size = ntohl(sizeNet);
    if (!recvAll(s, iv, IV_SIZE))
        return false;

    vector<unsigned char> data(size);
    if (!recvAll(s, data.data(), data.size()))
        return false;
    msg = aesDecrypt(data, iv);
    return true;
}

int main()
{
    string serverIp = "127.0.0.1";
    string username, password, command, text;

    cout << "Username: ";
    getline(cin, username);
    cout << "Password: ";
    getline(cin, password);
    cout << "Command (READ / WRITE / MODIFY): ";
    getline(cin, command);

    if (command == "WRITE" || command == "MODIFY")
    {
        cout << "Enter text: ";
        getline(cin, text);
    }

    string request = username + "|" + password + "|" + command + "|" + text;

    int clientSocket = socket(AF_INET, SOCK_STREAM, 0);
    if (clientSocket < 0)
    {
        cerr << "socket creation failed\n";
        return 1;
    }

    sockaddr_in serverAddr;
    memset(&serverAddr, 0, sizeof(serverAddr));
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(PORT);

    if (inet_pton(AF_INET, serverIp.c_str(), &serverAddr.sin_addr) <= 0)
    {
        cerr << "invalid server address\n";
        close(clientSocket);
        return 1;
    }

    if (connect(clientSocket, (sockaddr *)&serverAddr, sizeof(serverAddr)) < 0)
    {
        cerr << "server not running: " << strerror(errno) << endl;
        close(clientSocket);
        return 1;
    }

    cout << "server connected\n";

    uint32_t keySizeNet = htonl(KEY_SIZE);
    if (!sendAll(clientSocket, &keySizeNet, sizeof(keySizeNet)) || !sendAll(clientSocket, SHARED_KEY, KEY_SIZE))
    {
        cerr << "failed to send auth key\n";
        close(clientSocket);
        return 1;
    }

    if (!sendEncrypted(clientSocket, request))
    {
        cerr << "failed to send encrypted request\n";
        close(clientSocket);
        return 1;
    }

    string response;
    if (!recvEncrypted(clientSocket, response))
    {
        cerr << "failed to receive encrypted response\n";
        close(clientSocket);
        return 1;
    }

    cout << "\nServer response:\n"
         << response << endl;
    close(clientSocket);
    return 0;
}
