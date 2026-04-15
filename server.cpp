#include <arpa/inet.h>
#include <openssl/evp.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace std;

#define PORT 5555
#define BACKLOG 10

const unsigned char SHARED_KEY[] = "0123456789abcdef0123456789abcdef";
const int KEY_SIZE = 32;
const int IV_SIZE = 16;
const char *DATA_FILE = "server_data.txt";

mutex coutMutex, fileMutex;
int clientCounter = 0;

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

vector<unsigned char> aesEncrypt(const string &text, const unsigned char iv[IV_SIZE])
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    vector<unsigned char> out(text.size() + EVP_MAX_BLOCK_LENGTH);
    int len = 0, total = 0;

    if (!ctx)
        return {};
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
    for (int i = 0; i < IV_SIZE; i++)
        iv[i] = i + 1;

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
    if (size == 0)
        return false;
    if (!recvAll(s, iv, IV_SIZE))
        return false;

    vector<unsigned char> data(size);
    if (!recvAll(s, data.data(), data.size()))
        return false;

    msg = aesDecrypt(data, iv);
    return !msg.empty();
}

vector<string> splitData(const string &text)
{
    vector<string> parts(1);
    for (char c : text)
    {
        if (c == '|')
            parts.push_back("");
        else
            parts.back() += c;
    }
    return parts;
}

string getRole(const string &user, const string &pass)
{
    if (user == "admin" && pass == "admin123")
        return "admin";
    if (user == "user" && pass == "user123")
        return "user";
    if (user == "guest" && pass == "guest123")
        return "guest";
    return "";
}

string readFileData()
{
    lock_guard<mutex> lock(fileMutex);
    ifstream file(DATA_FILE);
    if (!file.is_open())
    {
        ofstream createFile(DATA_FILE);
        createFile << "This is the server file.\n";
        createFile.close();
        file.open(DATA_FILE);
    }

    string line, allText;
    while (getline(file, line))
        allText += line + "\n";
    return allText;
}

string saveFileData(const string &text, bool modify)
{
    lock_guard<mutex> lock(fileMutex);
    ofstream file(DATA_FILE, modify ? ios::out : ios::app);
    if (!file.is_open())
        return modify ? "Could not open file for modify." : "Could not open file for writing.";
    file << text << "\n";
    return modify ? "Modify successful." : "Write successful.";
}

string processCommand(const string &role, const string &command, const string &text)
{
    if (command == "READ")
        return "READ RESULT:\n" + readFileData();
    if (command == "WRITE")
        return (role == "user" || role == "admin") ? saveFileData(text, false) : "Access denied. You do not have WRITE permission.";
    if (command == "MODIFY")
        return role == "admin" ? saveFileData(text, true) : "Access denied. You do not have MODIFY permission.";
    return "Unknown command.";
}

void handleClient(int clientSocket, sockaddr_in clientAddr)
{
    int clientId;
    {
        lock_guard<mutex> lock(coutMutex);
        clientId = ++clientCounter;
    }

    char ip[INET_ADDRSTRLEN] = {0};
    inet_ntop(AF_INET, &clientAddr.sin_addr, ip, sizeof(ip));
    {
        lock_guard<mutex> lock(coutMutex);
        cout << "[client " << clientId << "] connected from " << ip << ":" << ntohs(clientAddr.sin_port) << endl;
    }

    uint32_t keySizeNet = 0;
    if (!recvAll(clientSocket, &keySizeNet, sizeof(keySizeNet)))
    {
        close(clientSocket);
        return;
    }
    if (ntohl(keySizeNet) != KEY_SIZE)
    {
        close(clientSocket);
        return;
    }

    unsigned char key[KEY_SIZE];
    if (!recvAll(clientSocket, key, KEY_SIZE))
    {
        close(clientSocket);
        return;
    }
    if (memcmp(key, SHARED_KEY, KEY_SIZE) != 0)
    {
        lock_guard<mutex> lock(coutMutex);
        cout << "[client " << clientId << "] auth key failed" << endl;
        close(clientSocket);
        return;
    }

    string data;
    if (!recvEncrypted(clientSocket, data))
    {
        sendEncrypted(clientSocket, "Decryption failed.");
        close(clientSocket);
        return;
    }

    vector<string> parts = splitData(data);
    while (parts.size() < 4)
        parts.push_back("");

    string username = parts[0], password = parts[1], command = parts[2], text = parts[3];
    string role = getRole(username, password);

    if (role.empty())
    {
        {
            lock_guard<mutex> lock(coutMutex);
            cout << "[client " << clientId << "] login failed for " << username << endl;
        }
        sendEncrypted(clientSocket, "Login failed.");
        close(clientSocket);
        return;
    }

    string result = processCommand(role, command, text);
    {
        lock_guard<mutex> lock(coutMutex);
        cout << "[client " << clientId << "] user: " << username << " role: " << role << " command: " << command << endl;
    }

    sendEncrypted(clientSocket, result);
    close(clientSocket);

    {
        lock_guard<mutex> lock(coutMutex);
        cout << "[client " << clientId << "] disconnected" << endl;
    }
}

int main()
{
    ofstream startFile(DATA_FILE, ios::app);
    startFile.close();

    int serverSocket = socket(AF_INET, SOCK_STREAM, 0);
    if (serverSocket < 0)
    {
        cerr << "socket creation failed\n";
        return 1;
    }

    int opt = 1;
    setsockopt(serverSocket, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in serverAddr;
    memset(&serverAddr, 0, sizeof(serverAddr));
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(PORT);
    serverAddr.sin_addr.s_addr = INADDR_ANY;

    if (bind(serverSocket, (sockaddr *)&serverAddr, sizeof(serverAddr)) < 0)
    {
        cerr << "bind failed: " << strerror(errno) << endl;
        close(serverSocket);
        return 1;
    }

    if (listen(serverSocket, BACKLOG) < 0)
    {
        cerr << "listen failed: " << strerror(errno) << endl;
        close(serverSocket);
        return 1;
    }

    cout << "server listening on port " << PORT << endl;
    cout << "available users:" << endl;
    cout << "admin / admin123" << endl;
    cout << "user / user123" << endl;
    cout << "guest / guest123" << endl;

    while (true)
    {
        sockaddr_in clientAddr;
        socklen_t addrSize = sizeof(clientAddr);
        memset(&clientAddr, 0, sizeof(clientAddr));

        int clientSocket = accept(serverSocket, (sockaddr *)&clientAddr, &addrSize);
        if (clientSocket < 0)
        {
            cerr << "accept failed: " << strerror(errno) << endl;
            continue;
        }

        thread(handleClient, clientSocket, clientAddr).detach();
    }
}
