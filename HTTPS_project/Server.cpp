#define _CRT_SECURE_NO_WARNINGS

#include <winsock2.h>
#include <ws2tcpip.h>
#include <string>
#include <fstream>
#include <vector>
#include <windows.h>
#include <shlwapi.h>
#include <sstream>
#include <iostream>
#include <openssl/ssl.h>
#include <openssl/err.h>

#include <openssl/applink.c>  

#pragma comment(lib, "Ws2_32.lib")
#pragma comment(lib, "Shlwapi.lib")

// 链接你指定的 OpenSSL 路径
#pragma comment(lib, "D:\\OpenSSL\\OpenSSL-Win64\\lib\\VC\\x64\\MD\\libssl.lib")
#pragma comment(lib, "D:\\OpenSSL\\OpenSSL-Win64\\lib\\VC\\x64\\MD\\libcrypto.lib")

// --- 新增：专门用于 SSL 的加密发送函数 ---
bool sslSendAll(SSL* ssl, const char* data, int len)
{
    int totalSent = 0;
    while (totalSent < len)
    {
        int sent = SSL_write(ssl, data + totalSent, len - totalSent);
        if (sent <= 0) // SSL_write 返回 <= 0 表示错误或连接断开
        {
            return false;
        }
        totalSent += sent;
    }
    return true;
}

std::string urlDecode(const std::string& encodedString)
{
    if (encodedString.empty()) return "";
    std::vector<char> decodedBuffer(encodedString.length() + 1);
    DWORD decodedLength = (DWORD)decodedBuffer.size();
    HRESULT hr = UrlUnescapeA((char*)encodedString.c_str(), decodedBuffer.data(), &decodedLength, 0);
    if (SUCCEEDED(hr)) return std::string(decodedBuffer.data(), decodedLength);
    return encodedString;
}

std::wstring utf8ToWide(const std::string& utf8String) {
    if (utf8String.empty()) return L"";
    int wideCharLen = MultiByteToWideChar(CP_UTF8, 0, utf8String.c_str(), -1, NULL, 0);
    std::vector<wchar_t> wideCharBuf(wideCharLen);
    MultiByteToWideChar(CP_UTF8, 0, utf8String.c_str(), -1, wideCharBuf.data(), wideCharLen);
    return std::wstring(wideCharBuf.data());
}

SSL_CTX* init_ssl_context() {
    SSL_library_init();
    OpenSSL_add_all_algorithms();
    SSL_load_error_strings();

    const SSL_METHOD* method = TLS_server_method();
    SSL_CTX* ctx = SSL_CTX_new(method);
    if (!ctx) {
        std::cout << "Unable to create SSL context" << std::endl;
        return NULL;
    }

    // 加载证书和私钥 (确保这两个文件在 exe 同级目录)
    if (SSL_CTX_use_certificate_file(ctx, "server.crt", SSL_FILETYPE_PEM) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx, "server.key", SSL_FILETYPE_PEM) <= 0) {
        ERR_print_errors_fp(stdout);
        return NULL;
    }
    return ctx;
}

int main()
{
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    WSADATA wsaData;
    WSAStartup(MAKEWORD(2, 2), &wsaData);

    SSL_CTX* sslCtx = init_ssl_context();
    if (!sslCtx) {
        std::cout << "Failed to initialize SSL context!" << std::endl;
        WSACleanup();
        return 1;
    }

    std::cout << "SSL context initialized successfully." << std::endl;

    SOCKET serverSocket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in serverAddr;
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_addr.s_addr = INADDR_ANY;
    serverAddr.sin_port = htons(8080);

    bind(serverSocket, (SOCKADDR*)&serverAddr, sizeof(serverAddr));
    listen(serverSocket, SOMAXCONN);

    std::cout << "HTTPS Server is listening on port 8080..." << std::endl;

    while (true)
    {
        SOCKET clientSocket = accept(serverSocket, NULL, NULL);
        if (clientSocket == INVALID_SOCKET) continue;

        // --- 核心改动 1：为新连接创建 SSL 对象并进行握手 ---
        SSL* ssl = SSL_new(sslCtx);
        SSL_set_fd(ssl, (int)clientSocket);

        if (SSL_accept(ssl) <= 0) {
            std::cout << "SSL Handshake failed!" << std::endl;
            ERR_print_errors_fp(stdout);
            SSL_free(ssl);
            closesocket(clientSocket);
            continue;
        }

        // --- 核心改动 2：使用 SSL_read 替代 recv ---
        char buffer[4096] = { 0 };
        int bytesReceived = SSL_read(ssl, buffer, sizeof(buffer) - 1);

        if (bytesReceived <= 0) {
            SSL_free(ssl);
            closesocket(clientSocket);
            continue;
        }

        std::cout << "Received Encrypted Request:\n" << buffer << std::endl;

        std::string request(buffer);
        size_t first_space = request.find(' ');
        size_t second_space = request.find(' ', first_space + 1);

        if (first_space == std::string::npos || second_space == std::string::npos) {
            SSL_free(ssl);
            closesocket(clientSocket);
            continue;
        }

        std::string filepath = request.substr(first_space + 1, second_space - first_space - 1);
        if (filepath == "/") filepath = "/index.html";

        std::string decodedFilePath = urlDecode(filepath);
        std::string resourcePath = "../resource" + decodedFilePath;
        std::wstring wideResourcePath = utf8ToWide(resourcePath);

        FILE* file = nullptr;
        if (_wfopen_s(&file, wideResourcePath.c_str(), L"rb") != 0) file = nullptr;

        if (!file) {
            std::cout << "File Not Found: " << resourcePath << std::endl;
            const char* response404 = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
            // --- 核心改动 3：使用 SSL 发送 404 ---
            SSL_write(ssl, response404, (int)strlen(response404));
            SSL_shutdown(ssl);
            SSL_free(ssl);
            closesocket(clientSocket);
            continue;
        }

        // 读取文件内容
        fseek(file, 0, SEEK_END);
        long size = ftell(file);
        fseek(file, 0, SEEK_SET);
        std::vector<char> fileBuffer(size);
        fread(fileBuffer.data(), 1, size, file);
        fclose(file);

        // 确定 Content-Type
        std::string contentType = "application/octet-stream";
        if (filepath.find(".html") != std::string::npos) contentType = "text/html";
        else if (filepath.find(".css") != std::string::npos) contentType = "text/css";
        else if (filepath.find(".js") != std::string::npos) contentType = "application/javascript";
        else if (filepath.find(".png") != std::string::npos) contentType = "image/png";
        else if (filepath.find(".jpg") != std::string::npos) contentType = "image/jpeg";

        // 构建响应头
        std::stringstream ss;
        ss << "HTTP/1.1 200 OK\r\n";
        ss << "Content-Type: " << contentType << "\r\n";
        ss << "Content-Length: " << size << "\r\n";
        ss << "Connection: close\r\n"; // 显式声明关闭连接
        ss << "\r\n";
        std::string header = ss.str();

        // --- 核心改动 4：使用 sslSendAll 发送加密数据 ---
        sslSendAll(ssl, header.c_str(), (int)header.size());
        sslSendAll(ssl, fileBuffer.data(), (int)fileBuffer.size());

        // --- 核心改动 5：清理 SSL 资源 ---
        SSL_shutdown(ssl);
        SSL_free(ssl);
        closesocket(clientSocket);
    }

    SSL_CTX_free(sslCtx);
    closesocket(serverSocket);
    WSACleanup();
    return 0;
}