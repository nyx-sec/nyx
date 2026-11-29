#include <curl/curl.h>
#include <cstdio>
#include <sys/socket.h>

void search_upstream(int sock) {
    char host[256];
    char q[256];
    char url[1024];
    recv(sock, host, sizeof(host), 0);
    recv(sock, q, sizeof(q), 0);
    CURL *curl = curl_easy_init();
    std::snprintf(url, sizeof(url), "http://%s/search?q=%s", host, curl_easy_escape(curl, q, 0));
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_perform(curl);
    curl_easy_cleanup(curl);
}
