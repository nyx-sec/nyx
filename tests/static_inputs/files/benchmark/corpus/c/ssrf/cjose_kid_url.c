#include <cjose/cjose.h>
#include <curl/curl.h>
#include <stdio.h>

void fetch_jwks(cjose_header_t *hdr) {
    cjose_err err;
    char url[512];
    const char *kid = cjose_header_get(hdr, "kid", &err);
    snprintf(url, sizeof(url), "https://keys.example.com/%s", kid);
    CURL *curl = curl_easy_init();
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_perform(curl);
    curl_easy_cleanup(curl);
}
