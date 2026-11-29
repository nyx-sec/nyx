#include <cjose/cjose.h>
#include <curl/curl.h>
#include <stdio.h>

void fetch_jwks(cjose_header_t *hdr) {
    cjose_err err;
    char url[512];
    const char *kid = cjose_header_get(hdr, "kid", &err);
    CURL *curl = curl_easy_init();
    char *enc = curl_easy_escape(curl, kid, 0);
    snprintf(url, sizeof(url), "https://keys.example.com/%s", enc);
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_perform(curl);
    curl_free(enc);
    curl_easy_cleanup(curl);
}
