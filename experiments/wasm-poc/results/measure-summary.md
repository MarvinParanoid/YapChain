| engine/profile | preset | where | create ms | unlock ms | max UI gap create/unlock ms | wasm mem MiB | browser RSS delta MiB | sign ms | error |
|---|---|---|---|---|---|---|---|---|---|
| chromium/desktop | INTERACTIVE | main | 64 | 54 | 65 / 55 | 66 | 102 | 0.08 |  |
| chromium/desktop | INTERACTIVE | worker | 63 | 54 | 10 / 10 | 66 | 100 | 0.16 |  |
| chromium/desktop | MODERATE | main | 417 | 354 | 418 / 354 | 258 | 292 | 0.09 |  |
| chromium/desktop | MODERATE | worker | 419 | 356 | 10 / 10 | 258 | 294 | 0.15 |  |
| chromium/desktop | SENSITIVE | main | 2293 | 2072 | 2294 / 2073 | 1028 | 1063 | 0.09 |  |
| chromium/pixel7 | INTERACTIVE | main | 60 | 58 | 62 / 58 | 66 | 98 | 0.09 |  |
| chromium/pixel7 | INTERACTIVE | worker | 61 | 55 | 10 / 10 | 66 | 96 | 0.15 |  |
| chromium/pixel7 | MODERATE | main | 406 | 361 | 407 / 361 | 258 | 291 | 0.08 |  |
| chromium/pixel7 | MODERATE | worker | 406 | 352 | 10 / 10 | 258 | 291 | 0.15 |  |
| chromium/pixel7 | SENSITIVE | main | 2245 | 2015 | 2246 / 2015 | 1028 | 1059 | 0.09 |  |
| firefox/desktop | INTERACTIVE | main | 71 | 67 | 71 / 67 | 66 | 141 | 0.10 |  |
| firefox/desktop | INTERACTIVE | worker | 126 | 120 | 12 / 13 | 66 | 150 | 0.48 |  |
| firefox/desktop | MODERATE | main | 636 | 499 | 637 / 499 | 258 | 331 | 0.14 |  |
| firefox/desktop | MODERATE | worker | 536 | 445 | 11 / 11 | 258 | 338 | 0.20 |  |
| firefox/desktop | SENSITIVE | main | 2736 | 2512 | 2736 / 2512 | 1028 | 1122 | 0.08 |  |
| webkit/desktop | INTERACTIVE | main | 77 | 56 | 82 / 56 | 66 | 130 | 0.16 |  |
| webkit/desktop | INTERACTIVE | worker | 109 | 88 | 12 / 12 | 66 | 139 | 0.40 |  |
| webkit/desktop | MODERATE | main | 438 | 387 | 446 / 387 | 258 | 318 | 0.10 |  |
| webkit/desktop | MODERATE | worker | 435 | 374 | 12 / 12 | 258 | 340 | 0.26 |  |
| webkit/desktop | SENSITIVE | main | 2295 | 2029 | 2301 / 2029 | 1028 | 1089 | 0.14 |  |
| webkit/iphone14 | INTERACTIVE | main | 69 | 56 | 73 / 57 | 66 | 186 | 0.10 |  |
| webkit/iphone14 | INTERACTIVE | worker | 73 | 54 | 12 / 12 | 66 | 201 | 0.16 |  |
| webkit/iphone14 | MODERATE | main | 405 | 359 | 411 / 359 | 258 | 371 | 0.14 |  |
| webkit/iphone14 | MODERATE | worker | 412 | 361 | 13 / 12 | 258 | 385 | 0.20 |  |
| webkit/iphone14 | SENSITIVE | main | 2352 | 2025 | 2358 / 2025 | 1028 | 1143 | 0.14 |  |

chromium/desktop instantiate_ms (3 cold pages): [7.6, 3.7, 3.6]
chromium/pixel7 instantiate_ms (3 cold pages): [7, 3.5, 3.7]
firefox/desktop instantiate_ms (3 cold pages): [24, 9, 5]
webkit/desktop instantiate_ms (3 cold pages): [22, 9, 7]
webkit/iphone14 instantiate_ms (3 cold pages): [5, 6, 5]
{"yap_wasm.wasm": {"raw": 342303, "gzip9": 136902, "brotli11": 111550}, "yap_wasm.js": {"raw": 37503, "gzip9": 9926, "brotli11": 8953}}
